from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ...contracts import (DataProfile, DatasetManifest, EntityAlias, EntityIdentity,
                          ReferenceAsset, ReferenceDatasetMetadata)
from ...contracts.situational_awareness import FileHash, UnknownFileAlert
from ..adapters.alert_store import SQLiteAlertStore
from ..adapters.activity_store import SQLiteActivityStore
from ..adapters.parsers import ReferenceEventParser
from ..adapters.reference_store import SQLiteReferenceDataStore
from ..domain.entity_projection import entity_id_for
from .ingestion import BatchIngestionService


def reference_activity_store_path(reference_path: Path, dataset_id: str) -> Path:
    return reference_path.with_name(f"{reference_path.stem}-{dataset_id}-activities.sqlite")


def _import_activity_dataset(
    reference_store: SQLiteReferenceDataStore,
    *,
    dataset_id: str,
    dataset_version: str,
    case_dir: Path,
    tenant_id: str = "default",
    activity_store_path: Path | None = None,
) -> None:
    shared = activity_store_path is not None
    partition = f"reference:{dataset_id}:{dataset_version}" if shared else tenant_id
    activity_store = SQLiteActivityStore(activity_store_path or reference_activity_store_path(reference_store.path, dataset_id))
    parser = ReferenceEventParser()
    try:
        payloads = []
        for path in sorted((case_dir / "events").glob("*.jsonl")):
            payloads.extend(
                json.loads(line)
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
        report = BatchIngestionService(activity_store, parser).ingest_payloads(
            DatasetManifest(
                tenant_id=partition,
                source_identity="reference-demo-initializer",
                dataset_id=dataset_id,
                dataset_version=dataset_version,
                batch_id=f"{dataset_id}-{dataset_version}",
                source_system="reference-demo",
                connector_version="reference-demo/1.0",
                parser_name=parser.name,
                parser_version=parser.version,
                expected_record_count=len(payloads),
            ),
            payloads,
        )
        if report.failed_records:
            first = report.failures[0]
            raise RuntimeError(
                f"Reference dataset {dataset_id} has {report.failed_records} failed records; "
                f"first failure: {first.source_record_id}: {first.message}"
            )
    finally:
        activity_store.close()
    if shared:
        raw = json.loads((case_dir / "input.json").read_text(encoding="utf-8"))
        detected = raw.get("discovery_time")
        alert = UnknownFileAlert(
            tenant_id=partition,
            source_identity="reference-demo-initializer",
            source_system="reference-demo",
            source_record_id=str(raw.get("File_id") or dataset_id),
            host_ref=str(raw.get("Sub_asset") or raw.get("source") or "unknown"),
            detected_at=datetime.fromtimestamp(float(detected) / 1000, tz=timezone.utc) if detected is not None else None,
            file_path=raw.get("File_path"),
            file_hash=FileHash(algorithm="sha256", digest=str(raw["File_hash"])) if raw.get("File_hash") else None,
        )
        alerts = SQLiteAlertStore(activity_store_path)
        try:
            alerts.upsert_alert(alert)
        finally:
            alerts.close()


def initialize_reference_demo(
    store: SQLiteReferenceDataStore,
    *,
    project_root: Path,
    demo_data_root: Path | None = None,
    tenant_id: str = "default",
    activity_store_path: Path | None = None,
    import_activities: bool = True,
) -> dict[str, ReferenceDatasetMetadata]:
    """Import versioned, non-production demo assets into the reference store.

    ``tenant_id`` identifies the source partition used for ingestion. The
    default unified investigation adapter can read across these partitions.
    """

    root = (demo_data_root or project_root / "demo_data").resolve()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    version = str(manifest["dataset_version"])
    seed = int(manifest["random_seed"])
    results: dict[str, ReferenceDatasetMetadata] = {}
    for item in manifest["datasets"]:
        dataset_id = str(item["dataset_id"])
        case_dir = (project_root / item["case_directory"]).resolve()
        metadata = store.import_case_directory(
            case_dir,
            dataset_id=dataset_id,
            dataset_version=version,
            label=str(item["label"]),
            random_seed=seed,
        )
        for profile_path in item["profiles"]:
            profile = DataProfile.model_validate_json(
                (root / profile_path).read_text(encoding="utf-8")
            )
            store.put_profile(dataset_id, version, profile)
        results[dataset_id] = metadata
        if import_activities:
            _import_activity_dataset(
                store,
                dataset_id=dataset_id,
                dataset_version=version,
                case_dir=case_dir,
                tenant_id=tenant_id,
                activity_store_path=activity_store_path,
            )
    for raw_asset in manifest.get("assets", []):
        asset = ReferenceAsset.model_validate(raw_asset["asset"])
        asset_dataset = str(raw_asset["dataset_id"])
        store.put_asset(asset_dataset, version, asset)
        if import_activities and activity_store_path is not None:
            partition = f"reference:{asset_dataset}:{version}"
            source = "reference-asset-catalog"
            activity_store = SQLiteActivityStore(activity_store_path)
            try:
                activity_store.put_entity_snapshot(
                    EntityIdentity(
                        tenant_id=partition, source_identity="reference-demo-initializer",
                        entity_id=entity_id_for("business_asset", asset.host_id),
                        entity_type="business_asset",
                        aliases=[EntityAlias(source_system=source, source_id=asset.host_id)],
                    ),
                    source, f"{asset_dataset}:asset:{asset.host_id}", asset.model_dump(mode="json"),
                )
            finally:
                activity_store.close()
    return results
