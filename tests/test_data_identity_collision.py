"""Document why legacy cross-domain identifiers cannot be merged blindly."""

from datetime import datetime, timezone

from threat_agent.contracts import DatasetManifest, ProcessActivityQuery, Scope
from threat_agent.data_foundation import BatchIngestionService, ReferenceEventParser, SQLiteActivityStore
from threat_agent.data_foundation.adapters.activity_query import SQLiteActivityQueryAdapter, _cursor


NOW = datetime(2026, 4, 23, tzinfo=timezone.utc)


def _insert(store, legacy_domain, executable):
    manifest = DatasetManifest(
        tenant_id=legacy_domain, dataset_id="dataset", dataset_version="1", batch_id="batch",
        source_system="reference", connector_version="1", parser_name="reference-event",
        parser_version=ReferenceEventParser.version,
    )
    payload = {
        "event_id": "same-record", "event_type": "process_exec", "domain": "process",
        "source_system": "edr-process", "observed_at": NOW.isoformat(), "host_id": "host-1",
        "subject_refs": ["process:host-1:10:1776914444000"],
        "data": {"process_ref": "process:host-1:10:1776914444000", "executable": executable},
    }
    report = BatchIngestionService(store, ReferenceEventParser()).ingest_payloads(
        manifest, [payload], ingested_at=NOW,
    )
    assert report.imported_records == 1


def test_legacy_domains_can_have_equal_activity_and_entity_ids_with_distinct_records(tmp_path):
    store = SQLiteActivityStore(tmp_path / "activities.sqlite")
    try:
        _insert(store, "legacy-a", "/bin/a")
        _insert(store, "legacy-b", "/bin/b")
        first = store.list_activities("legacy-a")[0]
        second = store.list_activities("legacy-b")[0]
        assert first.activity_id == second.activity_id
        assert first.raw_record_ref != second.raw_record_ref
        assert store.get_raw_payload("legacy-a", first.raw_record_ref) != store.get_raw_payload(
            "legacy-b", second.raw_record_ref
        )
        ids_a = {entity.entity_id for entity in store.list_entities("legacy-a")}
        ids_b = {entity.entity_id for entity in store.list_entities("legacy-b")}
        assert ids_a & ids_b
        # The existing two-part cursor is also identical for these distinct rows.
        assert _cursor(first.observed_at.isoformat(), first.activity_id) == _cursor(
            second.observed_at.isoformat(), second.activity_id
        )
        query = ProcessActivityQuery(
            tenant_id="case-domain", case_id="case", run_id="run", query_id="query",
            scope=Scope(host_ids=[]),
        )
        left = SQLiteActivityQueryAdapter._evidence_reference(query, first.activity_id, first.observed_at)
        right = SQLiteActivityQueryAdapter._evidence_reference(query, second.activity_id, second.observed_at)
        assert left.evidence_id == right.evidence_id
    finally:
        store.close()
