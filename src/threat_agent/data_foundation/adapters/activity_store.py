from __future__ import annotations


class _LockedCursor:
    """Serialize cursor stepping as well as statement creation."""

    def __init__(self, cursor, lock):
        self._cursor = cursor
        self._lock = lock

    def fetchone(self):
        with self._lock:
            return self._cursor.fetchone()

    def fetchmany(self, size=None):
        with self._lock:
            return self._cursor.fetchmany() if size is None else self._cursor.fetchmany(size)

    def fetchall(self):
        with self._lock:
            return self._cursor.fetchall()

    def close(self):
        with self._lock:
            return self._cursor.close()

    def __iter__(self):
        return self

    def __next__(self):
        with self._lock:
            return next(self._cursor)

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class _LockedConnection:
    """sqlite3 connection proxy that serializes statements and cursor reads.

    create_agent executes tool calls on worker threads that share one
    connection; interleaved parameter binding produced intermittent
    sqlite3.InterfaceError("bad parameter or other API misuse")."""

    def __init__(self, connection):
        import threading

        self._connection = connection
        self._lock = threading.RLock()

    def execute(self, sql, params=()):
        with self._lock:
            return _LockedCursor(self._connection.execute(sql, params), self._lock)

    def executemany(self, sql, seq):
        with self._lock:
            return _LockedCursor(self._connection.executemany(sql, seq), self._lock)

    def executescript(self, script):
        with self._lock:
            return _LockedCursor(self._connection.executescript(script), self._lock)

    def commit(self):
        with self._lock:
            return self._connection.commit()

    def close(self):
        with self._lock:
            return self._connection.close()

    def __enter__(self):
        self._lock.acquire()
        return self._connection.__enter__()

    def __exit__(self, *args):
        try:
            return self._connection.__exit__(*args)
        finally:
            self._lock.release()

    def __setattr__(self, name, value):
        if name in ("_connection", "_lock"):
            object.__setattr__(self, name, value)
        else:
            setattr(self._connection, name, value)

    def __getattr__(self, name):
        return getattr(self._connection, name)


import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter

from ...contracts import (
    DatasetManifest, EntityIdentity, IngestionReport, NormalizedActivity,
    ObservedRelation, RawRecordEnvelope,
)
from ..domain.entity_projection import DeterministicEntityProjector


_ACTIVITY_ADAPTER = TypeAdapter(NormalizedActivity)


def _read_activity(payload_json: str) -> NormalizedActivity:
    activity = _ACTIVITY_ADAPTER.validate_json(payload_json)
    # Version 1.0 of this parser unconditionally wrote success, even when
    # the original reference event did not report an outcome. Correct its
    # interpretation on every read without rewriting the historical record.
    if (activity.activity_type == "network"
            and activity.normalizer_version == "reference-event/1.0"
            and activity.extension.get("source_event_type") == "network_connection"):
        from .parsers import reference_network_outcome

        data = activity.extension.get("source_data")
        outcome = reference_network_outcome(data if isinstance(data, dict) else {})
        activity = activity.model_copy(update={"outcome": outcome})
    if (activity.activity_type == "extension" and activity.host_ref is None
            and activity.normalizer_version == "reference-event/1.0"):
        data = activity.extension.get("source_data")
        host = data.get("host_id") if isinstance(data, dict) else None
        if isinstance(host, str) and host:
            activity = activity.model_copy(update={"host_ref": host})
    return activity


class SQLiteActivityStore:
    """Local storage adapter for raw records and normalized activities."""

    def __init__(self, path: Path | str, *, check_same_thread: bool = True):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Agent runtimes built on create_agent execute tools on worker
        # threads; sequential cross-thread use requires check_same_thread=False.
        self.connection = _LockedConnection(
            sqlite3.connect(str(self.path), check_same_thread=check_same_thread)
        )
        self.connection.row_factory = sqlite3.Row
        self.entity_projector = DeterministicEntityProjector()
        self.initialize()

    def initialize(self) -> None:
        self.connection.executescript(
            """
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS ingestion_batches (
                tenant_id TEXT NOT NULL,
                dataset_id TEXT NOT NULL,
                dataset_version TEXT NOT NULL,
                batch_id TEXT NOT NULL,
                manifest_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, dataset_id, dataset_version, batch_id)
            );
            CREATE TABLE IF NOT EXISTS raw_records (
                tenant_id TEXT NOT NULL,
                raw_record_id TEXT NOT NULL,
                source_system TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, raw_record_id),
                UNIQUE (tenant_id, source_system, source_record_id)
            );
            CREATE TABLE IF NOT EXISTS normalized_activities (
                tenant_id TEXT NOT NULL,
                activity_id TEXT NOT NULL,
                activity_type TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                source_system TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                host_ref TEXT,
                subject_refs_json TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, activity_id),
                FOREIGN KEY (tenant_id, source_system, source_record_id)
                    REFERENCES raw_records(tenant_id, source_system, source_record_id)
            );
            CREATE TABLE IF NOT EXISTS quarantined_records (
                tenant_id TEXT NOT NULL,
                dataset_id TEXT NOT NULL,
                dataset_version TEXT NOT NULL,
                batch_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                error_type TEXT NOT NULL,
                message TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, dataset_id, dataset_version, batch_id, source_record_id)
            );
            CREATE TABLE IF NOT EXISTS entity_identities (
                tenant_id TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, entity_id)
            );
            CREATE TABLE IF NOT EXISTS entity_observations (
                tenant_id TEXT NOT NULL,
                source_system TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                activity_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, source_system, entity_id, activity_id)
            );
            CREATE TABLE IF NOT EXISTS entity_projection_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS entity_snapshots (
                tenant_id TEXT NOT NULL,
                source_system TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, source_system, entity_id, source_record_id)
            );
            CREATE TABLE IF NOT EXISTS observed_relations (
                tenant_id TEXT NOT NULL,
                relation_id TEXT NOT NULL,
                relation_type TEXT NOT NULL,
                source_entity_ref TEXT NOT NULL,
                target_entity_ref TEXT NOT NULL,
                resolution_status TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, relation_id)
            );
            CREATE INDEX IF NOT EXISTS idx_activity_tenant_type_time
                ON normalized_activities(tenant_id, activity_type, observed_at);
            CREATE INDEX IF NOT EXISTS idx_activity_tenant_host_time
                ON normalized_activities(tenant_id, host_ref, observed_at);
            CREATE INDEX IF NOT EXISTS idx_activity_tenant_source_record
                ON normalized_activities(tenant_id, source_system, source_record_id);
            CREATE INDEX IF NOT EXISTS idx_entity_tenant_type
                ON entity_identities(tenant_id, entity_type);
            CREATE INDEX IF NOT EXISTS idx_entity_observation_lookup
                ON entity_observations(tenant_id, source_system, entity_id, observed_at);
            CREATE INDEX IF NOT EXISTS idx_relation_tenant_source
                ON observed_relations(tenant_id, source_entity_ref, relation_type);
            CREATE INDEX IF NOT EXISTS idx_relation_tenant_target
                ON observed_relations(tenant_id, target_entity_ref, relation_type);
            """
        )
        self.connection.commit()
        self._backfill_entity_observations()

    def _backfill_entity_observations(self) -> None:
        """Recover source facts and entity relationships from existing activities."""
        with self.connection:
            marker = self.connection.execute(
                "SELECT value FROM entity_projection_meta WHERE key=?", ("entity_projection_v2",),
            ).fetchone()
            if marker is not None:
                return
            rows = self.connection.execute("SELECT payload_json FROM normalized_activities").fetchall()
            for row in rows:
                activity = _read_activity(row["payload_json"])
                projection = self.entity_projector.project(activity)
                for identity in projection.entities:
                    self.put_entity(identity)
                    self._put_entity_observation(identity, activity)
                for relation in projection.relations:
                    self.put_relation(relation)
            self.connection.execute(
                "INSERT OR IGNORE INTO entity_projection_meta(key, value) VALUES (?, ?)",
                ("entity_projection_v2", "complete"),
            )

    def _put_entity_observation(self, identity: EntityIdentity, activity: NormalizedActivity) -> None:
        self.connection.execute(
            "INSERT OR IGNORE INTO entity_observations VALUES (?, ?, ?, ?, ?, ?)",
            (activity.tenant_id, activity.source_system, identity.entity_id, activity.activity_id,
             activity.observed_at.isoformat(), identity.model_dump_json()),
        )

    def put_entity_snapshot(self, identity: EntityIdentity, source_system: str,
                            source_record_id: str, attributes: dict[str, Any]) -> None:
        """Store an entity's source record without assigning it an event time."""
        if not any(alias.source_system == source_system for alias in identity.aliases):
            raise ValueError("Entity snapshot source must match an identity alias")
        with self.connection:
            self.put_entity(identity)
            self.connection.execute(
                "INSERT OR REPLACE INTO entity_snapshots VALUES (?, ?, ?, ?, ?)",
                (identity.tenant_id, source_system, identity.entity_id, source_record_id,
                 json.dumps(attributes, ensure_ascii=False, sort_keys=True)),
            )

    def close(self) -> None:
        self.connection.close()

    def begin_batch(self, manifest: DatasetManifest) -> None:
        self.connection.execute(
            "INSERT OR IGNORE INTO ingestion_batches VALUES (?, ?, ?, ?, ?)",
            (
                manifest.tenant_id,
                manifest.dataset_id,
                manifest.dataset_version,
                manifest.batch_id,
                manifest.model_dump_json(),
            ),
        )
        self.connection.commit()

    def raw_record_exists(self, tenant_id: str, source_system: str, source_record_id: str) -> bool:
        row = self.connection.execute(
            "SELECT 1 FROM raw_records WHERE tenant_id=? AND source_system=? AND source_record_id=?",
            (tenant_id, source_system, source_record_id),
        ).fetchone()
        return row is not None

    def raw_record_digest(
        self, tenant_id: str, source_system: str, source_record_id: str
    ) -> str | None:
        row = self.connection.execute(
            "SELECT payload_digest FROM raw_records WHERE tenant_id=? AND source_system=? AND source_record_id=?",
            (tenant_id, source_system, source_record_id),
        ).fetchone()
        return str(row["payload_digest"]) if row else None

    def put_record_with_activities(
        self,
        manifest: DatasetManifest,
        record: RawRecordEnvelope,
        payload: dict[str, Any],
        activities: list[NormalizedActivity],
    ) -> None:
        if record.tenant_id != manifest.tenant_id:
            raise ValueError("record does not match ingestion manifest")
        with self.connection:
            self.connection.execute(
                "INSERT INTO raw_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.tenant_id,
                    record.raw_record_id,
                    record.source_system,
                    record.source_record_id,
                    record.observed_at.isoformat(),
                    record.ingested_at.isoformat(),
                    record.payload_digest,
                    record.model_dump_json(),
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                ),
            )
            for activity in activities:
                if activity.tenant_id != record.tenant_id:
                    raise ValueError("activity tenant does not match raw record")
                if activity.source_system != record.source_system:
                    raise ValueError("activity source does not match raw record")
                if activity.source_record_id != record.source_record_id:
                    raise ValueError("activity source record does not match raw record")
                # Vendor record IDs may coincide across sources in one partition.
                # Keep the first legacy ID and give the later activity a stable,
                # source-specific ID instead of dropping its entire record.
                existing = self.connection.execute(
                    "SELECT source_system FROM normalized_activities WHERE tenant_id=? AND activity_id=?",
                    (activity.tenant_id, activity.activity_id),
                ).fetchone()
                if existing is not None and existing["source_system"] != activity.source_system:
                    suffix = hashlib.sha256(
                        f"{activity.source_system}\0{activity.source_record_id}\0{activity.activity_id}".encode()
                    ).hexdigest()
                    activity = activity.model_copy(update={"activity_id": f"{activity.activity_id}~{suffix}"})
                host_ref = getattr(activity, "host_ref", None)
                self.connection.execute(
                    "INSERT INTO normalized_activities VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        activity.tenant_id,
                        activity.activity_id,
                        activity.activity_type,
                        activity.observed_at.isoformat(),
                        activity.source_system,
                        activity.source_record_id,
                        host_ref,
                        json.dumps(activity.subject_refs, ensure_ascii=False),
                        activity.model_dump_json(),
                    ),
                )
                projection = self.entity_projector.project(activity)
                for identity in projection.entities:
                    self.put_entity(identity)
                    self._put_entity_observation(identity, activity)
                for relation in projection.relations:
                    self.put_relation(relation)

    def put_entity(self, identity: EntityIdentity) -> None:
        existing_row = self.connection.execute(
            "SELECT payload_json FROM entity_identities WHERE tenant_id=? AND entity_id=?",
            (identity.tenant_id, identity.entity_id),
        ).fetchone()
        if existing_row:
            existing = EntityIdentity.model_validate_json(existing_row["payload_json"])
            aliases = {(item.source_system, item.source_id, item.valid_from, item.valid_to): item for item in existing.aliases}
            aliases.update({(item.source_system, item.source_id, item.valid_from, item.valid_to): item for item in identity.aliases})
            identity = identity.model_copy(update={
                "aliases": list(aliases.values()),
                "attributes": {**existing.attributes, **identity.attributes},
                "resolution_confidence": max(existing.resolution_confidence, identity.resolution_confidence),
                "valid_from": existing.valid_from or identity.valid_from,
                "valid_to": identity.valid_to or existing.valid_to,
            })
        self.connection.execute(
            "INSERT OR REPLACE INTO entity_identities VALUES (?, ?, ?, ?)",
            (identity.tenant_id, identity.entity_id, identity.entity_type, identity.model_dump_json()),
        )

    def put_relation(self, relation: ObservedRelation) -> None:
        self.connection.execute(
            "INSERT OR REPLACE INTO observed_relations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                relation.tenant_id, relation.relation_id, relation.relation_type,
                relation.source_entity_ref, relation.target_entity_ref,
                relation.resolution_status,
                (relation.valid_from or relation.created_at).isoformat(),
                relation.model_dump_json(),
            ),
        )

    def quarantine_record(
        self,
        manifest: DatasetManifest,
        source_record_id: str,
        payload: dict[str, Any],
        error_type: str,
        message: str,
    ) -> None:
        self.connection.execute(
            "INSERT OR REPLACE INTO quarantined_records VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                manifest.tenant_id,
                manifest.dataset_id,
                manifest.dataset_version,
                manifest.batch_id,
                source_record_id,
                error_type,
                message,
                json.dumps(payload, ensure_ascii=False, sort_keys=True),
            ),
        )
        self.connection.commit()

    def finalize_batch(self, manifest: DatasetManifest, report: IngestionReport) -> None:
        # The ingestion report stores observed counts, domains, times, and failures.
        # The data layer does not turn those facts into a quality or coverage grade.
        return None

    def count_raw_records(self, tenant_id: str) -> int:
        row = self.connection.execute(
            "SELECT COUNT(*) AS count FROM raw_records WHERE tenant_id=?", (tenant_id,)
        ).fetchone()
        return int(row["count"])

    def count_activities(self, tenant_id: str) -> int:
        row = self.connection.execute(
            "SELECT COUNT(*) AS count FROM normalized_activities WHERE tenant_id=?", (tenant_id,)
        ).fetchone()
        return int(row["count"])

    def count_quarantined(self, tenant_id: str, batch_id: str) -> int:
        row = self.connection.execute(
            "SELECT COUNT(*) AS count FROM quarantined_records WHERE tenant_id=? AND batch_id=?",
            (tenant_id, batch_id),
        ).fetchone()
        return int(row["count"])

    def list_activities(self, tenant_id: str) -> list[NormalizedActivity]:
        rows = self.connection.execute(
            "SELECT payload_json FROM normalized_activities WHERE tenant_id=? ORDER BY observed_at, activity_id",
            (tenant_id,),
        ).fetchall()
        return [_read_activity(row["payload_json"]) for row in rows]

    def list_entities(self, tenant_id: str) -> list[EntityIdentity]:
        rows = self.connection.execute(
            "SELECT payload_json FROM entity_identities WHERE tenant_id=? ORDER BY entity_id",
            (tenant_id,),
        ).fetchall()
        return [EntityIdentity.model_validate_json(row["payload_json"]) for row in rows]

    def list_relations(self, tenant_id: str) -> list[ObservedRelation]:
        rows = self.connection.execute(
            "SELECT payload_json FROM observed_relations WHERE tenant_id=? ORDER BY relation_id",
            (tenant_id,),
        ).fetchall()
        return [ObservedRelation.model_validate_json(row["payload_json"]) for row in rows]

    def get_entity(self, tenant_id: str, entity_id: str) -> EntityIdentity | None:
        row = self.connection.execute(
            "SELECT payload_json FROM entity_identities WHERE tenant_id=? AND entity_id=?",
            (tenant_id, entity_id),
        ).fetchone()
        return EntityIdentity.model_validate_json(row["payload_json"]) if row else None

    def get_activity(self, tenant_id: str, activity_id: str) -> NormalizedActivity | None:
        row = self.connection.execute(
            "SELECT payload_json FROM normalized_activities WHERE tenant_id=? AND activity_id=?",
            (tenant_id, activity_id),
        ).fetchone()
        return _read_activity(row["payload_json"]) if row else None

    def get_raw_payload(self, tenant_id: str, raw_record_id: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT payload_json FROM raw_records WHERE tenant_id=? AND raw_record_id=?",
            (tenant_id, raw_record_id),
        ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def find_relations(
        self, tenant_id: str, entity_id: str, direction: str = "both"
    ) -> list[ObservedRelation]:
        clauses = []
        args: list[str] = [tenant_id]
        if direction in {"outbound", "both"}:
            clauses.append("source_entity_ref=?")
            args.append(entity_id)
        if direction in {"inbound", "both"}:
            clauses.append("target_entity_ref=?")
            args.append(entity_id)
        rows = self.connection.execute(
            "SELECT payload_json FROM observed_relations WHERE tenant_id=? AND ("
            + " OR ".join(clauses)
            + ") ORDER BY observed_at, relation_id",
            args,
        ).fetchall()
        return [ObservedRelation.model_validate_json(row["payload_json"]) for row in rows]
