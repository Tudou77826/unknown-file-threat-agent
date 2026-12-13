"""Data-layer scope is query context, not an implicit activity filter."""

from datetime import datetime, timezone

from threat_agent.contracts import DatasetManifest, ProcessActivityQuery, Scope
from threat_agent.data_foundation import (
    BatchIngestionService, EntityTimelineQuery, ReferenceEventParser,
    SQLiteActivityQueryAdapter, SQLiteActivityStore, SQLiteInvestigationDataAdapter,
)


def _time(day):
    return datetime(2026, 4, day, tzinfo=timezone.utc)


def _seed(store):
    manifest = DatasetManifest(
        tenant_id="tenant-a", dataset_id="dataset", dataset_version="1", batch_id="batch",
        source_system="reference", connector_version="1", parser_name="reference-event",
        parser_version=ReferenceEventParser.version,
    )
    events = []
    for event_id, day, host in (("old", 1, "host-2"), ("current", 23, "host-1"),
                                ("later", 25, "host-2")):
        events.append({
            "event_id": event_id, "event_type": "process_exec", "domain": "process",
            "source_system": "edr-process", "observed_at": _time(day).isoformat(),
            "host_id": host, "subject_refs": ["shared-ref"],
            "data": {"process_ref": f"process:{host}:{day}", "executable": "/tmp/a"},
        })
    report = BatchIngestionService(store, ReferenceEventParser()).ingest_payloads(
        manifest, events, ingested_at=_time(26),
    )
    assert report.imported_records == 3


def _query(**kwargs):
    params = {
        "tenant_id": "tenant-a", "case_id": "case-a", "run_id": "run-a", "query_id": "query-a",
        "scope": Scope(host_ids=["host-1"], start_time=_time(23), end_time=_time(24), allowed_domains=[]),
        "limit": 100,
    }
    return ProcessActivityQuery(**(params | kwargs))


def test_unspecified_filters_do_not_inherit_host_time_or_domain_from_case_scope(tmp_path):
    store = SQLiteActivityStore(tmp_path / "activities.sqlite")
    try:
        _seed(store)
        result = SQLiteActivityQueryAdapter(store).query_process(_query())
        assert {a.source_record_id for a in result.activities} == {"old", "current", "later"}
        assert result.execution_boundary.applied_scope.host_refs == []
        assert result.execution_boundary.applied_scope.start_time is None
        assert result.execution_boundary.applied_scope.end_time is None
    finally:
        store.close()


def test_explicit_host_and_time_are_still_query_filters(tmp_path):
    store = SQLiteActivityStore(tmp_path / "activities.sqlite")
    try:
        _seed(store)
        result = SQLiteActivityQueryAdapter(store).query_process(
            _query(host_refs=["host-2"], start_time=_time(2), end_time=_time(26)),
        )
        assert [a.source_record_id for a in result.activities] == ["later"]
        applied = result.execution_boundary.applied_scope
        assert applied.host_refs == ["host-2"]
        assert (applied.start_time, applied.end_time) == (_time(2), _time(26))
    finally:
        store.close()


def test_entity_timeline_empty_host_filter_returns_all_matching_hosts(tmp_path):
    store = SQLiteActivityStore(tmp_path / "activities.sqlite")
    try:
        _seed(store)
        adapter = SQLiteInvestigationDataAdapter(store)
        def timeline(hosts):
            return adapter.list_entity_timeline(EntityTimelineQuery(
                tenant_id="tenant-a", entity_refs={"shared-ref"}, host_refs=hosts,
                start_time=None, end_time=None, cursor=None, limit=100,
            ))
        assert {a.source_record_id for a in timeline(set()).activities} == {"old", "current", "later"}
        assert {a.source_record_id for a in timeline({"host-2"}).activities} == {"old", "later"}
    finally:
        store.close()
