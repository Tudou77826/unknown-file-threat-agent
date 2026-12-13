from datetime import datetime, timedelta, timezone

import pytest

from threat_agent.contracts import DatasetManifest, ProcessActivityQuery, Scope
from threat_agent.data_foundation import BatchIngestionService, ReferenceEventParser, SQLiteActivityStore
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from threat_agent.data_foundation.ports.evidence_query import DataAccessError
from threat_agent.data_foundation.ports.investigation_data import EntityTimelineQuery
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import InvestigationToolLedger, ToolRuntimeContext
from threat_agent.judgment import InvestigationToolGateway
from threat_agent.case_management import initialize_state
from threat_agent.judgment.application.report_assembly import InvestigationJudgment, PointerCatalog, assemble_report_draft
from threat_agent.judgment.application.report_validation import ReportGroundingValidator
from middleware_harness import seed_store, TENANT


NOW = datetime(2026, 4, 23, tzinfo=timezone.utc)


def test_extension_data_is_queryable_from_another_host_and_partition(tmp_path):
    import json
    from threat_agent.judgment.application.tool_observation import brief_result

    store = SQLiteActivityStore(tmp_path / "extension.sqlite")
    parser = ReferenceEventParser()
    manifest = DatasetManifest(
        tenant_id="source-b", dataset_id="dataset", dataset_version="1", batch_id="extension-batch",
        source_system="sensor", connector_version="1", parser_name=parser.name, parser_version=parser.version,
    )
    payload = {
        "event_id": "dns-1", "event_type": "dns_lookup", "domain": "dns",
        "source_system": "sensor", "observed_at": "2026-04-23T03:20:44Z",
        "host_id": "host-2", "subject_refs": ["host:host-2"],
        "data": {"query": "example.invalid", "response": "blocked"},
    }
    try:
        report = BatchIngestionService(store, parser).ingest_payloads(manifest, [payload], ingested_at=NOW)
        assert report.imported_records == 1
        row = store.connection.execute(
            "SELECT payload_json FROM normalized_activities WHERE activity_id=?", ("activity-dns-1",),
        ).fetchone()
        legacy = json.loads(row["payload_json"])
        legacy.pop("host_ref", None)
        legacy["normalizer_version"] = "reference-event/1.0"
        store.connection.execute(
            "UPDATE normalized_activities SET host_ref=NULL, payload_json=? WHERE activity_id=?",
            (json.dumps(legacy), "activity-dns-1"),
        )
        store.connection.commit()

        context = ToolRuntimeContext(tenant_id="run-tenant", case_id="case", run_id="run", scope=Scope(host_ids=["host-1"]))
        ledger = InvestigationToolLedger()
        gateway = InvestigationToolGateway(
            SQLiteUnifiedInvestigationDataAdapter(store),
            SingleHostBoundaryPolicy(tenant_id="run-tenant", case_id="case", run_id="run"),
        )
        result = gateway.invoke("query_extension_activities", {
            "host_refs": ["host-2"], "extension_schemas": ["reference/dns/dns_lookup/1.0"],
        }, context, ledger)
        assert result.execution_boundary.returned_count == 1
        activity = result.activities[0]
        assert activity.source_record_id == "dns-1"
        visible = brief_result(result)["activities"][0]
        assert visible["extension_data"]["query"] == "example.invalid"
        assert visible["outcome"] == "unknown"
        assert gateway.invoke("get_raw_records", {"activity_refs": [activity.activity_id]}, context, ledger).records[0].payload == payload
        empty = gateway.invoke("query_extension_activities", {"host_refs": ["host-3"]}, context, ledger)
        assert empty.execution_boundary.returned_count == 0
    finally:
        store.close()


def test_model_can_follow_unconfirmed_alias_to_another_source(tmp_path):
    from langchain_core.messages import ToolMessage
    from threat_agent.agent_middleware.compaction import _reduce_message, UNREDUCED_ARTIFACT_KEY
    from threat_agent.bootstrap.middleware_bindings import BriefToolResultReducer
    from threat_agent.data_foundation import SituationalAwarenessDataAdapter

    store = seed_store(tmp_path)
    try:
        data = SituationalAwarenessDataAdapter(SQLiteUnifiedInvestigationDataAdapter(store))
        context = ToolRuntimeContext(tenant_id=TENANT, case_id="case", run_id="run", scope=Scope(host_ids=[]))
        gateway = InvestigationToolGateway(
            data, SingleHostBoundaryPolicy(tenant_id=TENANT, case_id="case", run_id="run"),
        )
        ledger = InvestigationToolLedger()
        processes = gateway.invoke("query_process_activities", {"host_refs": ["host-1"]}, context, ledger)
        process = processes.activities[0]
        from threat_agent.judgment.application.tool_observation import brief_result
        visible_process = brief_result(processes)["activities"][0]
        assert visible_process["source_system"] == "edr-process"
        assert visible_process["source_record_id"] == "p1"
        assert visible_process["source_reference_values"]["host_ref"] == "host-1"
        assert visible_process["source_reference_values"]["process_ref"] == "process:host-1:10:1776914444000"
        # Qualified references stay source-specific; equality across sources
        # is offered as a lead instead of silently asserting identity.
        assert not gateway.invoke("query_network_activities", {"process_refs": [process.process_ref]}, context, ledger).activities
        explored = gateway.invoke("explore_entity", {"entity_ref": process.process_ref}, context, ledger)
        network_candidate = next(
            candidate for candidate in explored.source_alias_candidates
            if candidate.source_system == "edr-network"
        )
        assert "待验证" in network_candidate.reason
        assert network_candidate.entity_ref not in ledger.authorized_entity_refs

        # The actual middleware projection must preserve identity, relations,
        # candidates and the original tool result for downstream consumers.
        message = ToolMessage(content=explored.model_dump_json(), tool_call_id="call", name="explore_entity")
        reduced = _reduce_message(message, "explore_entity", BriefToolResultReducer())
        import json
        visible = json.loads(reduced.content)
        assert visible["identity"]["entity_id"] == explored.identity.entity_id
        assert visible["source_alias_candidates"][0]["alias_ref"] == network_candidate.alias_ref
        assert "candidate_relations" in visible
        assert reduced.artifact[UNREDUCED_ARTIFACT_KEY] == message.content

        network = gateway.invoke(
            "query_network_activities", {"process_refs": [network_candidate.alias_ref]}, context, ledger,
        )
        assert [item.source_record_id for item in network.activities] == ["n1"]
        raw = gateway.invoke("get_raw_records", {"activity_refs": [network.activities[0].activity_id]}, context, ledger)
        assert raw.records[0].source_record_id == "n1"
    finally:
        store.close()


def test_cross_source_alias_candidates_have_independent_pagination(tmp_path):
    store = SQLiteActivityStore(tmp_path / "data.sqlite")
    try:
        for source in ("source-a", "source-b", "source-c"):
            _insert(store, "partition", "/bin/a", source=source, record_id=source)
        adapter = SQLiteUnifiedInvestigationDataAdapter(store)
        context = ToolRuntimeContext(tenant_id="run", case_id="case", run_id="run", scope=Scope(host_ids=[]))
        gateway = InvestigationToolGateway(
            adapter, SingleHostBoundaryPolicy(tenant_id="run", case_id="case", run_id="run"),
        )
        ledger = InvestigationToolLedger()
        activities = gateway.invoke("query_process_activities", {}, context, ledger).activities
        source_a = next(item for item in activities if item.source_system == "source-a")
        first = gateway.invoke("explore_entity", {
            "entity_ref": source_a.process_ref, "candidate_limit": 1,
        }, context, ledger)
        assert len(first.source_alias_candidates) == 1
        assert first.source_alias_candidates_truncated
        assert first.source_alias_candidates_next_cursor
        second = gateway.invoke("explore_entity", {
            "entity_ref": source_a.process_ref, "candidate_limit": 1,
            "candidate_cursor": first.source_alias_candidates_next_cursor,
        }, context, ledger)
        assert len(second.source_alias_candidates) == 1
        assert not second.source_alias_candidates_truncated
        assert second.source_alias_candidates_next_cursor is None
        assert {first.source_alias_candidates[0].source_system,
                second.source_alias_candidates[0].source_system} == {"source-b", "source-c"}
    finally:
        store.close()


def test_large_cross_source_query_pages_without_losing_or_repeating_records(tmp_path):
    import json
    from threat_agent.data_foundation.adapters.global_refs import split_reference

    store = seed_store(tmp_path)
    try:
        template = store.connection.execute(
            "SELECT * FROM normalized_activities WHERE activity_id=?", ("activity-p1",),
        ).fetchone()
        fields = list(template.keys())
        payload = json.loads(template["payload_json"])
        rows = []
        for index in range(1005):
            row = dict(template)
            row["activity_id"] = f"batch-{index:04d}"
            row["observed_at"] = (NOW + timedelta(seconds=index)).isoformat()
            payload["activity_id"] = row["activity_id"]
            payload["observed_at"] = row["observed_at"]
            row["payload_json"] = json.dumps(payload)
            rows.append(tuple(row[field] for field in fields))
        with store.connection as connection:
            connection.executemany(
                f"INSERT INTO normalized_activities ({','.join(fields)}) "
                f"VALUES ({','.join('?' for _ in fields)})", rows,
            )
        adapter = SQLiteUnifiedInvestigationDataAdapter(store)
        query = ProcessActivityQuery(
            tenant_id="any-run", case_id="case", run_id="run", query_id="query",
            scope=Scope(host_ids=[]), host_refs=["host-1"], limit=113,
            start_time=NOW, end_time=NOW + timedelta(seconds=1004),
        )
        ids = []
        while True:
            page = adapter.query_process(query)
            ids.extend(split_reference(item.activity_id)[2] for item in page.activities)
            if page.execution_boundary.next_cursor is None:
                break
            query = query.model_copy(update={"cursor": page.execution_boundary.next_cursor})
        assert ids == [f"batch-{index:04d}" for index in range(1005)]
    finally:
        store.close()


def _insert(store, partition, executable, *, source="edr-process", record_id="same-record", observed_at=NOW):
    manifest = DatasetManifest(
        tenant_id=partition, dataset_id="dataset", dataset_version="1", batch_id="batch-" + record_id,
        source_system="reference", connector_version="1", parser_name="reference-event",
        parser_version=ReferenceEventParser.version,
    )
    payload = {
        "event_id": record_id, "event_type": "process_exec", "domain": "process",
        "source_system": source, "observed_at": observed_at.isoformat(), "host_id": "host-1",
        "subject_refs": ["process:host-1:10:1776914444000"],
        "data": {"process_ref": "process:host-1:10:1776914444000", "executable": executable},
    }
    report = BatchIngestionService(store, ReferenceEventParser()).ingest_payloads(
        manifest, [payload], ingested_at=NOW,
    )
    assert report.imported_records == 1


def test_cross_partition_query_pages_and_raw_records_remain_distinct(tmp_path):
    store = SQLiteActivityStore(tmp_path / "data.sqlite")
    try:
        _insert(store, "legacy-a", "/bin/a")
        _insert(store, "legacy-b", "/bin/b")
        adapter = SQLiteUnifiedInvestigationDataAdapter(store)
        query = ProcessActivityQuery(
            tenant_id="different-run-partition", case_id="case", run_id="run", query_id="query",
            scope=Scope(host_ids=[]), limit=1,
        )
        first = adapter.query_process(query)
        assert first.execution_boundary.next_cursor
        second = adapter.query_process(query.model_copy(update={"cursor": first.execution_boundary.next_cursor}))
        activities = first.activities + second.activities
        assert {activity.executable for activity in activities} == {"/bin/a", "/bin/b"}
        assert len({activity.activity_id for activity in activities}) == 2
        assert len({activity.host_ref for activity in activities}) == 2
        assert len({first.evidence_references[0].evidence_id, second.evidence_references[0].evidence_id}) == 2
        selected = adapter.query_process(query.model_copy(update={"host_refs": [activities[0].host_ref]}))
        assert [item.activity_id for item in selected.activities] == [activities[0].activity_id]
        for activity in activities:
            raw = adapter.get_raw_record("different-run-partition", activity.activity_id)
            assert raw.payload["data"]["executable"] == activity.executable
        with pytest.raises(DataAccessError, match="identify its source"):
            adapter.get_raw_record("different-run-partition", "activity-same-record")
    finally:
        store.close()


def test_previously_merged_entity_attributes_are_not_assigned_to_either_source(tmp_path):
    store = SQLiteActivityStore(tmp_path / "data.sqlite")
    try:
        _insert(store, "partition", "/bin/a", source="source-a", record_id="one")
        _insert(store, "partition", "/bin/b", source="source-b", record_id="two")
        adapter = SQLiteUnifiedInvestigationDataAdapter(store)
        query = ProcessActivityQuery(tenant_id="run", case_id="case", run_id="run", query_id="q", scope=Scope(host_ids=[]))
        result = adapter.query_process(query)
        assert {item.source_system for item in result.activities} == {"source-a", "source-b"}
        for activity in result.activities:
            identity = adapter.resolve_entity("run", activity.process_ref)
            assert identity.attributes == {}
            assert {alias.source_system for alias in identity.aliases} == {activity.source_system}
            assert identity.resolution_confidence <= 0.6
        with pytest.raises(DataAccessError, match="Ambiguous entity"):
            adapter.resolve_entity("run", "process:host-1:10:1776914444000")
    finally:
        store.close()


def test_cross_source_time_filters_use_instants_not_timezone_text(tmp_path):
    store = SQLiteActivityStore(tmp_path / "data.sqlite")
    try:
        _insert(store, "a", "/bin/a", observed_at=NOW.astimezone(timezone(timedelta(hours=8))))
        _insert(store, "b", "/bin/b", observed_at=NOW - timedelta(hours=1))
        adapter = SQLiteUnifiedInvestigationDataAdapter(store)
        query = ProcessActivityQuery(
            tenant_id="run", case_id="case", run_id="run", query_id="q", scope=Scope(host_ids=[]),
            start_time=NOW, end_time=NOW,
        )
        result = adapter.query_process(query)
        assert [item.executable for item in result.activities] == ["/bin/a"]
        assert result.execution_boundary.applied_scope.start_time == NOW
    finally:
        store.close()


def test_gateway_can_explore_each_source_without_merging_identical_aliases(tmp_path):
    store = SQLiteActivityStore(tmp_path / "data.sqlite")
    try:
        _insert(store, "legacy-a", "/bin/a")
        _insert(store, "legacy-b", "/bin/b")
        adapter = SQLiteUnifiedInvestigationDataAdapter(store)
        context = ToolRuntimeContext(tenant_id="case-domain", case_id="case", run_id="run", scope=Scope(host_ids=[]))
        gateway = InvestigationToolGateway(
            adapter, SingleHostBoundaryPolicy(tenant_id="case-domain", case_id="case", run_id="run"),
        )
        ledger = InvestigationToolLedger()
        result = gateway.invoke("query_process_activities", {}, context, ledger)
        assert len(result.activities) == 2
        state = initialize_state({"File_hash": "a" * 64, "File_path": "/tmp/a", "Sub_asset": "host-1"})
        state.tool_ledger = ledger
        catalog = PointerCatalog.build(state)
        judgment = InvestigationJudgment(
            verdict_level="likely_malicious", threat_type="other", verdict_summary="存在两个观察。",
            verdict_refs=[item.activity_id for item in result.activities],
        )
        draft, _ = assemble_report_draft(state, judgment, catalog)
        assert len(set(draft.verdict.supporting_refs)) == 2
        assert len(set(draft.asserted_host_refs)) == 2
        assert not ReportGroundingValidator().validate(state, draft)
        for activity in result.activities:
            explored = gateway.invoke("explore_entity", {"entity_ref": activity.process_ref}, context, ledger)
            assert explored.identity is not None
            assert [item.activity_id for item in explored.timeline] == [activity.activity_id]
            timeline = adapter.list_entity_timeline(EntityTimelineQuery(
                tenant_id="case-domain", entity_refs={explored.identity.entity_id}, host_refs=set(),
                start_time=None, end_time=None, cursor=None, limit=10,
            ))
            assert [item.activity_id for item in timeline.activities] == [activity.activity_id]
            assert all(activity.activity_id in relation.supporting_activity_refs
                       for relation in explored.resolved_relations + explored.candidate_relations)
            raw = gateway.invoke("get_raw_records", {"activity_refs": [activity.activity_id]}, context, ledger)
            assert raw.records[0].payload["data"]["executable"] == activity.executable
            filtered = gateway.invoke("query_process_activities", {"entity_refs": [explored.identity.entity_id]}, context, ledger)
            assert [item.activity_id for item in filtered.activities] == [activity.activity_id]
        with pytest.raises(DataAccessError, match="Ambiguous entity"):
            adapter.resolve_entity("case-domain", "process:host-1:10:1776914444000")
        with pytest.raises(DataAccessError, match="Ambiguous entity"):
            gateway.invoke("query_process_activities", {"entity_refs": ["process:host-1:10:1776914444000"]}, context, ledger)
    finally:
        store.close()
