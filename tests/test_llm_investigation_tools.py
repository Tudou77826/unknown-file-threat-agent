from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from langchain_core.messages import SystemMessage, ToolMessage

from middleware_harness import scripted_model, scripted_runner, seed_store

from threat_agent.case_management import SingleHostBoundaryPolicy, initialize_state
from threat_agent.contracts import (
    CandidateVerdict,
    DatasetManifest,
    InvestigationToolLedger,
    ReportStatement,
    Scope,
    ToolRuntimeContext,
)
from threat_agent.data_foundation import (
    BatchIngestionService,
    EntityTimelineQuery,
    ReferenceEventParser,
    SQLiteInvestigationDataAdapter,
    SQLiteActivityStore,
)
from threat_agent.judgment import (
    BoundaryViolationError,
    InvestigationToolGateway,
    ReportGroundingValidator,
    ReportRepairCoordinator,
    StructuredReportComposer,
)
from threat_agent.judgment.application.report_draft import ReportDraft


NOW = datetime(2026, 8, 12, tzinfo=timezone.utc)


def _state():
    return initialize_state({
        "File_id": "file-a", "File_hash": "a" * 64, "File_path": "/tmp/a",
        "Sub_asset": "host-1", "tenant_id": "tenant-a", "run_id": "run-a",
    })


def _store(tmp_path: Path) -> SQLiteActivityStore:
    store = SQLiteActivityStore(tmp_path / "activities.sqlite")
    parser = ReferenceEventParser()
    manifest = DatasetManifest(
        tenant_id="tenant-a", dataset_id="dataset", dataset_version="1", batch_id="batch",
        source_system="reference", connector_version="1", parser_name=parser.name,
        parser_version=parser.version,
    )
    events = [
        {
            "event_id": "process-1", "event_type": "process_exec", "domain": "process",
            "source_system": "edr-process", "observed_at": "2026-04-23T03:20:44Z",
            "host_id": "host-1", "subject_refs": ["process:host-1:10:1776914444000"],
            "data": {"process_ref": "process:host-1:10:1776914444000", "executable": "/tmp/a"},
        },
        {
            "event_id": "network-1", "event_type": "network_connection", "domain": "network",
            "source_system": "edr-network", "observed_at": "2026-04-23T03:21:44Z",
            "host_id": "host-1", "subject_refs": ["process:host-1:10:1776914444000", "endpoint:203.0.113.5:443"],
            "data": {"process_ref": "process:host-1:10:1776914444000", "protocol": "tcp", "explicit_null": None},
        },
    ]
    BatchIngestionService(store, parser).ingest_payloads(manifest, events, ingested_at=NOW)
    return store


def _context() -> ToolRuntimeContext:
    return ToolRuntimeContext(
        tenant_id="tenant-a", case_id="case-a", run_id="run-a",
        scope=Scope(host_ids=["host-1"], start_time=datetime(2026, 4, 23, tzinfo=timezone.utc),
                    end_time=datetime(2026, 4, 24, tzinfo=timezone.utc)),
    )


def _boundary() -> SingleHostBoundaryPolicy:
    return SingleHostBoundaryPolicy(tenant_id="tenant-a", case_id="case-a", run_id="run-a")


def test_aggregate_data_port_applies_profile_visibility_to_all_reads(tmp_path: Path):
    store = _store(tmp_path)
    try:
        data = SQLiteInvestigationDataAdapter(
            store, visible_sources={"edr-process"}
        )
        process_ref = "process:host-1:10:1776914444000"
        identity = data.resolve_entity("tenant-a", process_ref)
        assert identity is not None
        assert isinstance(data.find_relations("tenant-a", identity.entity_id), list)

        visible, hidden = data.get_activities(
            "tenant-a", ["activity-process-1", "activity-network-1"]
        )
        assert visible is not None
        assert hidden is None
        assert data.get_raw_record("tenant-a", "activity-process-1") is not None
        assert data.get_raw_record("tenant-a", "activity-network-1") is None

        timeline = data.list_entity_timeline(EntityTimelineQuery(
            tenant_id="tenant-a",
            entity_refs={process_ref},
            host_refs={"host-1"},
            start_time=None,
            end_time=None,
            cursor=None,
            limit=100,
        ))
        assert [item.activity_id for item in timeline.activities] == [
            "activity-process-1"
        ]
    finally:
        store.close()


def test_gateway_exposes_domain_data_tools_and_routes_typed_query(tmp_path: Path):
    store = _store(tmp_path)
    try:
        emitted = []
        gateway = InvestigationToolGateway(
            SQLiteInvestigationDataAdapter(store),
            _boundary(),
            event_sink=lambda kind, message, details=None: emitted.append(
                (kind, message, details)
            ),
        )
        ledger = InvestigationToolLedger()
        assert gateway.tool_names == (
            "query_related_alerts",
            "query_process_activities", "query_network_activities", "query_socket_activities",
            "query_file_activities", "query_file_contents", "query_service_activities", "query_package_activities",
            "query_asset_activities", "query_authentication_activities", "query_extension_activities", "search_entities", "explore_entity",
            "get_raw_records", "calculate_activity_metrics",
        )
        result = gateway.invoke(
            "query_process_activities",
            {"operations": ["execute"]},
            _context(), ledger,
        )
        assert result.execution_boundary.returned_count == 1
        assert ledger.authorized_activity_refs == [result.activities[0].activity_id]
        assert result.interface_definition.interface_id == "activity-query/process"
        assert emitted[0][0] == "tool"
        assert emitted[0][2]["tool_name"] == "query_process_activities"
        assert emitted[0][2]["returned_count"] == 1
        assert emitted[0][2]["duration_ms"] >= 0
    finally:
        store.close()


def test_gateway_accepts_other_host_query(tmp_path: Path):
    store = _store(tmp_path)
    try:
        gateway = InvestigationToolGateway(SQLiteInvestigationDataAdapter(store), _boundary())
        result = gateway.invoke(
            "query_process_activities", {"host_refs": ["host-2"]},
            _context(), InvestigationToolLedger(),
        )
        assert all(item.host_ref == "host-2" for item in result.activities)
    finally:
        store.close()


def test_raw_and_metric_tools_require_activity_returned_in_same_run(tmp_path: Path):
    store = _store(tmp_path)
    try:
        gateway = InvestigationToolGateway(SQLiteInvestigationDataAdapter(store), _boundary())
        ledger = InvestigationToolLedger()
        with pytest.raises(BoundaryViolationError) as denial:
            gateway.invoke(
                "get_raw_records", {"activity_refs": ["activity-process-1"]}, _context(), ledger
            )
        assert denial.value.code == "reference_not_authorized"
        query = gateway.invoke(
            "query_network_activities", {}, _context(), ledger
        )
        ref = query.activities[0].activity_id
        raw = gateway.invoke("get_raw_records", {"activity_refs": [ref]}, _context(), ledger)
        assert raw.records[0].payload["event_type"] == "network_connection"
        # Bare business field names fall back to the event envelope's data
        # section instead of silently returning an empty payload.
        projected = gateway.invoke(
            "get_raw_records",
            {"activity_refs": [ref], "field_paths": ["protocol", "data.process_ref", "observed_at", "explicit_null", "command_line"]},
            _context(), ledger,
        )
        payload = projected.records[0].payload
        assert payload["protocol"] == "tcp"
        assert payload["data.process_ref"] == "process:host-1:10:1776914444000"
        assert "observed_at" in payload
        assert payload["explicit_null"] is None
        assert projected.records[0].field_selection_applied is True
        assert projected.records[0].missing_field_paths == ["command_line"]
        assert "data.protocol" in projected.records[0].available_field_paths
        assert raw.records[0].field_selection_applied is False
        metrics = gateway.invoke(
            "calculate_activity_metrics",
            {"operation": "connection_pattern", "activity_refs": [ref]}, _context(), ledger,
        )
        assert metrics.metrics["endpoints"]["endpoint:203.0.113.5:443"]["connection_count"] == 1
        assert "verdict" not in metrics.model_dump()
    finally:
        store.close()


def _run_tools(tmp_path, *rounds):
    state = _state()
    store = seed_store(tmp_path)
    model = scripted_model(*rounds)
    try:
        runner = scripted_runner(state, model=model, data=SQLiteInvestigationDataAdapter(store))
        return model, runner.run(state)
    finally:
        store.close()


def test_model_sees_only_domain_specific_parameters_and_trace_keeps_call_id(tmp_path):
    refs = ["process:host-1:10:1776914444000"]
    model, result = _run_tools(tmp_path, [("query_process_activities", {"entity_refs": refs})])
    trace, = result.tool_ledger.traces
    assert trace.tool_name == "query_process_activities"
    assert trace.arguments["entity_refs"] == refs
    assert trace.tool_call_id == "call-0-0"
    process = next(tool for tool in model.bound_tools if tool.name == "query_process_activities")
    fields = process.args_schema.model_json_schema()["properties"]
    assert {"entity_refs", "process_refs"} <= fields.keys()
    assert not {"activity_type", "endpoint_refs", "tenant_id", "case_id", "run_id"} & fields.keys()


def test_parallel_calls_return_all_results_in_request_order(tmp_path):
    calls = [
        ("query_process_activities", {"host_refs": ["host-1"]}),
        ("query_file_activities", {"file_refs": ["file-a"]}),
    ]
    model, result = _run_tools(tmp_path, calls)
    # Worker completion order may vary. The next model turn must receive one reply per call.
    replies = [m for m in model.seen[1] if isinstance(m, ToolMessage)]
    expected = [(name, f"call-0-{i}") for i, (name, _) in enumerate(calls)]
    assert [(m.name, m.tool_call_id) for m in replies] == expected
    assert sorted((t.tool_name, t.tool_call_id) for t in result.tool_ledger.traces) == sorted(expected)
    assert len({query.query_id for query in result.tool_ledger.query_results}) == 2
    assert result.budget.tool_calls_used == 2


@pytest.mark.parametrize("rounds", [(), ([("query_process_activities", {})],)])
def test_no_tool_calls_finish_after_all_pending_results(tmp_path, rounds):
    model, result = _run_tools(tmp_path, *rounds)
    assert result.finished and result.investigation_report is not None
    assert len(model.seen) == len(rounds) + 1
    assert len(result.tool_ledger.query_results) == len(rounds)
    assert all(tool.name != "finish_investigation" for tool in model.bound_tools)


def test_each_model_turn_receives_updated_budget_in_one_system_message(tmp_path):
    model, result = _run_tools(tmp_path, [("query_process_activities", {})])
    assert len(model.seen) == 2
    for turn, messages in enumerate(model.seen, start=1):
        system, = [m for m in messages if isinstance(m, SystemMessage)]
        assert system is messages[0]
        assert system.content.count("调查预算：") == 1
        assert f"{turn}/{result.budget.max_iterations}" in system.content
        assert f"工具调用 {turn - 1}/{result.budget.max_tool_calls}" in system.content


def test_grounding_validator_locates_unknown_refs_scope_and_candidate_relations(tmp_path: Path):
    store = _store(tmp_path)
    try:
        state = _state()
        state.scope = _context().scope
        state.raw_input.update({"tenant_id": "tenant-a", "run_id": "run-a"})
        gateway = InvestigationToolGateway(SQLiteInvestigationDataAdapter(store), _boundary())
        process = gateway.invoke(
            "query_process_activities", {}, _context(), state.tool_ledger
        )
        # Only refs that appeared in this run's tool results may be explored.
        entity_ref = process.activities[0].subject_refs[0]
        entity = gateway.invoke(
            "explore_entity", {"entity_ref": entity_ref}, _context(), state.tool_ledger
        )
        candidate = entity.candidate_relations[0].relation_id
        verdict = CandidateVerdict(
            level="suspicious", threat_type="unknown", summary="存在待验证的可疑行为",
            supporting_refs=[process.evidence_references[0].evidence_id],
        )
        draft = ReportDraft(
            verdict=verdict, executive_summary="存在待验证的可疑行为",
            current_situation=[ReportStatement(
                statement_id="s1", text="可疑行为", supporting_refs=["unknown-ref"]
            )],
            query_boundary_refs=[process.query_id], asserted_host_refs=["host-2"],
            confirmed_relation_refs=[candidate],
        )
        issues = ReportGroundingValidator().validate(state, draft)
        codes = {issue.code for issue in issues}
        assert "unknown_evidence_ref" in codes
        assert "host_assertion_out_of_scope" not in codes
        assert "host_assertion_unverified" in codes
        assert "relation_not_confirmed" in codes
        assert all(issue.blocking for issue in issues)
        locations = {issue.location for issue in issues}
        assert "current_situation[s1].supporting_refs" in locations
        assert "asserted_host_refs" in locations
        # The verdict itself cites valid run evidence and stays clean.
        assert "verdict.supporting_refs" not in locations
    finally:
        store.close()


class _QueueModel:
    """Serve different structured outputs for compose and each rejudge."""

    model_name = "fake-model"

    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.calls: list[dict] = []

    def with_structured_output(self, _schema, **_kwargs):
        outer = self

        class _Bound:
            def invoke(self, messages):
                outer.calls.append(messages)
                return outer.outputs.pop(0)

        return _Bound()


def test_repair_coordinator_rejudges_against_whitelist_and_may_change_conclusion(tmp_path: Path):
    store = _store(tmp_path)
    try:
        state = _state()
        state.scope = _context().scope
        state.raw_input.update({"tenant_id": "tenant-a", "run_id": "run-a"})
        gateway = InvestigationToolGateway(SQLiteInvestigationDataAdapter(store), _boundary())
        process = gateway.invoke("query_process_activities", {}, _context(), state.tool_ledger)
        activity_ref = process.activities[0].activity_id
        broken = ReportDraft(
            verdict=CandidateVerdict(
                level="suspicious", threat_type="unknown",
                summary="引用了不存在证据的结论",
                supporting_refs=["invented-ref"],
            ),
            executive_summary="引用了不存在证据的结论",
            supporting_evidence_refs=["invented-ref"],
            query_boundary_refs=["invented-query"],
            asserted_host_refs=["outside-host"],
        )
        repaired = ReportDraft(
            verdict=CandidateVerdict(
                level="insufficient_evidence", threat_type="unknown",
                summary="原引用无效且无其他可引用证据，改为证据不足",
                supporting_refs=[],
            ),
            executive_summary="原引用无效且无其他可引用证据，结论为证据不足。",
            current_situation=[ReportStatement(
                statement_id="s1", text="本次运行仅返回一条进程活动",
                supporting_refs=[activity_ref],
            )],
            query_boundary_refs=[process.query_id],
            asserted_host_refs=["host-1"],
        )
        model = _QueueModel([repaired])
        composer = StructuredReportComposer(model)
        coordinator = ReportRepairCoordinator(composer)
        outcome = coordinator.evaluate(state, broken, max_rejudgments=2)
        assert outcome.issues == []
        assert outcome.rejudgments_used == 1
        assert not outcome.exhausted
        assert outcome.draft.verdict.level.value == "insufficient_evidence"
        # The rejudge prompt may only carry whitelisted evidence and IDs.
        import json as _json
        rejudge_instruction = _json.loads(model.calls[-1][-1]["content"])
        citable = rejudge_instruction["authorized_evidence"]["citable_activity_ids"]
        assert "invented-ref" not in citable
        assert activity_ref in citable
    finally:
        store.close()
