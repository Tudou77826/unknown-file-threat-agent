"""Feature 13 — Single-Host Investigation Boundary acceptance tests.

Covers the pre-call authorization codes, post-execution result validation,
entity exploration authorization, cross-host clue handling, server-side tenant
injection and the "every tool passes the same boundary port" guarantee.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import json
from unittest.mock import patch

import pytest
from langchain_core.messages import ToolMessage

from middleware_harness import scripted_model, scripted_runner, seed_store

from threat_agent.bootstrap.settings import AppSettings
from threat_agent.case_management import (
    SingleHostBoundaryPolicy,
    initialize_state,
)
from threat_agent.contracts import (
    BoundaryDenied,
    DatasetManifest,
    InvestigationToolLedger,
    Scope,
    ToolRuntimeContext,
)
from threat_agent.data_foundation import (
    BatchIngestionService,
    ReferenceEventParser,
    SQLiteInvestigationDataAdapter,
    SQLiteActivityStore,
)
from threat_agent.judgment import (
    BoundaryViolationError,
    InvestigationToolGateway,
)

NOW = datetime(2026, 8, 12, tzinfo=timezone.utc)
TENANT = "tenant-a"
CASE = "case-a"
RUN = "run-a"
WINDOW_START = datetime(2026, 4, 23, tzinfo=timezone.utc)
WINDOW_END = datetime(2026, 4, 24, tzinfo=timezone.utc)
ENDPOINT = "endpoint:203.0.113.5:443"


def _seed(tmp_path: Path) -> SQLiteActivityStore:
    """Two hosts in one tenant sharing one external endpoint."""

    store = SQLiteActivityStore(tmp_path / "activities.sqlite")
    parser = ReferenceEventParser()
    manifest = DatasetManifest(
        tenant_id=TENANT, dataset_id="dataset", dataset_version="1", batch_id="batch",
        source_system="reference", connector_version="1", parser_name=parser.name,
        parser_version=parser.version,
    )
    events = [
        {
            "event_id": "p1", "event_type": "process_exec", "domain": "process",
            "source_system": "edr-process", "observed_at": "2026-04-23T03:20:44Z",
            "host_id": "host-1", "subject_refs": ["process:host-1:10:1776914444000"],
            "data": {"process_ref": "process:host-1:10:1776914444000", "executable": "/tmp/a"},
        },
        {
            "event_id": "n1", "event_type": "network_connection", "domain": "network",
            "source_system": "edr-network", "observed_at": "2026-04-23T03:21:44Z",
            "host_id": "host-1",
            "subject_refs": ["process:host-1:10:1776914444000", ENDPOINT],
            "data": {"process_ref": "process:host-1:10:1776914444000", "protocol": "tcp"},
        },
        {
            "event_id": "p2", "event_type": "process_exec", "domain": "process",
            "source_system": "edr-process", "observed_at": "2026-04-23T03:22:44Z",
            "host_id": "host-2", "subject_refs": ["process:host-2:20:1776914456000"],
            "data": {"process_ref": "process:host-2:20:1776914456000", "executable": "/tmp/b"},
        },
        {
            "event_id": "n2", "event_type": "network_connection", "domain": "network",
            "source_system": "edr-network", "observed_at": "2026-04-23T03:23:44Z",
            "host_id": "host-2",
            "subject_refs": ["process:host-2:20:1776914456000", ENDPOINT],
            "data": {"process_ref": "process:host-2:20:1776914456000", "protocol": "tcp"},
        },
    ]
    BatchIngestionService(store, parser).ingest_payloads(manifest, events, ingested_at=NOW)
    return store


def _context(**scope_overrides) -> ToolRuntimeContext:
    scope_fields: dict = {
        "host_ids": ["host-1"], "start_time": WINDOW_START, "end_time": WINDOW_END,
    }
    scope_fields.update(scope_overrides)
    return ToolRuntimeContext(
        tenant_id=TENANT, case_id=CASE, run_id=RUN, scope=Scope(**scope_fields),
    )


def _policy() -> SingleHostBoundaryPolicy:
    return SingleHostBoundaryPolicy(tenant_id=TENANT, case_id=CASE, run_id=RUN)


def _gateway(store, boundary=None, events=None):
    return InvestigationToolGateway(
        SQLiteInvestigationDataAdapter(store),
        boundary or _policy(),
        event_sink=(lambda kind, message, details=None: events.append((kind, message, details)))
        if events is not None else None,
    )


# ---------------------------------------------------------------------------
# Pre-call authorization: host / time / domain / entity / reference codes
# ---------------------------------------------------------------------------

def test_other_host_can_be_queried(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        gateway = _gateway(store)
        result = gateway.invoke(
            "query_process_activities", {"host_refs": ["host-2"]},
            _context(), InvestigationToolLedger(),
        )
        assert [item.host_ref for item in result.activities] == ["host-2"]
    finally:
        store.close()


def test_query_can_specify_time_outside_initial_window(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        gateway = _gateway(store)
        result = gateway.invoke(
            "query_process_activities", {"start_time": "2026-04-22T00:00:00"},
            _context(), InvestigationToolLedger(),
        )
        assert {a.host_ref for a in result.activities} == {"host-1", "host-2"}
    finally:
        store.close()


def test_query_domain_is_not_limited_by_initial_scope(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        gateway = _gateway(store)
        result = gateway.invoke(
            "query_network_activities", {},
            _context(allowed_domains=["process"]), InvestigationToolLedger(),
        )
        assert {a.host_ref for a in result.activities} == {"host-1", "host-2"}
    finally:
        store.close()


def test_query_can_return_multiple_hosts(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        gateway = _gateway(store)
        result = gateway.invoke(
            "query_process_activities", {},
            _context(host_ids=["host-1", "host-2"]), InvestigationToolLedger(),
        )
        assert {a.host_ref for a in result.activities} == {"host-1", "host-2"}
    finally:
        store.close()


def test_explore_entity_can_start_from_any_existing_entity(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        gateway = _gateway(store)
        ledger = InvestigationToolLedger()
        result = gateway.invoke(
            "explore_entity", {"entity_ref": "process:host-2:20:1776914456000"},
            _context(), ledger,
        )
        assert result.identity is not None
        assert any(a.host_ref == "host-2" for a in result.timeline)
    finally:
        store.close()


def test_raw_and_metric_reference_codes(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        gateway = _gateway(store)
        ledger = InvestigationToolLedger()
        with pytest.raises(BoundaryViolationError) as denial:
            gateway.invoke(
                "calculate_activity_metrics",
                {"operation": "process_tree", "activity_refs": ["activity-p1"]},
                _context(), ledger,
            )
        assert denial.value.code == "reference_not_authorized"
    finally:
        store.close()


def test_context_identity_mismatch_is_a_wiring_error(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        gateway = _gateway(store)
        with pytest.raises(ValueError):
            gateway.invoke(
                "query_process_activities", {},
                ToolRuntimeContext(
                    tenant_id="evil-tenant", case_id=CASE, run_id=RUN,
                    scope=Scope(host_ids=["host-1"]),
                ),
                InvestigationToolLedger(),
            )
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Result validation and ledger containment
# ---------------------------------------------------------------------------

class _ValidatingBoundary:
    """Delegate to the real policy but fail validate_result for one tool."""

    def __init__(self, inner, fail_tool: str):
        self.inner = inner
        self.fail_tool = fail_tool

    def authorize_call(self, context, ledger, tool_name, arguments):
        self.inner.authorize_call(context, ledger, tool_name, arguments)

    def validate_result(self, context, ledger, tool_name, result):
        if tool_name == self.fail_tool:
            raise BoundaryViolationError(BoundaryDenied(
                code="host_out_of_scope", tool_name=tool_name,
                message="forced failure", host_refs=["host-2"],
            ))
        self.inner.validate_result(context, ledger, tool_name, result)


def test_failed_result_validation_never_reaches_ledger_or_traces(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        events = []
        gateway = _gateway(store, boundary=_ValidatingBoundary(_policy(), "query_process_activities"), events=events)
        ledger = InvestigationToolLedger()
        with pytest.raises(BoundaryViolationError):
            gateway.invoke("query_process_activities", {}, _context(), ledger)
        assert ledger.query_results == []
        assert ledger.traces == []
        assert ledger.authorized_activity_refs == []
        denial_events = [item for item in events if item[0] == "tool_error"]
        assert denial_events, "boundary denial must be observable"
        assert denial_events[0][2]["error_code"] == "host_out_of_scope"
    finally:
        store.close()


def test_shared_entity_timeline_includes_other_hosts(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        gateway = _gateway(store)
        ledger = InvestigationToolLedger()
        gateway.invoke("query_network_activities", {}, _context(), ledger)
        result = gateway.invoke("explore_entity", {"entity_ref": ENDPOINT}, _context(), ledger)
        hosts = {activity.host_ref for activity in result.timeline}
        assert hosts == {"host-1", "host-2"}
        assert result.out_of_scope_relations == []
        all_relations = result.resolved_relations + result.candidate_relations
        assert all_relations
        assert all(r.resolution_status == "resolved" for r in result.resolved_relations)
        assert all(r.resolution_status != "resolved" for r in result.candidate_relations)
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Every registered tool passes the same port
# ---------------------------------------------------------------------------

class _RecordingBoundary:
    def __init__(self, inner):
        self.inner = inner
        self.authorized: list[str] = []
        self.validated: list[str] = []

    def authorize_call(self, context, ledger, tool_name, arguments):
        self.authorized.append(tool_name)
        self.inner.authorize_call(context, ledger, tool_name, arguments)

    def validate_result(self, context, ledger, tool_name, result):
        self.validated.append(tool_name)
        self.inner.validate_result(context, ledger, tool_name, result)


def test_every_tool_passes_the_boundary_port_and_unknown_tools_are_rejected(tmp_path: Path):
    store = _seed(tmp_path)
    try:
        recording = _RecordingBoundary(_policy())
        gateway = _gateway(store, boundary=recording)
        ledger = InvestigationToolLedger()

        gateway.invoke("query_process_activities", {}, _context(), ledger)
        gateway.invoke("query_network_activities", {}, _context(), ledger)
        ref = ledger.authorized_activity_refs[0]
        gateway.invoke("explore_entity", {"entity_ref": ENDPOINT}, _context(), ledger)
        gateway.invoke("get_raw_records", {"activity_refs": [ref]}, _context(), ledger)
        gateway.invoke(
            "calculate_activity_metrics",
            {"operation": "process_tree", "activity_refs": [ref]}, _context(), ledger,
        )
        exercised = {
            "query_process_activities", "query_network_activities", "explore_entity",
            "get_raw_records", "calculate_activity_metrics",
        }
        assert exercised <= set(recording.authorized)
        assert exercised <= set(recording.validated)

        with pytest.raises(KeyError):
            gateway.invoke("request_scope_expansion", {}, _context(), ledger)

        # A denying port blocks the remaining domain tools too: none of the
        # registered tools can bypass the port.
        class _DenyAll:
            def authorize_call(self, context, ledger, tool_name, arguments):
                raise BoundaryViolationError(BoundaryDenied(
                    code="host_out_of_scope", tool_name=tool_name, message="denied",
                ))

            def validate_result(self, context, ledger, tool_name, result):
                raise AssertionError("validate must not run after authorize denied")

        deny_gateway = _gateway(store, boundary=_DenyAll())
        for tool in InvestigationToolGateway.tool_names:
            if tool in {"get_raw_records", "calculate_activity_metrics"}:
                arguments = {"activity_refs": [ref], "operation": "process_tree"}
            elif tool == "explore_entity":
                arguments = {"entity_ref": ENDPOINT}
            else:
                arguments = {}
            with pytest.raises(BoundaryViolationError):
                deny_gateway.invoke(tool, arguments, _context(), InvestigationToolLedger())
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Production middleware: server identity, structured denial feedback and budget.
# ---------------------------------------------------------------------------


def _spoofed_alert_state():
    state = initialize_state({
        "File_id": "file-a", "File_hash": "a" * 64, "File_path": "/tmp/a",
        "Sub_asset": "host-1", "tenant_id": "spoofed-tenant", "run_id": "spoofed-run",
    })
    state.scope = Scope(host_ids=["host-1"], start_time=WINDOW_START, end_time=WINDOW_END)
    return state


def test_runtime_uses_server_identity_and_returns_structured_denials(tmp_path):
    state = _spoofed_alert_state()
    model = scripted_model(
        [("get_raw_records", {"activity_refs": ["not-authorized"]})],
        [("query_process_activities", {"host_refs": ["host-2"]})],
    )
    store = seed_store(tmp_path)
    try:
        data = SQLiteInvestigationDataAdapter(store)
        runner = scripted_runner(state, model=model, data=data, tenant_id=TENANT, run_id=RUN)
        with patch.object(data, "get_raw_record", wraps=data.get_raw_record) as raw:
            result = runner.run(state)
            raw.assert_not_called()
    finally:
        store.close()
    denied, = [m for m in model.seen[1] if isinstance(m, ToolMessage)]
    assert denied.status == "error" and denied.tool_call_id == "call-0-0"
    assert json.loads(denied.content)["error_code"] == "reference_not_authorized"
    # After a denial the model can retry with a valid query. A different host is allowed.
    query, = result.tool_ledger.query_results
    assert (query.tenant_id, query.case_id, query.run_id) == (TENANT, state.case_id, RUN)
    assert {row.host_ref for row in query.activities} == {"host-2"}
    assert not result.tool_ledger.raw_record_results
    assert result.finished


def test_tool_budget_is_enforced_without_invoking_the_gateway():
    state = _spoofed_alert_state()
    state.budget.max_tool_calls = 0
    model = scripted_model([("query_process_activities", {})])
    with patch.object(InvestigationToolGateway, "invoke", autospec=True) as invoke:
        result = scripted_runner(state, model=model).run(state)
        invoke.assert_not_called()
    denied, = [m for m in model.seen[1] if isinstance(m, ToolMessage)]
    payload = json.loads(denied.content)
    assert denied.status == "error" and payload["error_type"] == "BudgetDenied"
    assert payload["error_dimension"] == "tool_calls"
    assert result.finished and result.budget.tool_calls_used == 0
    assert not result.tool_ledger.query_results


# ---------------------------------------------------------------------------
# Intake and configuration
# ---------------------------------------------------------------------------

def test_intake_rejects_multi_host_and_missing_host():
    with pytest.raises(ValueError):
        initialize_state({
            "File_hash": "a" * 64, "File_path": "/tmp/a",
            "Sub_asset": ["host-1", "host-2"],
        })
    with pytest.raises(ValueError):
        initialize_state({"File_hash": "a" * 64, "File_path": "/tmp/a"})
    state = initialize_state({
        "File_hash": "a" * 64, "File_path": "/tmp/a", "Sub_asset": "host-1",
        "discovery_time": 1776914444221,
    })
    assert state.scope.host_ids == ["host-1"]
    # Intake anchors seed the authorized entity set.
    assert "host:host-1" in state.tool_ledger.authorized_entity_refs


def test_intake_does_not_set_a_case_time_limit():
    raw = {
        "File_hash": "a" * 64, "File_path": "/tmp/a", "Sub_asset": "host-1",
        "discovery_time": 1776914444221,
    }
    default_state = initialize_state(raw)
    assert default_state.scope.start_time is None
    assert default_state.scope.end_time is None


def test_runtime_exposes_queries_without_obsolete_flow_controls():
    names = scripted_runner(_spoofed_alert_state()).planner_configuration["tool_names"]
    assert "query_process_activities" in names
    assert "request_scope_expansion" not in names
    assert "finish_investigation" not in names
