"""Feature 15 canonical framework-middleware runtime.

Covers the pieces users perceive on the demo page:

- ``MiddlewareJudgmentRunner`` completes a scripted investigation through
  the CaseGraph-compatible subgraph: typed ledger merged back, report
  published (fallback path with a deliberately ungrounded stub draft),
  runtime events emitted;
- budget exhaustion inside the runner degrades to a report instead of
  failing the run;
- the API starts the one supported runtime and rejects legacy selectors.
"""

from __future__ import annotations

from pathlib import Path
import threading

import pytest

from fastapi.testclient import TestClient
from langchain_core.language_models.fake_chat_models import (
    FakeListChatModel,
    GenericFakeChatModel,
)
from langchain_core.messages import AIMessage
from langchain_core.messages.tool import ToolMessage

from middleware_harness import RUN, TENANT, ScriptedModel, seed_store
from threat_agent.bootstrap.middleware_runtime import MiddlewareJudgmentRunner
from threat_agent.case_management import SingleHostBoundaryPolicy, initialize_state
from threat_agent.contracts import (
    InvestigationRunReadModel,
    Scope,
    ToolRuntimeContext,
)
from threat_agent.data_foundation import SQLiteInvestigationDataAdapter
from threat_agent.judgment import InvestigationToolGateway
from threat_agent.judgment.application.report_draft import ReportDraft
from threat_agent.contracts.investigation import CandidateVerdict
from threat_agent.presentation import InMemoryCaseReadStore, InMemoryDemoComparisonStore
from threat_agent.presentation.api.routes import create_app

SCRIPT = [
    ("query_process_activities", {}),
    ("query_network_activities", {}),
]


class _StubComposer:
    """Composer whose draft cites a nonexistent reference: the grounding
    validator must reject it and the pipeline must publish the fallback."""

    model_name = "stub-composer"

    def compose_draft(self, state):
        return ReportDraft(
            verdict=CandidateVerdict(
                level="confirmed_malicious",
                threat_type="backdoor_c2",
                summary="stub draft",
                supporting_refs=["activity-does-not-exist"],
            ),
            executive_summary="stub draft",
        )

    def rejudge(self, state, previous_draft, issues, *, attempt):
        return previous_draft


def test_runner_enforces_configured_planner_token_budget(tmp_path: Path):
    from threat_agent.bootstrap.settings import AppSettings

    settings = AppSettings.load(
        env_file=tmp_path / "missing.env",
        environ={"JUDGMENT_MAX_TOTAL_TOKENS": "50"},
    )
    store = seed_store(tmp_path)
    try:
        state = _state()
        events = []
        model = ScriptedModel(messages=iter([
            AIMessage(
                content="", tool_calls=[{
                    "name": "query_process_activities", "args": {},
                    "id": "call-tokens", "type": "tool_call",
                }],
                usage_metadata={"input_tokens": 40, "output_tokens": 20, "total_tokens": 60},
            ),
            AIMessage(content="should not be reached"),
        ]))
        runner = _runner(
            store, state, model, FakeListChatModel(responses=["摘要"]),
            state.budget, events, settings=settings,
        )
        result = runner.run(state)
        assert result.finished is True
        assert any(details.get("error_dimension") == "total_tokens"
                   for _kind, _message, details in events)
    finally:
        store.close()


def test_runner_warns_when_configured_token_budget_lacks_usage(tmp_path: Path):
    from threat_agent.bootstrap.settings import AppSettings

    settings = AppSettings.load(
        env_file=tmp_path / "missing.env",
        environ={"JUDGMENT_MAX_TOTAL_TOKENS": "50"},
    )
    store = seed_store(tmp_path)
    try:
        state = _state()
        events = []
        runner = _runner(
            store, state, ScriptedModel(messages=iter([AIMessage(content="done")])),
            FakeListChatModel(responses=["摘要"]), state.budget, events, settings=settings,
        )
        assert runner.run(state).finished is True
        assert any(details.get("error_type") == "TokenUsageUnavailable"
                   for _kind, _message, details in events)
    finally:
        store.close()


def _runner(store, state, model, summarizer, budget, events, settings=None, stop_event=None, data=None, composer=None):
    policy = SingleHostBoundaryPolicy(
        tenant_id=TENANT, case_id=state.case_id, run_id=RUN
    )
    context = ToolRuntimeContext(
        tenant_id=TENANT, case_id=state.case_id, run_id=RUN,
        scope=Scope(host_ids=["host-1"]),
    )
    return MiddlewareJudgmentRunner(
        model=model,
        summarizer_model=summarizer,
        gateway=InvestigationToolGateway(
            data if data is not None else SQLiteInvestigationDataAdapter(store), policy
        ),
        boundary_policy=policy,
        context=context,
        ledger=state.tool_ledger,
        case_budget=budget,
        report_composer=composer if composer is not None else _StubComposer(),
        settings=settings,
        emit=lambda kind, message, details=None: events.append(
            (kind, message, details or {})
        ),
        context_window_tokens=800,
        recursion_limit=100,
        stop_event=stop_event,
    )


def _state():
    state = initialize_state({
        "File_id": "file-a", "File_hash": "a" * 64, "File_path": "/tmp/a",
        "Sub_asset": "host-1",
    })
    state.scope = Scope(host_ids=["host-1"])
    return state


def _script_model():
    return ScriptedModel(messages=iter([
        *[
            AIMessage(content="", tool_calls=[{
                "name": name, "args": dict(arguments),
                "id": f"call-{index}", "type": "tool_call",
            }])
            for index, (name, arguments) in enumerate(SCRIPT)
        ],
        AIMessage(content="done"),
    ]))


def test_controlled_agent_can_follow_cross_source_candidates_to_raw_record(tmp_path: Path):
    from datetime import datetime, timezone
    from pydantic import Field
    from threat_agent.contracts import UnknownFileAlert
    from threat_agent.data_foundation import SQLiteAlertStore, SituationalAwarenessDataAdapter
    from threat_agent.data_foundation.adapters.global_refs import qualify
    from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
    from threat_agent.contracts import ReportStatement

    class RecordingModel(ScriptedModel):
        seen: list = Field(default_factory=list)

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            self.seen.append(list(messages))
            return super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)

    class CitedComposer:
        model_name = "controlled-composer"

        def compose_draft(self, state):
            network = next(
                activity for query in state.tool_ledger.query_results for activity in query.activities
                if activity.activity_type == "network"
            )
            return ReportDraft(
                verdict=CandidateVerdict(
                    level="insufficient_evidence", threat_type="unknown",
                    summary="已观察到连接，是否恶意仍需判断。",
                    supporting_refs=[network.activity_id],
                ),
                executive_summary="调查返回了一条网络连接记录。",
                key_evidence=[ReportStatement(
                    statement_id="network-1", text="查询返回了一条网络连接记录。",
                    supporting_refs=[network.activity_id],
                )],
            )

        def rejudge(self, state, previous_draft, issues, *, attempt):
            return previous_draft

    store = seed_store(tmp_path)
    alerts = SQLiteAlertStore(store.path, check_same_thread=False)
    try:
        alerts.upsert_alert(UnknownFileAlert(
            tenant_id="source-b", source_system="sensor", source_record_id="alert-b",
            host_ref="host-2", detected_at=datetime(2026, 4, 23, tzinfo=timezone.utc),
        ))
        process_ref = "process:host-1:10:1776914444000"
        calls = [
            ("query_related_alerts", {}),
            ("query_process_activities", {"host_refs": ["host-1"]}),
            ("explore_entity", {"entity_ref": qualify(TENANT, "edr-process", process_ref)}),
            ("query_network_activities", {"process_refs": [qualify(TENANT, "edr-network", process_ref)]}),
            ("get_raw_records", {"activity_refs": [qualify(TENANT, "edr-network", "activity-n1")]}),
        ]
        model = RecordingModel(messages=iter([
            *(AIMessage(content="", tool_calls=[{
                "name": name, "args": arguments, "id": f"call-{index}", "type": "tool_call",
            }]) for index, (name, arguments) in enumerate(calls)),
            AIMessage(content="done"),
        ]))
        state = _state()
        data = SituationalAwarenessDataAdapter(
            SQLiteUnifiedInvestigationDataAdapter(store), alerts=alerts.query_alerts,
        )
        events = []
        result = _runner(
            store, state, model, FakeListChatModel(responses=["摘要"]),
            state.budget, events, data=data, composer=CitedComposer(),
        ).run(state)
        assert result.finished is True
        assert [trace.tool_name for trace in result.tool_ledger.traces] == [name for name, _ in calls]
        assert result.tool_ledger.raw_record_results[0].records[0].source_record_id == "n1"
        visible_tool_messages = [
            message for batch in model.seen for message in batch
            if isinstance(message, ToolMessage) and message.name == "explore_entity"
        ]
        assert visible_tool_messages
        assert '"source_alias_candidates"' in visible_tool_messages[-1].content
        assert qualify(TENANT, "edr-network", process_ref) in visible_tool_messages[-1].content
        # The controlled composer cites an actually retrieved record; this
        # exercises the report gate without making a maliciousness claim.
        assert result.investigation_report.publication_status == "grounded"
        assert result.investigation_report.verdict.level.value == "insufficient_evidence"
        assert result.investigation_report.verdict.supporting_refs == [
            result.tool_ledger.raw_record_results[0].records[0].activity_ref,
        ]
        inputs = [details for kind, _, details in events if kind == "model_input"]
        outputs = [details for kind, _, details in events if kind == "model_output"]
        tools = [details for kind, _, details in events if kind == "tool_message"]
        assert inputs and outputs and all(item["capture_version"] == 1 for item in inputs + outputs)
        assert inputs[0]["call_id"] == outputs[0]["call_id"]
        assert outputs[0]["message_batches"][0][0]["tool_calls"][0]["id"] == "call-0"
        assert any(item["tool_stage"] == "end" and item["tool_call_id"] == "call-0" for item in tools)
    finally:
        alerts.close()
        store.close()


def test_alert_context_reaches_planner_as_unverified_clues(tmp_path: Path):
    from threat_agent.case_management.application.alert_intake import map_alert_to_payload
    from threat_agent.contracts import FileHash, UnknownFileAlert

    alert = UnknownFileAlert(
        tenant_id=TENANT, source_system="test-source", source_record_id="alert-1",
        host_ref="host-1", file_path="/tmp/a",
        file_hash=FileHash(algorithm="sha256", digest="a" * 64),
        pid=12, parent_pid=3, process_ref="process-12", process_name="/bin/demo",
    )
    payload, _ = map_alert_to_payload(alert)
    state = initialize_state(payload)
    store = seed_store(tmp_path)
    try:
        runner = _runner(store, state, _script_model(), FakeListChatModel(responses=["摘要"]), state.budget, [])
        briefing = runner._initial_message(state)
        assert '"source_record_id": "alert-1"' in briefing
        assert '"parent_pid": 3' in briefing
        assert '"pid": 12' in briefing
        assert "未经核实" in briefing
        assert state.scope.host_ids == ["host-1"]
    finally:
        store.close()


def test_stop_after_model_response_prevents_tool_and_report(tmp_path: Path):
    from threat_agent.bootstrap.middleware_runtime import RunStopped

    stop_event = threading.Event()

    def script():
        stop_event.set()
        yield AIMessage(content="", tool_calls=[{
            "name": "query_process_activities", "args": {},
            "id": "call-1", "type": "tool_call",
        }])

    store = seed_store(tmp_path)
    try:
        state = _state()
        runner = _runner(store, state, ScriptedModel(messages=script()),
                         FakeListChatModel(responses=["摘要"]), state.budget, [], stop_event=stop_event)
        with pytest.raises(RunStopped):
            runner.run(state)
        assert not runner.ledger.traces
    finally:
        store.close()


def test_runner_completes_and_publishes_fallback_report(tmp_path: Path):
    store = seed_store(tmp_path)
    try:
        state = _state()
        events: list = []
        runner = _runner(
            store, state, _script_model(), FakeListChatModel(responses=["摘要"]),
            state.budget, events,
        )
        result = runner.run(state)
        assert result.finished is True
        # Typed ledger merged back into the returned state.
        assert [t.tool_name for t in result.tool_ledger.traces] == [
            name for name, _ in SCRIPT
        ]
        # Ungrounded stub draft must degrade to the fallback publication.
        assert result.investigation_report is not None
        assert result.investigation_report.verdict.level.value == "insufficient_evidence"
        # Runtime events are observable.
        kinds = [kind for kind, _message, _details in events]
        assert "graph" in kinds
        startup = next(
            details for kind, _m, details in events
            if kind == "graph"
            and details.get("orchestration") == "framework_middleware"
        )
        assert "BudgetMiddleware" in startup["middlewares"]
        config = startup["planner_configuration"]
        assert len(config["system_prompt_sha256"]) == 64 and "load_skill" in config["tool_names"]
        assert [t.tool_call_id for t in result.tool_ledger.traces] == [f"call-{i}" for i in range(len(SCRIPT))]
        assert result.budget.iterations_used == len(SCRIPT) + 1
    finally:
        store.close()


def test_runner_degrades_on_budget_exhaustion_instead_of_failing(tmp_path: Path):
    store = seed_store(tmp_path)
    try:
        state = _state()
        state.budget.max_iterations = 1
        state.budget.max_tool_calls = 1
        events: list = []
        runner = _runner(
            store, state, _script_model(), FakeListChatModel(responses=["摘要"]),
            state.budget, events,
        )
        result = runner.run(state)
        assert result.finished is True
        assert result.investigation_report is not None
        assert len(result.tool_ledger.traces) == 1
        messages = [m for kind, m, d in events if kind == "graph" and d.get("degraded")]
        assert messages, "the degradation ending must be observable in events"
    finally:
        store.close()


def test_runner_can_investigate_another_host(tmp_path: Path):
    store = seed_store(tmp_path)
    try:
        state = _state()
        events: list = []
        model = ScriptedModel(messages=iter([
            AIMessage(content="", tool_calls=[{
                "name": "query_process_activities",
                "args": {"host_refs": ["host-2"]}, "id": "c1", "type": "tool_call",
            }]),
            AIMessage(content="done"),
        ]))
        runner = _runner(
            store, state, model, FakeListChatModel(responses=["摘要"]),
            state.budget, events,
        )
        result = runner.run(state)
        assert result.finished is True
        assert len(result.tool_ledger.traces) == 1
        assert [a.host_ref for a in result.tool_ledger.query_results[0].activities] == ["host-2"]
    finally:
        store.close()


class _FakeRunService:
    def __init__(self):
        self.started: list[tuple[str, str]] = []

    def start(self, dataset_id, profile_id):
        self.started.append((dataset_id, profile_id))
        return "run-1"

    def get_investigation(self, run_id):
        from threat_agent.contracts import InvestigationRun

        return InvestigationRunReadModel(
            run=InvestigationRun(
                tenant_id=TENANT, case_id="case-1", run_id=run_id,
                source_identity="persistent-demo-run-service/framework-middleware",
                status="completed", stage="done",
                graph_thread_id=f"{TENANT}/case-1/{run_id}",
            ),
            reference_dataset_id="ds",
            profile_id="l3",
        )


def test_api_starts_the_framework_runtime_and_rejects_legacy_selector():
    service = _FakeRunService()
    comparisons = InMemoryDemoComparisonStore({})
    app = create_app(InMemoryCaseReadStore(), comparisons, service)
    client = TestClient(app)

    response = client.post("/api/investigations", json={
        "reference_dataset_id": "ds", "profile_id": "l3",
    })
    assert response.status_code == 202
    assert service.started == [("ds", "l3")]

    legacy_selector = client.post("/api/investigations", json={
        "reference_dataset_id": "ds", "profile_id": "l3", "runtime": "middleware",
    })
    assert legacy_selector.status_code == 422

    detail = client.get("/api/investigations/run-1")
    assert detail.status_code == 200
    assert "runtime" not in detail.json()
