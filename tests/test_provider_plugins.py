"""Host contract tests also run against a separately installed, unchanged example wheel."""
from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import time

from fastapi.testclient import TestClient
import pytest

from threat_agent.bootstrap import demo, plugins, workbench_bindings as wb
from threat_agent.bootstrap.middleware_bindings import investigation_gateway_tools
from threat_agent.bootstrap.settings import AppSettings
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import InvestigationToolLedger, RunExecutionOutcome, Scope, ToolRuntimeContext
from threat_agent.judgment.adapters.investigation_tools import InvestigationToolGateway
from threat_agent.judgment.application.data_tool_planner import investigation_tools
from threat_agent.judgment.application.tool_registry import BUILTINS, ToolRegistry
from threat_agent.plugins.v1 import DataQueryFailed, StrictModel

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "standalone_provider"
TOOL = "query_export_totals"


@pytest.fixture
def settings(tmp_path, monkeypatch):
    installed = os.environ.get("SECAGENT_TEST_PLUGIN_PATH")
    if installed:
        monkeypatch.syspath_prepend(installed)
    else:
        # Real entry point discovery without a build backend or network access in CI.
        dist = tmp_path / "secagent_example-1.0.dist-info"
        dist.mkdir()
        (dist / "METADATA").write_text("Name: secagent-example\nVersion: 1.0\n", encoding="utf-8")
        (dist / "entry_points.txt").write_text(
            "[secagent.providers.v1]\ntraining = secagent_example:connect\n"
            "[secagent.tools.v1]\nexports = secagent_example.exports:tools\n", encoding="utf-8")
        monkeypatch.syspath_prepend(str(EXAMPLE))
        monkeypatch.syspath_prepend(str(tmp_path))
    return AppSettings.load(env_file=tmp_path / "missing", environ={
        "THREAT_AGENT_DEFAULT_TENANT": "sample",
        "THREAT_AGENT_CHECKPOINT_BACKEND": "memory", "KNOWLEDGE_ADAPTER": "null",
        "SECAGENT_DATA_PROVIDER": "training", "SECAGENT_TOOL_PACKS": "exports",
        "DEMO_RUNTIME_STORE_PATH": str(tmp_path / "runtime.db"),
        "DEMO_DATA_STORE_PATH": str(tmp_path / "reference.db"),
        "WORKBENCH_ALERT_ACTIVITY_STORE_PATH": str(tmp_path / "activities.db"),
        "THREAT_AGENT_INTAKE_STATE_PATH": str(tmp_path / "watermark.db"),
    })


def _gateway(data, registry):
    ids = dict(tenant_id="sample", case_id="case-1", run_id="run-1")
    context = ToolRuntimeContext(**ids, scope=Scope(host_ids=["report-host"]))
    gateway = InvestigationToolGateway(data, SingleHostBoundaryPolicy(**ids), registry=registry)
    return gateway, context, InvestigationToolLedger()


def test_independent_plugin_through_workbench(settings, monkeypatch):
    requests = []

    def controlled_run(self, request, **kwargs):
        requests.append((request, self.investigation_data, self.registry))
        return RunExecutionOutcome(result_summary="controlled")

    monkeypatch.setattr(wb.AlertExecution, "execute", controlled_run)
    with demo.workbench_application(settings) as app, TestClient(app) as client:
        assert client.get("/api/data/sources").json()["sources"][0]["count"] == 4
        assert len(client.get("/api/data/sources/file").json()["records"]) == 4
        assert client.get("/api/events/ref:local").status_code == 404
        assert client.post("/api/investigations", json={
            "reference_dataset_id": "local", "profile_id": "default",
        }).status_code == 404
        first = client.get("/api/events?limit=1").json()
        second = client.get("/api/events", params={"cursor": first["next_cursor"], "limit": 1}).json()
        assert second["next_cursor"] is None
        a, b = first["events"][0], second["events"][0]
        assert a["title"] == "报表/甲" and b["title"] == "报表/乙"
        assert a["case_id"] != b["case_id"]
        event = a["event_id"]
        base = "/api/events/" + event
        assert "launchExternal" in client.get("/workbench/events").text
        detail = client.get("/workbench/events/" + event)
        assert detail.status_code == 200 and "相关活动 · 2 条" in detail.text
        assert client.get(base + "/graph").status_code == 404
        page = client.get(base + "/activities?page=2&page_size=1").json()
        assert page["total_filtered"] == 2 and page["records"][0]["operation"] == "write"
        assert client.get(base + "/activities?q=create").json()["total_filtered"] == 1
        assert client.post(base + "/alerts/" + b["alert_id"] + "/investigate").status_code == 404
        response = client.post(base + "/alerts/" + a["alert_id"] + "/investigate",
                               json={"Sub_asset": "forged"})
        assert response.status_code == 202
        assert client.post("/api/intake", json={"alert": {
            "File_path": "/tmp/example", "File_hash": "f" * 64, "Sub_asset": "manual",
        }}).status_code == 202
        for _ in range(100):
            if len(requests) == 2 and client.get(base).json()["latest_status"] == "completed":
                break
            time.sleep(.02)
        assert len(requests) == 2
        request, data, registry = next(item for item in requests if item[0].case_id == a["case_id"])
        assert request.alert["Sub_asset"] == "report-host"
        assert TOOL in registry.names and data is not None
        assert client.get(base).json()["latest_run_id"] == response.json()["run_id"]
        assert client.get("/api/events/" + b["event_id"]).json()["run_count"] == 0
        assert len(client.get("/api/events").json()["events"]) == 2
    assert not settings.demo.data_store_path.exists()
    assert not settings.workbench.alert_activity_store_path.exists()


def test_installed_tool_is_discoverable_validated_traced_and_isolated(settings):
    with plugins.installed_plugins(settings) as (provider, registry):
        assert TOOL not in BUILTINS.names
        assert TOOL in {item.name for item in investigation_tools(registry)}
        gateway, context, ledger = _gateway(provider.data, registry)
        tools = {item.name: item for item in investigation_gateway_tools(gateway, context, ledger)}
        assert "tool_input_rejected" in tools[TOOL].invoke({"tenant_id": "other"})
        result = tools[TOOL].invoke({"host": "report-host"})
        assert result["evidence_status"] == "context_only" and result["values"]["count"] == 2
        assert ledger.traces[-1].tool_name == TOOL
        assert not ledger.query_results and not ledger.authorized_activity_refs
        query = gateway.invoke("query_file_activities", {"limit": 1}, context, ledger)
        assert query.execution_boundary.next_cursor == "1"
        assert len(query.evidence_references) == 1
        refs = ledger.authorized_activity_refs
        assert refs == ["file-0-0"]
        raw = gateway.invoke("get_raw_records", {"activity_refs": refs}, context, ledger)
        assert raw.records[0].activity_ref == refs[0]
        other, *_ = _gateway(provider.data, BUILTINS)
        with pytest.raises(KeyError):
            other.invoke(TOOL, {}, context, ledger)


def test_registration_and_failures_are_bounded(settings):
    class BadArgs(StrictModel):
        run_id: str

    def fail(*args):
        raise RuntimeError("driver-token")

    with plugins.installed_plugins(settings) as (provider, registry):
        spec = registry.extensions[TOOL]
        for name in ("get_raw_records", "load_skill", "finish_investigation", "invalid-name"):
            with pytest.raises(ValueError):
                ToolRegistry([replace(spec, name=name)])
        with pytest.raises(ValueError, match="Duplicate"):
            ToolRegistry([spec, spec])
        with pytest.raises(ValueError, match="server-owned"):
            ToolRegistry([replace(spec, input_model=BadArgs)])
        gateway, context, ledger = _gateway(provider.data, ToolRegistry([replace(spec, execute=fail)]))
        with pytest.raises(DataQueryFailed) as err:
            gateway.invoke(TOOL, {"host": "h"}, context, ledger)
        assert "driver-token" not in str(err.value) and not ledger.traces


def test_provider_failure_does_not_show_local_data_or_secrets(settings, monkeypatch):
    with plugins.installed_plugins(settings) as (provider, _):
        monkeypatch.setattr(plugins, "_load", lambda group, *_: provider if "providers" in group else [])
        with demo.workbench_application(settings) as app, TestClient(app) as client:
            record = client.get("/api/events").json()["events"][0]
            reader = provider.browser
            reader.alerts[0] = reader.alerts[0].model_copy(update={"tenant_id": "other"})
            # A provider can expose multiple source partitions. An old key cannot
            # be used to launch a different record even if the source ID matches.
            newer = client.get("/api/events").json()["events"][0]
            assert newer["case_id"] != record["case_id"]
            assert client.get("/api/events/" + record["event_id"]).status_code == 404

            def broken(*args):
                raise RuntimeError("driver-token")

            monkeypatch.setattr(reader, "summarize", broken)
            failed = client.get("/api/data/sources")
            assert failed.status_code == 503 and "driver-token" not in failed.text
            assert not settings.demo.data_store_path.exists()


def test_provider_lifecycle_and_version_gate(settings, monkeypatch):
    with plugins.installed_plugins(settings) as (sample, _):
        closed = []
        provider = replace(sample, close=lambda: closed.append(True))
        monkeypatch.setattr(plugins, "_load", lambda group, *_: provider if "providers" in group else [])
        with plugins.installed_plugins(settings):
            assert not closed
        provider = replace(provider, api_version=2)
        with pytest.raises(ValueError, match="Unsupported provider API"):
            with plugins.installed_plugins(settings):
                pytest.fail("Incompatible adapter accepted")
        assert closed == [True, True]


def test_missing_package_never_falls_back_to_local(tmp_path):
    cfg = AppSettings.load(env_file=tmp_path / "missing", environ={"SECAGENT_DATA_PROVIDER": "missing"})
    assert cfg.demo.runtime_store_path.parent.name == "missing"
    with pytest.raises(ValueError, match="exactly one"):
        with plugins.installed_plugins(cfg):
            pytest.fail("Missing source accepted")
    with pytest.raises(ValueError, match="not been loaded"):
        wb.build_event_service(cfg)


def test_intake_and_checkpoint_reassembly_use_same_plugin(settings, monkeypatch):
    from datetime import datetime, timezone
    from types import SimpleNamespace

    enabled = settings.model_copy(update={"intake": settings.intake.model_copy(update={"enabled": True})})
    queued = []
    with plugins.installed_plugins(enabled) as (provider, registry):
        events = wb.build_event_service(enabled, investigation_data=provider.data, browser=provider.browser)
        service = wb.build_run_service(enabled, investigation_data=provider.data, registry=registry)
        monkeypatch.setattr(wb.AlertExecution, "execute", lambda self, request, **kw: (
            queued.append(request) or RunExecutionOutcome()
        ))
        connector = wb.build_alert_intake(enabled, service, provider.data)
        connector._clock = lambda: datetime(2026, 1, 1, 1, tzinfo=timezone.utc)
        try:
            report = connector.poll_once()
            assert len(report.created_run_ids) == 1
            assert not connector.poll_once().created_run_ids
            run = report.created_run_ids[0]
            for _ in range(100):
                if not service.is_run_active(run):
                    break
                time.sleep(.02)
            card = events.list_events()[1]
            assert queued[0].case_id == card["case_id"] and card["latest_run_id"] == run
            assert events.event_for_run(run) == card["event_id"]
            monkeypatch.setattr(wb, "assemble_investigation_run",
                                lambda store, **kw: SimpleNamespace(store=store, **kw))
            debug = wb.build_debug_service(enabled, service)
            approval = wb.build_approval_service(enabled, service)
            for access in (debug.checkpoints.alert, approval.approvals.alert):
                assembly = access._assemble(queued[0], None)
                assert assembly.store is None and assembly.investigation_data is provider.data
                assert assembly.registry is registry and TOOL in assembly.registry.names
        finally:
            connector.close()
            service.close(wait=True)


def test_scripted_model_follows_business_clue_to_synthetic_raw_record(settings):
    from langchain_core.messages import AIMessage, ToolMessage
    from middleware_harness import ScriptedModel
    from threat_agent.bootstrap.middleware_runtime import MiddlewareJudgmentRunner
    from threat_agent.case_management import initialize_state

    calls = [(TOOL, {"host": "report-host"}), ("query_file_activities", {"limit": 1}),
             ("get_raw_records", {"activity_refs": ["file-0-0"]})]
    messages = [AIMessage(content="", tool_calls=[{
        "name": name, "args": args, "id": f"call-{i}", "type": "tool_call",
    }]) for i, (name, args) in enumerate(calls)]
    messages.append(AIMessage(content="done"))
    with plugins.installed_plugins(settings) as (provider, registry):
        events = wb.build_event_service(settings, investigation_data=provider.data, browser=provider.browser)
        card = events.list_events()[0]
        state = initialize_state(events.scene_alert(card["event_id"], card["alert_id"]))
        gateway, context, ledger = _gateway(provider.data, registry)
        runner = MiddlewareJudgmentRunner(
            model=ScriptedModel(messages=iter(messages)), summarizer_model=ScriptedModel(messages=iter([])),
            gateway=gateway, boundary_policy=gateway.boundary, context=context, ledger=ledger,
            case_budget=state.budget, report_composer=None, settings=settings,
        )
        assert TOOL in runner.planner_configuration["tool_names"]
        result = runner.agent.invoke({"messages": [("user", "核对演练文件活动")]})
        returned = [m for m in result["messages"] if isinstance(m, ToolMessage)]
        assert [trace.tool_name for trace in ledger.traces] == [tool for tool, _ in calls]
        assert "context_only" in str(returned[0].content)
        assert ledger.authorized_activity_refs == ["file-0-0"] and len(ledger.query_results) == 1
        assert len(ledger.raw_record_results) == 1


def test_missing_file_hash_is_browsable_but_not_launchable(settings):
    with plugins.installed_plugins(settings) as (provider, _):
        reader = provider.browser
        reader.alerts[0] = reader.alerts[0].model_copy(update={"file_hash": None})
        events = wb.build_event_service(settings, investigation_data=provider.data, browser=reader)
        record = events.list_events()[0]
        assert "SHA-256" in record["blocked_reason"]
        with pytest.raises(ValueError, match="skipped_unsupported_hash"):
            events.scene_alert(record["event_id"], record["alert_id"])


def test_provider_check_reads_no_model_or_case_and_prints_no_records(settings, monkeypatch):
    summary = plugins.check_provider(settings)
    assert "建案映射通过" in summary and "业务工具 1 个" in summary
    assert "报表/甲" not in summary and "report-host" not in summary
    assert not settings.demo.runtime_store_path.exists()
    assert not settings.workbench.alert_activity_store_path.exists()
    with plugins.installed_plugins(settings) as (provider, _):
        provider.browser.alerts.clear()
        monkeypatch.setattr(plugins, "_load", lambda group, *_: provider if "providers" in group else [])
        assert "未返回告警" in plugins.check_provider(settings)


def test_tool_pack_can_be_enabled_without_a_provider(settings, monkeypatch):
    cfg = settings.model_copy(update={"workbench": settings.workbench.model_copy(update={
        "data_provider": "local",
    })})
    with plugins.installed_plugins(cfg) as (provider, registry):
        assert provider is None and TOOL in registry.names
    disabled = settings.model_copy(update={"workbench": settings.workbench.model_copy(update={
        "data_provider": "local", "tool_packs": (),
    })})
    monkeypatch.setattr(plugins, "_load", lambda *args: pytest.fail("Unexpected discovery"))
    with plugins.installed_plugins(disabled) as (provider, registry):
        assert provider is None and TOOL not in registry.names


def test_provider_tool_evidence_checks_run_identity_and_excludes_source_assessments(settings):
    from threat_agent.plugins.v1 import FileActivityQuery

    with plugins.installed_plugins(settings) as (provider, registry):
        spec = registry.extensions[TOOL]
        result = provider.data.query_file(FileActivityQuery(
            tenant_id="sample", case_id="case-1", run_id="run-1", query_id="business-1",
            scope=Scope(host_ids=[]), limit=2,
        ))
        first, second = result.activities
        first.extension["source_event_type"] = "source_assessment"
        spec = replace(spec, name="query_business_files", execute=lambda *_: result)
        gateway, context, ledger = _gateway(provider.data, ToolRegistry([spec]))
        args = {"host": "report-host"}
        result.evidence_references[0].run_id = "unrelated"
        with pytest.raises(DataQueryFailed, match="identity"):
            gateway.invoke(spec.name, args, context, ledger)
        assert not ledger.traces and not ledger.authorized_activity_refs
        result.evidence_references[0].run_id = context.run_id
        verified = gateway.invoke(spec.name, args, context, ledger)
        assert verified.execution_boundary.excluded_assessment_count == 1
        assert [ref.activity_ref for ref in verified.evidence_references] == [second.activity_id]
        assert ledger.authorized_activity_refs == [second.activity_id]


def test_example_uses_only_the_public_api():
    import ast

    for path in (EXAMPLE / "secagent_example").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("threat_agent"):
                assert node.module == "threat_agent.plugins.v1"
            if isinstance(node, ast.Import):
                assert not any(item.name.startswith("threat_agent") for item in node.names)
