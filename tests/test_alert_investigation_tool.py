from datetime import datetime, timedelta, timezone

import pytest

from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import InvestigationToolLedger, Scope, ToolRuntimeContext, UnknownFileAlert
from threat_agent.data_foundation import (
    DataQueryFailed, SQLiteAlertStore, SituationalAwarenessDataAdapter, UnsupportedDataQuery,
)
from threat_agent.judgment import InvestigationToolGateway
from threat_agent.judgment.application.data_tool_planner import StructuredDataToolPlanner, investigation_tools
from threat_agent.bootstrap.middleware_bindings import investigation_gateway_tools
from threat_agent.bootstrap import demo
from threat_agent.bootstrap.settings import AppSettings
from threat_agent.case_management import initialize_state
from middleware_harness import ScriptedModel, seed_store


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def gateway(data):
    context = ToolRuntimeContext(
        tenant_id="case-tenant", case_id="case", run_id="run",
        scope=Scope(host_ids=["case-host"]),
    )
    return InvestigationToolGateway(data, SingleHostBoundaryPolicy(
        tenant_id="case-tenant", case_id="case", run_id="run",
    )), context, InvestigationToolLedger()


def test_related_alerts_use_real_local_store_with_explicit_filters_and_pagination(tmp_path):
    store = SQLiteAlertStore(tmp_path / "alerts.sqlite")
    try:
        for domain, host, record_id, when in [
            ("a", "host-a", "same", NOW),
            ("b", "host-b", "same", NOW - timedelta(days=90)),
            ("c", "host-b", "third", NOW - timedelta(days=30)),
        ]:
            store.upsert_alert(UnknownFileAlert(
                tenant_id=domain, source_system="sensor", source_record_id=record_id,
                host_ref=host, detected_at=when,
            ))
        data = SituationalAwarenessDataAdapter(alerts=store.query_alerts)
        tool, context, ledger = gateway(data)
        first = tool.invoke("query_related_alerts", {"limit": 2}, context, ledger)
        assert first.returned_count == 2 and first.next_cursor
        second = tool.invoke("query_related_alerts", {"limit": 2, "cursor": first.next_cursor}, context, ledger)
        records = first.records + second.records
        assert {(r.tenant_id, r.host_ref, r.source_system, r.source_record_id) for r in records} == {
            ("a", "host-a", "sensor", "same"), ("b", "host-b", "sensor", "same"),
            ("c", "host-b", "sensor", "third"),
        }
        filtered = tool.invoke("query_related_alerts", {
            "host_refs": ["host-b"], "start_time": (NOW - timedelta(days=40)).isoformat(),
        }, context, ledger)
        assert [r.source_record_id for r in filtered.records] == ["third"]
        assert filtered.query_conditions.host_refs == ["host-b"]
        assert "待验证线索" in filtered.observation
        assert not ledger.authorized_activity_refs and not ledger.query_results
        assert len(ledger.traces) == 3
    finally:
        store.close()


def test_related_alert_query_empty_unsupported_and_failure_are_distinct(tmp_path):
    store = SQLiteAlertStore(tmp_path / "alerts.sqlite")
    try:
        tool, context, ledger = gateway(SituationalAwarenessDataAdapter(alerts=store.query_alerts))
        empty = tool.invoke("query_related_alerts", {}, context, ledger)
        assert empty.returned_count == 0 and "不能证明" in empty.observation
        unsupported, context, ledger = gateway(SituationalAwarenessDataAdapter())
        with pytest.raises(UnsupportedDataQuery):
            unsupported.invoke("query_related_alerts", {}, context, ledger)

        def failed(_query):
            raise TimeoutError("internal connection information")
        broken, context, ledger = gateway(SituationalAwarenessDataAdapter(alerts=failed))
        with pytest.raises(DataQueryFailed) as error:
            broken.invoke("query_related_alerts", {}, context, ledger)
        assert "internal connection information" not in str(error.value)
    finally:
        store.close()


def test_related_alert_tool_is_registered():
    assert "query_related_alerts" in {tool.name for tool in investigation_tools()}
    assert "待验证" in StructuredDataToolPlanner._objective("query_related_alerts")


def test_model_facing_tool_returns_clues_and_explicit_unsupported(tmp_path):
    store = SQLiteAlertStore(tmp_path / "alerts.sqlite")
    try:
        store.upsert_alert(UnknownFileAlert(
            tenant_id="source-partition", source_system="sensor", source_record_id="alert-x",
            host_ref="host-x", detected_at=NOW,
        ))
        gateway_instance, context, ledger = gateway(SituationalAwarenessDataAdapter(alerts=store.query_alerts))
        registered = {t.name: t for t in investigation_gateway_tools(gateway_instance, context, ledger)}
        result = registered["query_related_alerts"].invoke({})
        assert result["records"][0]["source_record_id"] == "alert-x"
        assert result["returned_count"] == 1
        assert "待验证线索" in result["observation"]

        unsupported, context, ledger = gateway(SituationalAwarenessDataAdapter())
        registered = {t.name: t for t in investigation_gateway_tools(unsupported, context, ledger)}
        error = registered["query_related_alerts"].invoke({})
        assert error["error"] == "data_capability_unsupported"
        assert "records" not in error
    finally:
        store.close()


def test_default_assembly_queries_local_alert_store_without_implicit_host_limit(tmp_path, monkeypatch):
    activity_store = seed_store(tmp_path)
    alerts = SQLiteAlertStore(activity_store.path)
    try:
        for source_partition, host, record_id in [
            ("source-a", "host-a", "one"), ("source-b", "host-b", "two"),
        ]:
            alerts.upsert_alert(UnknownFileAlert(
                tenant_id=source_partition, source_system="sensor", source_record_id=record_id,
                host_ref=host, detected_at=NOW,
            ))
    finally:
        alerts.close()
    settings = AppSettings.load(env_file=tmp_path / "missing.env", environ={
        "THREAT_AGENT_DEFAULT_TENANT": "case-tenant",
        "THREAT_AGENT_CHECKPOINT_BACKEND": "memory",
        "KNOWLEDGE_ADAPTER": "null",
    })
    for name in ("build_judgment_model", "build_report_model", "build_response_model"):
        monkeypatch.setattr(demo, name, lambda settings: ScriptedModel(messages=iter([])))
    gateways = []
    original_gateway = demo.InvestigationToolGateway

    def capture_gateway(*args, **kwargs):
        instance = original_gateway(*args, **kwargs)
        gateways.append(instance)
        return instance

    monkeypatch.setattr(demo, "InvestigationToolGateway", capture_gateway)
    state = initialize_state({"File_hash": "a" * 64, "File_path": "/tmp/a", "Sub_asset": "case-host"})
    assembly = demo.assemble_investigation_run(
        activity_store, state=state, settings=settings, run_id="run",
    )
    try:
        context = ToolRuntimeContext(
            tenant_id="case-tenant", case_id=state.case_id, run_id="run", scope=state.scope,
        )
        first = gateways[0].invoke("query_related_alerts", {"limit": 1}, context, state.tool_ledger)
        assert first.next_cursor
        second = gateways[0].invoke("query_related_alerts", {
            "limit": 1, "cursor": first.next_cursor,
        }, context, state.tool_ledger)
        assert {(r.tenant_id, r.source_system, r.source_record_id, r.host_ref)
                for r in first.records + second.records} == {
                    ("source-a", "sensor", "one", "host-a"),
                    ("source-b", "sensor", "two", "host-b"),
                }
    finally:
        assembly.close()
