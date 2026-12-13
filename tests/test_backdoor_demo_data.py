from attack_lab import generate_backdoor_case
from attack_lab.generate_backdoor_case import FILE_PATH, FILE_SHA256, PARTITION, generate
from fastapi.testclient import TestClient
from threat_agent.bootstrap.settings import AppSettings
from threat_agent.bootstrap.workbench_bindings import WorkbenchEventService
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import InvestigationToolLedger, Scope, ToolRuntimeContext
from threat_agent.data_foundation import SQLiteActivityStore
from threat_agent.data_foundation.adapters.alert_store import SQLiteAlertStore
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from threat_agent.judgment import InvestigationToolGateway
from threat_agent.judgment.application.tool_observation import brief_result
from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api.routes import create_app
from threat_agent.presentation.api.case_graph_projection import project_single_conditions
import json


def test_maintenance_task_reachable_via_asset_query_and_original_record(tmp_path):
    path = tmp_path / "case.sqlite"
    generate(path, tmp_path / "records.jsonl")
    store = SQLiteActivityStore(path)
    try:
        identities = store.list_entities(PARTITION)
        assert any(item.entity_type == "host" and any(a.source_id == "ctrl-02" for a in item.aliases) for item in identities)
        assert not any(item.entity_type == "business_asset" and any(a.source_id == "ctrl-02" for a in item.aliases) for item in identities)
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        from threat_agent.contracts import CandidateVerdict, JudgmentResult
        from threat_agent.response_advisory.adapters import EntityResponseContextAdapter

        judgment = JudgmentResult(
            tenant_id="run", case_id="test", source_identity="test",
            verdict=CandidateVerdict(level="suspicious", threat_type="unknown", summary="test"),
            asserted_host_refs=["ctrl-01"],
        )
        response_context = EntityResponseContextAdapter(data).load(judgment)
        host = response_context.asset_context["hosts"][0]
        assert host["attributes"]["hostname"] == "ctrl-01"
        assert host["attributes"]["os"] == "Linux"
        assert host["requested_ref"] == "ctrl-01"
        assert response_context.asset_context["candidate_assets"] == []
        context = ToolRuntimeContext(tenant_id="run", case_id="test", run_id="test", scope=Scope(host_ids=["ctrl-01"]))
        gateway = InvestigationToolGateway(data, SingleHostBoundaryPolicy(tenant_id="run", case_id="test", run_id="test"))
        ledger = InvestigationToolLedger()
        assets = gateway.invoke("query_asset_activities", {"host_refs": ["ctrl-02"]}, context, ledger)
        approved = next(a for a in assets.activities if a.extension.get("source_data", {}).get("task_id") == "OPS-267")
        by_account = gateway.invoke("query_asset_activities", {"entity_refs": ["user:svc-maint"]}, context, ledger)
        assert any(a.extension.get("source_data", {}).get("task_id") == "OPS-267" for a in by_account.activities)
        assert approved.operation == "approve" and approved.attributes["target"] == "ctrl-02"
        brief = next(a for a in brief_result(assets)["activities"] if a.get("task_id") == "OPS-267")
        assert brief["status"] == "approved" and brief["program"] == "/opt/ops/telemetry-agent"
        assert brief["target"] == "ctrl-02" and brief["valid_until"]
        original = gateway.invoke("get_raw_records", {"activity_refs": [approved.activity_id]}, context, ledger)
        assert original.records[0].payload["data"]["task_id"] == "OPS-267"
        assert not gateway.invoke("query_asset_activities", {"host_refs": ["ctrl-01"]}, context, ledger).activities
    finally:
        store.close()


def test_case_without_application_evidence_does_not_expose_request_or_response(tmp_path, monkeypatch):
    original = generate_backdoor_case.build_dataset
    def without_application_content():
        topology, events = original()
        excluded = {"control_request", "control_response", "application_session_observed"}
        return topology, [event for event in events if event.get("event_type") not in excluded]
    monkeypatch.setattr(generate_backdoor_case, "build_dataset", without_application_content)
    path = tmp_path / "case.sqlite"
    generate(path, tmp_path / "records.jsonl")
    store = SQLiteActivityStore(path)
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        context = ToolRuntimeContext(tenant_id="run", case_id="test", run_id="test", scope=Scope(host_ids=["ctrl-01"]))
        gateway = InvestigationToolGateway(data, SingleHostBoundaryPolicy(tenant_id="run", case_id="test", run_id="test"))
        ledger = InvestigationToolLedger()
        network = gateway.invoke("query_network_activities", {}, context, ledger).activities
        extensions = gateway.invoke("query_extension_activities", {}, context, ledger).activities
        assert any(a.operation == "connect" and a.extension["source_data"].get("session_id") == "conn-25" for a in network)
        assert not any(a.extension.get("source_event_type") in {"control_request", "control_response", "application_session_observed"}
                       for a in [*network, *extensions])
        assert "query_current_identity" not in json.dumps([a.model_dump(mode="json") for a in [*network, *extensions]])
    finally:
        store.close()


def test_isolated_dataset_is_repeatable_and_queryable_through_investigation_tools(tmp_path):
    path, output = tmp_path / "case.sqlite", tmp_path / "records.jsonl"
    report = generate(path, output)
    assert report["records"] >= 70 and report["entities"] >= 100
    assert generate(path, output)["duplicates"] == report["records"]

    alerts = SQLiteAlertStore(path)
    try:
        items = alerts.search_alerts().records
        assert len(items) == 1
        assert items[0].file_path == FILE_PATH and items[0].file_hash.digest == FILE_SHA256
    finally:
        alerts.close()

    store = SQLiteActivityStore(path)
    try:
        partitions = {row[0] for row in store.connection.execute("select distinct tenant_id from raw_records")}
        assert partitions == {PARTITION}
        for table in ("raw_records", "normalized_activities", "entity_identities", "entity_observations", "security_alerts"):
            columns = [row[1] for row in store.connection.execute(f"pragma table_info({table})") if row[2].upper() == "TEXT"]
            for column in columns:
                assert store.connection.execute(f"select count(*) from {table} where lower({column}) like '%backdoor%'").fetchone()[0] == 0
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        settings = AppSettings.load(env_file=tmp_path / "missing.env", environ={
            "WORKBENCH_ALERT_ACTIVITY_STORE_PATH": str(path),
            "THREAT_AGENT_API_KEY": "test-key", "MODEL_NAME": "test-model",
        })
        client = TestClient(create_app(InMemoryCaseReadStore(), event_service=WorkbenchEventService(settings, investigation_data=data)))
        graph_alerts = client.get("/api/data/graph-alerts")
        assert graph_alerts.status_code == 200
        assert [a["file_path"] for a in graph_alerts.json()["alerts"]] == [FILE_PATH]
        context = ToolRuntimeContext(tenant_id="run", case_id="test", run_id="test", scope=Scope(host_ids=["ctrl-01"]))
        gateway = InvestigationToolGateway(data, SingleHostBoundaryPolicy(tenant_id="run", case_id="test", run_id="test"))
        ledger = InvestigationToolLedger()
        hosts = gateway.invoke("search_entities", {"text": "ctrl-01", "entity_type": "host"}, context, ledger)
        assert len(hosts.entities) == 1
        files = gateway.invoke("query_file_activities", {}, context, ledger).activities
        target = [a for a in files if a.path == FILE_PATH]
        assert {a.operation for a in target} >= {"create", "execute"}
        assert any(a.content_digest == FILE_SHA256 for a in target)

        processes = gateway.invoke("query_process_activities", {}, context, ledger).activities
        run = next(a for a in processes if a.executable == FILE_PATH and a.parent_process_ref)
        daemon = next(a for a in processes if a.executable == FILE_PATH and a.extension["source_data"].get("service_ref"))
        child = next(a for a in processes if a.executable == "/usr/bin/id")
        assert child.parent_process_ref == daemon.process_ref
        assert (child.observed_at - run.observed_at).total_seconds() > 24 * 3600
        services = gateway.invoke("query_service_activities", {}, context, ledger).activities
        assert {a.operation for a in services} == {"define", "enable", "start"}
        network = gateway.invoke("query_network_activities", {}, context, ledger).activities
        assert any(a.process_ref == daemon.process_ref and a.extension["source_data"].get("remote_ip") == "198.51.100.42" for a in network)
        target_network = [a for a in network if a.process_ref == daemon.process_ref and a.extension["source_data"].get("remote_ip") == "198.51.100.42"]
        assert (max(a.observed_at for a in target_network) - min(a.observed_at for a in target_network)).total_seconds() > 24 * 3600
        assert any(a.extension["source_data"].get("remote_ip") == "203.0.113.56" and a.extension["source_data"].get("remote_port") == 443 for a in network)
        auth = gateway.invoke("query_authentication_activities", {}, context, ledger).activities
        assert run.host_ref in {a.host_ref for a in auth}
        assert any(a.extension["source_data"].get("session_id") == "ops-241" for a in auth)
        assert len({a.host_ref for a in auth}) == 2

        extensions = gateway.invoke("query_extension_activities", {}, context, ledger).activities
        request = next(a for a in extensions if a.extension.get("source_event_type") == "control_request")
        response = next(a for a in extensions if a.extension.get("source_event_type") == "control_response")
        assert request.extension["source_data"]["request_id"] == response.extension["source_data"]["request_id"] == "req-25"
        request_data = request.extension["source_data"]
        assert request_data["child_process_ref"] == child.extension["source_reference_values"]["process_ref"]
        assert child.extension["source_data"]["request_id"] == request_data["request_id"]
        assert any(a.extension["source_data"].get("session_id") == request_data["session_id"] for a in target_network)
        trace = next(a for a in target_network if a.extension.get("source_event_type") == "application_session_observed")
        assert trace.operation == "observe" and trace.extension["source_data"]["evidence_origin"] == "application_trace"
        assert trace.extension["source_data"]["session_id"] == request_data["session_id"]
        assert trace.extension["source_data"]["content"]["request_id"] == request_data["request_id"]
        trace_raw = gateway.invoke("get_raw_records", {"activity_refs": [trace.activity_id]}, context, ledger)
        assert trace_raw.records[0].payload["data"]["evidence_origin"] == "application_trace"
        raw = gateway.invoke("get_raw_records", {"activity_refs": [request.activity_id]}, context, ledger)
        assert raw.records and raw.records[0].payload["data"]["request_id"] == "req-25"
        assert any(a.extension.get("source_event_type") == "maintenance_task" for a in extensions)
        assert any(a.extension.get("source_data", {}).get("task_id") == "OPS-267" for a in extensions)
        task = next(a for a in extensions if a.extension.get("source_data", {}).get("task_id") == "OPS-267")
        assets = gateway.invoke("query_asset_activities", {"host_refs": ["ctrl-02"]}, context, ledger)
        approved = next(a for a in assets.activities if a.extension.get("source_data", {}).get("task_id") == "OPS-267")
        assert approved.raw_record_ref == task.raw_record_ref
        key_activities = [next(a for a in target if a.operation == "create"), run, daemon, child,
                          next(a for a in services if a.operation == "start"),
                          min(target_network, key=lambda a: a.observed_at),
                          max(target_network, key=lambda a: a.observed_at), request, response, task]
        originals = gateway.invoke("get_raw_records", {"activity_refs": [a.activity_id for a in key_activities]}, context, ledger)
        assert {r.activity_ref for r in originals.records} == {a.activity_id for a in key_activities}
        assert all(a.observed_at <= items[0].detected_at for a in [*files, *processes, *services, *network, *auth, *extensions])

        file_hit = next(x for x in gateway.invoke("search_entities", {"text": FILE_PATH, "entity_type": "file"}, context, ledger).entities if x.attributes.get("path") == FILE_PATH)
        hash_hit = next(x for x in gateway.invoke("search_entities", {"text": FILE_SHA256, "entity_type": "file"}, context, ledger).entities if x.attributes.get("path") == FILE_PATH)
        assert hash_hit.entity_ref == file_hit.entity_ref
        assert any(a.operation == "create" for a in gateway.invoke("query_file_activities", {"file_refs": [hash_hit.entity_ref]}, context, ledger).activities)
        explored = gateway.invoke("explore_entity", {"entity_ref": file_hit.entity_ref}, context, ledger)
        assert explored.resolved_relations or explored.candidate_relations
        service_hit = gateway.invoke("search_entities", {"text": "node-helper", "entity_type": "service"}, context, ledger).entities[0]
        rels = data.find_relations("", service_hit.entity_ref)
        assert "served_by" in {r.relation_type for r in rels}
        assert "configured_to_execute" in {r.relation_type for r in rels}
        assert "zone_contains_host" in {r.relation_type for r in data.find_relations("", hosts.entities[0].entity_ref)}
        raw_activities = [json.loads(row[0]) for row in store.connection.execute("select payload_json from normalized_activities")]
        rules = {item["condition"]: item["matches"] for item in project_single_conditions(
            raw_activities, [a.model_dump(mode="json") for a in items])}
        assert rules["未知文件事件"] == [{"host": "ctrl-01", "object": FILE_PATH, "count": 1}]
        assert {item["host"] for item in rules["启用服务"]} == {"ctrl-01", "ctrl-02"}
        assert {item["host"] for item in rules["连接目标端口 443"]} == {"ctrl-01", "ctrl-02"}
        assert sum(item["count"] for item in rules["连接目标端口 443"]) == sum(
            a.operation == "connect" and a.extension["source_data"].get("remote_port") == 443 for a in network
        )
        assert not any(word in output.read_text(encoding="utf-8").lower() for word in ("malicious", "attack_chain", "ground_truth"))
    finally:
        store.close()
