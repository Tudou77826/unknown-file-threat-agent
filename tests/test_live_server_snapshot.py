from __future__ import annotations

import pytest

from attack_lab.capture_live_server import build_snapshot, import_snapshot
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import InvestigationToolLedger, Scope, ToolRuntimeContext
from threat_agent.data_foundation.adapters.activity_store import SQLiteActivityStore
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from threat_agent.judgment import InvestigationToolGateway
from threat_agent.judgment.application.evidence_gate import _activity_capabilities


def _reading(command, *lines):
    return {"command": command, "started_at": "2026-11-15T14:00:00.000Z",
            "finished_at": "2026-11-15T14:00:01.000Z", "lines": list(lines)}


def _readings():
    ps = ["PID PPID COMMAND", "1 0 systemd", "123 1 uvicorn", "200 1 mysqld"]
    return {
        "hostname": _reading("hostname", "sample-server"),
        "before": _reading("ps", *ps),
        "after": _reading("ps", *ps),
        "sockets": _reading("ss", "State Recv-Q Send-Q Local Peer Process",
            'ESTAB 0 0 127.0.0.1:52000 127.0.0.1:3306 users:(("uvicorn",pid=123,fd=4))',
            'ESTAB 0 0 [::ffff:127.0.0.1]:3306 [::ffff:127.0.0.1]:52000 users:(("mysqld",pid=200,fd=9))'),
        "listeners": _reading("ss -lntp",
            'LISTEN 0 128 127.0.0.1:18080 0.0.0.0:* users:(("uvicorn",pid=123,fd=3))',
            'LISTEN 0 128 *:3306 *:* users:(("mysqld",pid=200,fd=3))'),
        "executables": _reading("ls -l",
            'lrwx 1 user user 0 Nov 15 00:00 /proc/123/exe -> /usr/bin/python3.11',
            'lrwx 1 root root 0 Nov 15 00:00 /proc/200/exe -> /usr/sbin/mysqld'),
    }


def test_real_snapshot_observations_reach_graph_queries_and_original_lines(tmp_path):
    snapshot = build_snapshot("server", 3306, _readings(), "capture1")
    path = tmp_path / "snapshot.sqlite"
    report = import_snapshot(snapshot, path)
    assert report["imported"] == 6
    assert import_snapshot(snapshot, path)["duplicates"] == 6

    store = SQLiteActivityStore(path)
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        context = ToolRuntimeContext(tenant_id="run", case_id="case", run_id="run", scope=Scope(host_ids=[]))
        gateway = InvestigationToolGateway(data, SingleHostBoundaryPolicy(tenant_id="run", case_id="case", run_id="run"))
        ledger = InvestigationToolLedger()
        found = gateway.invoke("search_entities", {"text": "uvicorn", "entity_type": "process"}, context, ledger)
        assert len(found.entities) == 1
        process = found.entities[0]
        assert process.attributes["process_name"] == "uvicorn"
        assert process.attributes["executable"] == "/usr/bin/python3.11"
        assert "started_at" not in process.attributes
        detail = gateway.invoke("explore_entity", {"entity_ref": process.entity_ref}, context, ledger)
        kinds = {r.relation_type for r in detail.candidate_relations + detail.resolved_relations}
        assert {"observed_peer", "observed_connection", "observed_executable", "listens_on"} <= kinds
        process_result = gateway.invoke("query_process_activities", {"operations": ["observe"]}, context, ledger)
        assert len(process_result.activities) == 3
        assert all(not _activity_capabilities(a) for a in process_result.activities)
        result = gateway.invoke("query_network_activities", {}, context, ledger)
        connection = next(a for a in result.activities if a.operation == "observe")
        assert connection.direction == "unknown" and connection.outcome == "unknown"
        assert connection.peer_process_ref and not _activity_capabilities(connection)
        raw = gateway.invoke("get_raw_records", {"activity_refs": [connection.activity_id]}, context, ledger)
        lines = raw.records[0].payload["capture_evidence"][0]["lines"]
        assert len(lines) == 2 and 'pid=123' in lines[0] and 'pid=200' in lines[1]
        peer = gateway.invoke("search_entities", {"text": "mysqld", "entity_type": "process"}, context, ledger).entities[0]
        peer_query = gateway.invoke("query_network_activities", {"process_refs": [peer.entity_ref]}, context, ledger)
        assert any(a.operation == "observe" for a in peer_query.activities)
    finally:
        store.close()


def test_snapshot_rejects_unpaired_or_changed_processes():
    readings = _readings()
    readings["sockets"]["lines"] = readings["sockets"]["lines"][:-1]
    with pytest.raises(ValueError, match="no matching two-sided"):
        build_snapshot("server", 3306, readings, "capture1")
    readings = _readings()
    readings["after"]["lines"][-1] = "200 1 other"
    with pytest.raises(ValueError, match="no matching two-sided"):
        build_snapshot("server", 3306, readings, "capture1")


def test_demo_role_and_both_socket_endpoints_are_searchable(tmp_path):
    snapshot = build_snapshot("server", 3306, _readings(), "capture-demo")
    process = next(r for r in snapshot["records"] if r["event_type"] == "process_snapshot" and r["data"]["pid"] == 123)
    process["data"].update(simulation=True, demo_role="control", demo_function_ref="simulated-function:control",
                           demo_script_ref="file:demo:component.py", demo_script_path="component.py",
                           demo_script_sha256="abc", demo_service_ref="simulated-service:control",
                           demo_config_ref="file:demo:control.json", demo_config_path="control.json",
                           demo_config_sha256="def")
    process["data"]["host_context"] = {
        "loopback": {"status": "observed", "value": {"IPAddress": "127.0.0.1", "InterfaceIndex": 1, "InterfaceAlias": "loopback"}},
        "firewall": {"status": "observed", "value": [{"Name": "Public", "Enabled": 1}]},
        "account": {"status": "observed", "value": "demo-user"},
    }
    path = tmp_path / "demo.sqlite"
    import_snapshot(snapshot, path)
    store = SQLiteActivityStore(path)
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        functions = data.search_entities({"entity_type": "network_function"}).entities
        assert len(functions) == 1 and functions[0].attributes["simulation"] is True
        relation = data.find_relations("", functions[0].entity_ref)
        assert any(r.relation_type == "simulated_by" and r.resolution_status == "candidate" for r in relation)
        assert any(r.relation_type == "provides_service" for r in relation)
        services = data.search_entities({"entity_type": "service"}).entities
        assert len(services) == 1 and services[0].attributes["simulation"] is True
        assert any(r.relation_type == "served_by" for r in data.find_relations("", services[0].entity_ref))
        configs = data.search_entities({"text": "control.json", "entity_type": "file"}).entities
        assert len(configs) == 1 and configs[0].attributes["digest"] == "def"
        assert any(r.relation_type == "configured_by" for r in data.find_relations("", configs[0].entity_ref))
        controls = data.search_entities({"entity_type": "security_control"}).entities
        assert len(controls) == 1
        assert any(r.relation_type == "host_firewall_profile" and "traffic decision" in r.ambiguity_reason
                   for r in data.find_relations("", controls[0].entity_ref))
        interfaces = data.search_entities({"entity_type": "network_interface"}).entities
        assert len(interfaces) == 1
        assert {r.relation_type for r in data.find_relations("", interfaces[0].entity_ref)} >= {"has_interface", "interface_address"}
        scripts = data.search_entities({"text": "component.py", "entity_type": "file"}).entities
        assert len(scripts) == 1 and scripts[0].attributes["digest"] == "abc"
        assert any(r.relation_type == "invoked_with_script" for r in data.find_relations("", scripts[0].entity_ref))
        endpoints = data.search_entities({"entity_type": "network_endpoint"}).entities
        assert any("52000" in e.display_name for e in endpoints)
        assert any("3306" in e.display_name for e in endpoints)
        assert any(r.relation_type == "observed_communication" for e in endpoints
                   for r in data.find_relations("", e.entity_ref))
    finally:
        store.close()
