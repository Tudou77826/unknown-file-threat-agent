from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from attack_lab.import_entity_capture import import_capture
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import InvestigationToolLedger, Scope, ToolRuntimeContext
from threat_agent.data_foundation.adapters.activity_store import SQLiteActivityStore
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from threat_agent.judgment import InvestigationToolGateway


def _capture_bundle(tmp_path: Path) -> Path:
    bundle = tmp_path / "demo.bundle"
    bundle.mkdir()
    (bundle / "window.txt").write_text("1699999999000\n1700000005000\n", encoding="utf-8")
    root = "/opt/secval-lab/cases/demo"
    lines = [
        f'type=SYSCALL msg=audit(1700000000.100:100): syscall=59 success=yes pid=1234 ppid=1 uid=1000 euid=1000 exe="{root}/worker"',
        'type=EXECVE msg=audit(1700000000.100:100): argc=1 a0="worker"',
        f'type=SYSCALL msg=audit(1700000000.200:101): syscall=257 success=yes a2=241 pid=1234 ppid=1 uid=1000 euid=1000 exe="{root}/worker"',
        f'type=PATH msg=audit(1700000000.200:101): item=0 name="{root}/result.log" nametype=CREATE',
        f'type=SYSCALL msg=audit(1700000000.250:102): syscall=42 success=yes exit=0 a1=7ffd0001 pid=1234 ppid=1 uid=1000 euid=1000 exe="{root}/worker"',
        'type=SOCKADDR msg=audit(1700000000.250:102): saddr=020020FB7F0000010000000000000000',
    ]
    (bundle / "audit.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    row = 'ESTAB 0 0 127.0.0.1:49152 127.0.0.1:8443 users:(("worker",pid=1234,fd=3))'
    (bundle / "conn_poll.log").write_text(
        f"1700000000300\n{row}\n---\n1700000000500\n{row}\n---\n", encoding="utf-8"
    )
    with tarfile.open(bundle / "workspace.tar.gz", "w:gz") as archive:
        data = b""
        info = tarfile.TarInfo("./watch_paths.txt")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return bundle


def test_capture_connects_real_observations_to_graph_tools_and_raw_evidence(tmp_path):
    bundle = _capture_bundle(tmp_path)
    store_path = tmp_path / "capture.sqlite"
    report = import_capture(bundle, store_path, case_id="demo", host_id="lab-capture")
    assert report["imported"] == 4
    assert set(report["domains"]) == {"process", "file", "network"}
    assert import_capture(bundle, store_path, case_id="demo", host_id="lab-capture")["duplicates"] == 4
    with pytest.raises(ValueError, match="different host label"):
        import_capture(bundle, store_path, case_id="demo", host_id="different-label")

    store = SQLiteActivityStore(store_path)
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        context = ToolRuntimeContext(tenant_id="run", case_id="case", run_id="run", scope=Scope(host_ids=[]))
        gateway = InvestigationToolGateway(data, SingleHostBoundaryPolicy(
            tenant_id="run", case_id="case", run_id="run"
        ))
        ledger = InvestigationToolLedger()
        found = gateway.invoke("search_entities", {"text": "worker", "entity_type": "process"}, context, ledger)
        assert len(found.entities) == 1
        process = found.entities[0]
        assert process.attributes["pid"] == 1234
        assert process.attributes["executable"].endswith("/worker")
        assert "started_at" not in process.attributes

        explored = gateway.invoke("explore_entity", {"entity_ref": process.entity_ref}, context, ledger)
        assert any(r.relation_type == "observed_connection" for r in explored.candidate_relations)
        assert any(r.relation_type == "executes" for r in explored.resolved_relations)
        result = gateway.invoke("query_network_activities", {}, context, ledger)
        assert len(result.activities) == 2
        observed = next(a for a in result.activities if a.operation == "observe")
        connected = next(a for a in result.activities if a.operation == "connect")
        assert observed.direction == "unknown" and observed.outcome == "unknown"
        assert observed.extension["source_data"]["poll_samples"] == 2
        assert connected.direction == "outbound" and connected.outcome == "success"
        assert connected.protocol is None

        raw = gateway.invoke("get_raw_records", {"activity_refs": [observed.activity_id]}, context, ledger)
        evidence = raw.records[0].payload["capture_evidence"]
        assert evidence["collector"] == "ss-poller/1"
        assert len(evidence["raw"]["rows"]) == 2
        assert "127.0.0.1:8443" in evidence["raw"]["rows"][0]["line"]
        raw = gateway.invoke("get_raw_records", {"activity_refs": [connected.activity_id]}, context, ledger)
        evidence = raw.records[0].payload["capture_evidence"]
        assert evidence["collector"] == "auditd-collector/1"
        assert evidence["raw"]["groups"][0]["syscall"] == "42"
        assert any("type=SOCKADDR" in line and "020020FB7F000001" in line
                   for line in evidence["raw"]["groups"][0]["lines"])
    finally:
        store.close()
