"""Generate the isolated, deterministic unknown-file backdoor demonstration dataset.

This produces simulated records only. It neither executes the described activity
nor opens network connections. The resulting database is dedicated to one case.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "attack_lab"))

from generate_core_scenario import SOURCE, ScenarioParser, build_topology  # noqa: E402
from threat_agent.contracts import AssetActivity, DatasetManifest, NetworkActivity  # noqa: E402
from threat_agent.contracts.situational_awareness import FileHash, UnknownFileAlert  # noqa: E402
from threat_agent.data_foundation import BatchIngestionService, SQLiteActivityStore  # noqa: E402
from threat_agent.data_foundation.adapters.alert_store import SQLiteAlertStore  # noqa: E402
from threat_agent.data_foundation.adapters.parsers import ReferenceEventParser  # noqa: E402

CASE = "unknown-file-case-01"
PARTITION = "scenario:" + CASE
FILE_REF = "file:ctrl-01:/opt/core/bin/node-helper"
FILE_PATH = "/opt/core/bin/node-helper"
# A harmless fixture, not an executable; its digest identifies the simulated file.
FILE_CONTENT = b"SecAgent synthetic unknown file identity fixture, unknown-file-case-01\n"
FILE_SHA256 = hashlib.sha256(FILE_CONTENT).hexdigest()
ENDPOINT = "endpoint:198.51.100.42:443:tcp"
SERVICE = "service:ctrl-01:node-helper"
ACCOUNT = "user:svc-maint"
T0 = datetime(2026, 1, 13, 0, 0, tzinfo=timezone.utc)


def ts(day: int, hour: int, minute: int, second: int = 0) -> datetime:
    return T0 + timedelta(days=day - 1, hours=hour, minutes=minute, seconds=second)


def pref(host: str, pid: int, start: datetime) -> str:
    return f"process:{host}:{pid}:{int(start.timestamp() * 1000)}"


class BackdoorParser:
    name = "scenario-event"
    version = "1.0"

    def parse(self, record, payload):
        if payload.get("record_kind") == "topology":
            return ScenarioParser().parse(record, payload)
        if payload.get("event_type") == "application_session_observed":
            data = payload["data"]
            return [NetworkActivity(
                tenant_id=record.tenant_id, source_identity="parser:scenario-event",
                activity_id="activity-" + record.source_record_id, observed_at=record.observed_at,
                ingested_at=record.ingested_at, source_system=record.source_system,
                source_record_id=record.source_record_id, subject_refs=payload["subject_refs"],
                raw_record_ref=record.raw_record_id, normalizer_version=record.parser_version,
                host_ref=payload["host_id"], process_ref=data["process_ref"],
                destination_endpoint_ref=data["remote_endpoint_ref"], protocol="tcp",
                direction="outbound", operation="observe", outcome="success",
                extension={"source_event_type": payload["event_type"], "source_domain": "application",
                           "source_data": data},
            )]
        result = ReferenceEventParser().parse(record, payload)
        data = payload.get("data", {})
        if payload.get("event_type") == "maintenance_task":
            # One source record can describe both an organization-specific
            # maintenance event and an asset's approval context. Keep both
            # projections tied to the same original record.
            result.append(AssetActivity(
                tenant_id=record.tenant_id, source_identity="parser:scenario-event",
                activity_id="activity-" + record.source_record_id + "-asset",
                observed_at=record.observed_at, ingested_at=record.ingested_at,
                source_system=record.source_system, source_record_id=record.source_record_id,
                subject_refs=payload["subject_refs"], raw_record_ref=record.raw_record_id,
                normalizer_version=record.parser_version, asset_ref=payload["host_id"],
                operation="approve" if data.get("status") == "approved" else "observe",
                attributes=data, extension={"source_event_type": payload["event_type"],
                                            "source_domain": "maintenance", "source_data": data,
                                            "asset_entity_type": "host"},
            ))
        for index, activity in enumerate(result):
            update = {}
            if activity.activity_type == "process" and data.get("parent_ref"):
                update["parent_process_ref"] = data["parent_ref"]
            if activity.activity_type == "file" and data.get("sha256") and activity.file_ref == FILE_REF:
                update["content_digest"] = data["sha256"]
            if data.get("user_ref"):
                update["actor_refs"] = [data["user_ref"]]
            if update:
                result[index] = activity.model_copy(update=update)
        return result


def build_dataset() -> tuple[dict, list[dict]]:
    spec = json.loads((ROOT / "demo_data/core_network_scenario.json").read_text(encoding="utf-8"))
    spec["scenario_id"] = CASE
    spec["as_of"] = ts(1, 7, 0).isoformat()
    spec["hosts"].append({"id": "ops-01", "name": "运维管理节点 01", "cpu": 8,
                          "memory_gb": 32, "interfaces": {"management": "10.70.30.50"}})
    topology = build_topology(spec)
    # Match each topology process with its concrete process lifetime in event records.
    process_refs = {}
    for index, function in enumerate(spec["functions"], 1):
        process_refs[function["id"]] = pref(function["host"], 2000 + index, ts(1, 7, 30, index))
    rename = {f"process:{key}": value for key, value in process_refs.items()}
    rename.update({f"host:{host['id']}": host["id"] for host in spec["hosts"]})
    for node in topology["entities"]:
        node["ref"] = rename.get(node["ref"], node["ref"])
    for edge in topology["relations"]:
        edge["source"] = rename.get(edge["source"], edge["source"])
        edge["target"] = rename.get(edge["target"], edge["target"])

    # Each host has a primary operational zone; interfaces may additionally
    # connect it to other zones, which the topology already records separately.
    primary_zone = {"ctrl-01": "control", "ctrl-02": "control", "data-01": "control",
                    "user-01": "userplane", "ops-01": "management"}
    for host, zone in primary_zone.items():
        topology["relations"].append({"type": "zone_contains_host", "source": f"zone:{zone}", "target": host})

    added = [
        ("user", ACCOUNT, "svc-maint", {"account_type": "运维服务账号"}),
        ("file", FILE_REF, "node-helper", {"path": FILE_PATH, "digest": FILE_SHA256}),
        ("service", SERVICE, "node-helper 服务", {}),
        ("network_endpoint", ENDPOINT, "198.51.100.42:443/tcp", {"address": "198.51.100.42", "port": 443, "protocol": "tcp"}),
        ("network_endpoint", "endpoint:10.70.30.31:8443:tcp", "内部管理服务", {"address": "10.70.30.31", "port": 8443, "protocol": "tcp"}),
        ("network_endpoint", "endpoint:203.0.113.56:443:tcp", "受管运维端点", {"address": "203.0.113.56", "port": 443, "protocol": "tcp"}),
    ]
    for kind, ref, name, attributes in added:
        topology["entities"].append({"type": kind, "ref": ref,
                                     "attributes": {"name": name, "synthetic": True, **attributes}})
    # Do not add attack-chain relations to the initial configuration: observed
    # relations must come from the event records themselves.
    topology_payload = {"event_id": CASE + "-topology", "source_system": SOURCE,
                        "observed_at": spec["as_of"], "record_kind": "topology",
                        "scenario_id": CASE, "provenance": {"kind": "synthetic_configuration"},
                        "topology": topology}
    events: list[dict] = []

    def emit(at, host, kind, subjects, data, domain=None):
        events.append({"event_id": f"{CASE}-e{len(events)+1:04d}", "source_system": SOURCE,
                       "observed_at": at.isoformat(), "event_type": kind,
                       "domain": domain or kind, "host_id": host,
                       "subject_refs": subjects, "data": data})

    functions = {f["id"]: f for f in spec["functions"]}
    # Normal processes and their actual configured dependencies across three days.
    for index, function in enumerate(spec["functions"], 1):
        host, pid = function["host"], 2000 + index
        ref = process_refs[function["id"]]
        emit(ts(1, 7, 30, index), host, "process_exec", [ref],
             {"process_ref": ref, "executable": "/usr/bin/open5gs-" + function["type"].lower() + "d",
              "cmdline": "network function service", "user_ref": "user:core-service"}, "process")
    for day in (1, 2, 3):
        for index, function in enumerate(spec["functions"]):
            for dep in function.get("depends_on", []):
                target = functions[dep]
                ep = f"endpoint:{target['ip']}:{target['ports'][0][0]}:{target['ports'][0][1]}"
                ref = process_refs[function["id"]]
                for hour in ((8, 12, 18) if day < 3 else (8,)):
                    emit(ts(day, hour, index * 3), function["host"], "network_connection", [ref, ep],
                         {"process_ref": ref, "protocol": target["ports"][0][1], "outcome": "success",
                          "remote_ip": target["ip"], "remote_port": target["ports"][0][0]}, "network")

    # Valid maintenance task and its matching session form a realistic contrast.
    ops = pref("ctrl-02", 3201, ts(1, 9, 0, 5))
    internal = "endpoint:10.70.30.31:8443:tcp"
    emit(ts(1, 8, 55), "ctrl-02", "maintenance_task", ["ctrl-02", ACCOUNT],
         {"task_id": "OPS-241", "account": "svc-maint", "source": "10.70.30.50",
          "target": "ctrl-02", "program": "/opt/ops/health-check", "status": "approved",
          "valid_from": ts(1, 9, 0).isoformat(), "valid_until": ts(1, 9, 30).isoformat()}, "maintenance")
    emit(ts(1, 9, 0), "ctrl-02", "login_event", ["ctrl-02", ACCOUNT],
         {"user": "svc-maint", "source_ip": "10.70.30.50", "service": "ssh", "result": "success", "session_id": "ops-241"}, "authentication")
    emit(ts(1, 9, 0, 5), "ctrl-02", "process_exec", [ops, ACCOUNT],
         {"process_ref": ops, "executable": "/opt/ops/health-check", "cmdline": "health-check",
          "user_ref": ACCOUNT, "session_id": "ops-241", "file_ref": "file:ctrl-02:/opt/ops/health-check"}, "process")
    emit(ts(1, 9, 1), "ctrl-02", "network_connection", [ops, internal],
         {"process_ref": ops, "protocol": "tcp", "remote_ip": "10.70.30.31", "remote_port": 8443, "outcome": "success"}, "network")

    # A second approved maintenance activity shares several surface features
    # with the investigated file, without reusing its file, session or service.
    monitor = pref("ctrl-02", 3250, ts(2, 9, 10, 5))
    monitor_file = "file:ctrl-02:/opt/ops/telemetry-agent"
    monitor_service = "service:ctrl-02:telemetry-agent"
    monitor_peer = "endpoint:203.0.113.56:443:tcp"
    emit(ts(2, 9, 0), "ctrl-02", "maintenance_task", ["ctrl-02", ACCOUNT],
         {"task_id": "OPS-267", "account": "svc-maint", "source": "10.70.30.50", "target": "ctrl-02",
          "program": "/opt/ops/telemetry-agent", "service_ref": monitor_service,
          "endpoint": "203.0.113.56:443", "status": "approved",
          "valid_from": ts(2, 9, 0).isoformat(), "valid_until": ts(2, 10, 0).isoformat()}, "maintenance")
    emit(ts(2, 9, 10), "ctrl-02", "login_event", ["ctrl-02", ACCOUNT],
         {"user": "svc-maint", "source_ip": "10.70.30.50", "service": "ssh", "result": "success", "session_id": "ops-267"}, "authentication")
    emit(ts(2, 9, 10, 1), "ctrl-02", "systemd_event", [monitor_service, monitor_file],
         {"unit": monitor_service, "action": "enable", "exec_file_ref": monitor_file,
          "unit_path": "/opt/ops/telemetry-agent", "task_id": "OPS-267"}, "service")
    emit(ts(2, 9, 10, 5), "ctrl-02", "process_exec", [monitor, monitor_file, monitor_service],
         {"process_ref": monitor, "executable": "/opt/ops/telemetry-agent", "file_ref": monitor_file,
          "cmdline": "telemetry-agent", "service_ref": monitor_service, "user_ref": ACCOUNT,
          "session_id": "ops-267", "task_id": "OPS-267"}, "process")
    for day, hour in ((2, 9), (2, 12), (3, 8)):
        emit(ts(day, hour, 15), "ctrl-02", "network_connection", [monitor, monitor_peer],
             {"process_ref": monitor, "protocol": "tcp", "remote_ip": "203.0.113.56", "remote_port": 443,
              "outcome": "success", "task_id": "OPS-267"}, "network")

    shell = pref("ctrl-01", 4100, ts(1, 10, 12, 5))
    first = pref("ctrl-01", 4101, ts(1, 10, 14))
    daemon = pref("ctrl-01", 4200, ts(1, 10, 16, 5))
    child = pref("ctrl-01", 4300, ts(3, 9, 25, 3))
    session = "ssh-session-073"
    emit(ts(1, 10, 12), "ctrl-01", "login_event", ["ctrl-01", ACCOUNT],
         {"user": "svc-maint", "source_ip": "10.70.30.77", "service": "ssh", "result": "success", "session_id": session}, "authentication")
    emit(ts(1, 10, 12, 5), "ctrl-01", "process_exec", [shell, ACCOUNT],
         {"process_ref": shell, "executable": "/usr/bin/bash", "cmdline": "interactive maintenance session",
          "user_ref": ACCOUNT, "session_id": session}, "process")
    emit(ts(1, 10, 13), "ctrl-01", "file_event", [FILE_REF, shell],
         {"file_ref": FILE_REF, "path": FILE_PATH, "sha256": FILE_SHA256, "operation": "create",
          "acting_process_ref": shell, "session_id": session}, "file")
    emit(ts(1, 10, 14), "ctrl-01", "process_exec", [first, FILE_REF, shell],
         {"process_ref": first, "parent_ref": shell, "executable": FILE_PATH, "file_ref": FILE_REF,
          "sha256": FILE_SHA256, "cmdline": "node-helper", "session_id": session, "user_ref": ACCOUNT}, "process")
    config = "file:ctrl-01:/etc/systemd/system/node-helper.service"
    emit(ts(1, 10, 15), "ctrl-01", "file_event", [first, config],
         {"file_ref": config, "path": "/etc/systemd/system/node-helper.service", "operation": "write",
          "acting_process_ref": first, "content": {"service_exec_file_ref": FILE_REF, "service_exec_path": FILE_PATH}}, "file")
    for at, action in ((ts(1, 10, 15, 10), "unit_write"), (ts(1, 10, 15, 20), "enable"),
                       (ts(1, 10, 16), "start")):
        emit(at, "ctrl-01", "systemd_event", [SERVICE, FILE_REF],
             {"unit": SERVICE, "action": action, "exec_file_ref": FILE_REF, "unit_path": FILE_PATH,
              "config_file_ref": config, "service_exec_path": FILE_PATH}, "service")
    emit(ts(1, 10, 16, 5), "ctrl-01", "process_exec", [daemon, FILE_REF, SERVICE],
         {"process_ref": daemon, "executable": FILE_PATH, "file_ref": FILE_REF, "sha256": FILE_SHA256,
          "cmdline": "node-helper", "service_ref": SERVICE, "user_ref": ACCOUNT}, "process")
    # An initial connection gives the investigator an observable lead before
    # the later activity; the remote request itself remains on day three.
    emit(ts(1, 10, 18), "ctrl-01", "network_connection", [daemon, ENDPOINT],
         {"process_ref": daemon, "protocol": "tcp", "remote_ip": "198.51.100.42", "remote_port": 443,
          "outcome": "success", "session_id": "conn-initial"}, "network")
    for minute in (18, 22, 25, 31):
        emit(ts(3, 9, minute), "ctrl-01", "network_connection", [daemon, ENDPOINT],
             {"process_ref": daemon, "protocol": "tcp", "remote_ip": "198.51.100.42", "remote_port": 443,
              "outcome": "success", "session_id": f"conn-{minute}"}, "network")
    emit(ts(3, 9, 25, 1), "ctrl-01", "control_request", [daemon, ENDPOINT, child],
         {"process_ref": daemon, "remote_endpoint_ref": ENDPOINT, "session_id": "conn-25",
          "request_id": "req-25", "action": "query_current_identity", "child_process_ref": child}, "application")
    emit(ts(3, 9, 25, 3), "ctrl-01", "process_exec", [child, daemon],
         {"process_ref": child, "parent_ref": daemon, "executable": "/usr/bin/id", "cmdline": "id",
          "user_ref": ACCOUNT, "request_id": "req-25"}, "process")
    emit(ts(3, 9, 25, 4), "ctrl-01", "control_response", [daemon, ENDPOINT, child],
         {"process_ref": daemon, "remote_endpoint_ref": ENDPOINT, "session_id": "conn-25",
          "request_id": "req-25", "child_process_ref": child, "result": "uid=1101(svc-maint)"}, "application")
    # Application instrumentation reports an observation of this existing
    # session. This is not a second TCP connect or decrypted network capture.
    emit(ts(3, 9, 25, 5), "ctrl-01", "application_session_observed", [daemon, ENDPOINT, child],
         {"process_ref": daemon, "remote_endpoint_ref": ENDPOINT, "remote_ip": "198.51.100.42",
          "remote_port": 443, "session_id": "conn-25", "evidence_origin": "application_trace",
          "content": {"request_id": "req-25", "request": "query_current_identity",
                      "child_process_ref": child, "response": "uid=1101(svc-maint)"}}, "application")
    return topology_payload, events


def generate(store_path: Path, output: Path) -> dict:
    topology, events = build_dataset()
    payloads = [topology, *events]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("".join(json.dumps(x, ensure_ascii=False, sort_keys=True) + "\n" for x in payloads), encoding="utf-8")
    parser = BackdoorParser()
    manifest = DatasetManifest(tenant_id=PARTITION, source_identity=SOURCE, dataset_id=CASE,
        dataset_version="1.0", batch_id=CASE, source_system=SOURCE, connector_version="scenario-event/1.0",
        parser_name=parser.name, parser_version=parser.version, expected_record_count=len(payloads))
    store_path.parent.mkdir(parents=True, exist_ok=True)
    store = SQLiteActivityStore(store_path)
    try:
        report = BatchIngestionService(store, parser).ingest_payloads(manifest, payloads)
        if report.failed_records:
            raise RuntimeError(str(report.failures))
    finally:
        store.close()
    alerts = SQLiteAlertStore(store_path)
    try:
        alerts.upsert_alert(UnknownFileAlert(tenant_id=PARTITION, source_identity=SOURCE,
            source_system=SOURCE, source_record_id=CASE + "-unknown-file", host_ref="ctrl-01",
            detected_at=ts(3, 9, 40), file_path=FILE_PATH,
            file_hash=FileHash(algorithm="sha256", digest=FILE_SHA256)))
    finally:
        alerts.close()
    return {"case": CASE, "store": str(store_path), "records": len(payloads),
            "entities": len(topology["topology"]["entities"]), "configuration_relations": len(topology["topology"]["relations"]),
            "imported": report.imported_records, "duplicates": report.duplicate_records, "unknown_file_sha256": FILE_SHA256}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--store", type=Path, default=ROOT / "outputs" / "case-data" / CASE / "activities-v8.sqlite")
    cli.add_argument("--output", type=Path, default=ROOT / "outputs" / "case-data" / CASE / "records-v8.jsonl")
    args = cli.parse_args()
    print(json.dumps(generate(args.store, args.output), ensure_ascii=False))
