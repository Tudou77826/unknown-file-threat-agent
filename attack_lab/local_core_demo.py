"""Run a small local core-network simulation and ingest observed socket snapshots.

The component roles are simulated. Only processes started by this script and
socket pairs found in the operating system's TCP table are imported.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

SOURCE = "local-core-demo"
# Labels and dependencies describe a simulation, not 3GPP protocol implementations.
TOPOLOGY = {
    "nrf": ("网络功能注册", ()),
    "udm": ("用户数据管理", ("nrf",)),
    "ausf": ("鉴权", ("nrf", "udm")),
    "pcf": ("策略控制", ("nrf",)),
    "nssf": ("网络切片选择", ("nrf",)),
    "amf": ("接入与移动性管理", ("nrf", "ausf", "nssf")),
    "smf": ("会话管理", ("nrf", "pcf", "amf")),
    "upf": ("用户面转发", ("smf",)),
}
ROLES = tuple(TOPOLOGY)


def now():
    return datetime.now(timezone.utc).isoformat()


def collect_host_context():
    """Read bounded host configuration; failed sources are kept unknown."""
    commands = {
        "loopback": "Get-NetIPAddress -IPAddress 127.0.0.1 -AddressFamily IPv4 | Select-Object IPAddress,InterfaceIndex,InterfaceAlias | ConvertTo-Json -Compress",
        "firewall": "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress",
        "account": "whoami",
    }
    result = {}
    for name, command in commands.items():
        try:
            proc = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + command],
                capture_output=True, encoding="utf-8", errors="replace", timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW)
            if proc.returncode:
                result[name] = {"command": command, "status": "unavailable"}
            else:
                value = proc.stdout.strip()
                result[name] = {"command": command, "status": "observed", "raw": value,
                                "value": json.loads(value) if name != "account" else value}
        except (OSError, subprocess.TimeoutExpired, ValueError):
            result[name] = {"command": command, "status": "unavailable"}
    return result


def component(role, config_path):
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if config["role"] != role:
        raise ValueError("component configuration role mismatch")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    held = []

    def accept():
        while True:
            try:
                conn, _ = listener.accept()
                held.append(conn)
                message = conn.recv(1024)
                conn.sendall(b"ack:" + message)
            except OSError:
                return

    threading.Thread(target=accept, daemon=True).start()
    exchanges = []
    for upstream in config["upstream"]:
        client = socket.create_connection(("127.0.0.1", upstream["port"]), timeout=5)
        held.append(client)
        message = ("demo:" + role).encode()
        client.sendall(message)
        if client.recv(1024) != b"ack:" + message:
            raise RuntimeError("unexpected demo reply")
        exchanges.append(upstream["role"])
    print(json.dumps({"role": role, "pid": os.getpid(), "port": listener.getsockname()[1],
                      "confirmed_exchanges": exchanges}), flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


def capture(output: Path, store_path: Path):
    from threat_agent.contracts import DatasetManifest, EntityAlias, EntityIdentity
    from threat_agent.data_foundation import BatchIngestionService, SQLiteActivityStore
    from threat_agent.data_foundation.adapters.parsers import ServerSnapshotParser
    from threat_agent.data_foundation.domain.entity_projection import entity_id_for

    if os.name != "nt":
        raise RuntimeError("The current collector reads the Windows netstat table")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:6]
    host = socket.gethostname()
    script_path = Path(__file__).resolve()
    script_digest = hashlib.sha256(script_path.read_bytes()).hexdigest()
    config_dir = output.parent / f"config-{run_id}"
    config_dir.mkdir(parents=True, exist_ok=False)
    children = []
    components = []
    try:
        for role in ROLES:
            name, dependencies = TOPOLOGY[role]
            upstream = [{"role": c["role"], "port": c["port"]} for c in components if c["role"] in dependencies]
            config = {"role": role, "display_name": name, "simulation": True, "upstream": upstream}
            config_path = config_dir / f"{role}.json"
            config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            child = subprocess.Popen([sys._base_executable, str(script_path), "--component", role, "--config", str(config_path)],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                     creationflags=subprocess.CREATE_NO_WINDOW)
            children.append(child)
            line = child.stdout.readline()
            if not line:
                raise RuntimeError(f"component {role} failed: {child.stderr.read()}")
            data = json.loads(line)
            if data["pid"] != child.pid or data["role"] != role:
                raise RuntimeError("component identity mismatch")
            data.update(config_path=str(config_path.resolve()), config_sha256=hashlib.sha256(config_path.read_bytes()).hexdigest(),
                        config=config)
            components.append(data)
        reading = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True,
                                 text=True, check=True, timeout=10)
        observed = now()
        host_context = collect_host_context()
        pids = {c["pid"]: c for c in components}
        rows = []
        for line in reading.stdout.splitlines():
            fields = line.split()
            if len(fields) != 5 or fields[0] != "TCP" or not fields[4].isdigit():
                continue
            pid = int(fields[4])
            if pid in pids and fields[1].startswith("127.0.0.1:"):
                rows.append({"local": fields[1], "peer": fields[2], "state": fields[3], "pid": pid, "line": line.strip()})
        pairs = []
        for row in rows:
            if row["state"] != "ESTABLISHED":
                continue
            matches = [x for x in rows if x["state"] == "ESTABLISHED" and x["local"] == row["peer"]
                       and x["peer"] == row["local"] and x["pid"] != row["pid"]]
            if len(matches) == 1 and row["pid"] < matches[0]["pid"]:
                pairs.append((row, matches[0]))
        listeners = [x for x in rows if x["state"] == "LISTENING" and
                     x["local"] == f"127.0.0.1:{pids[x['pid']]['port']}"]
        expected_pairs = sum(len(dependencies) for _, dependencies in TOPOLOGY.values())
        if len(listeners) != len(components) or len(pairs) != expected_pairs:
            raise RuntimeError(f"incomplete OS observation: {len(listeners)} listeners, {len(pairs)} paired connections")

        def process(pid):
            return f"process:{host}:{pid}:demo-{run_id}"

        def record(event_id, event_type, data, evidence):
            return {"event_id": f"{run_id}-{event_id}", "event_type": event_type, "host_id": host,
                    "source_system": SOURCE, "observed_at": observed,
                    "subject_refs": [v for k, v in data.items() if k.endswith("_ref")],
                    "data": data, "capture_evidence": evidence}

        records = []
        for index, c in enumerate(components):
            pid = c["pid"]
            data = {"pid": pid, "process_ref": process(pid), "process_name": "demo-" + c["role"],
                    "executable": sys._base_executable, "file_ref": f"file:{host}:path:{sys._base_executable}",
                    "demo_role": c["role"].upper() + " · " + c["config"]["display_name"],
                    "demo_function_ref": f"simulated-function:{run_id}:{c['role']}",
                    "demo_service_ref": f"simulated-service:{run_id}:{c['role']}",
                    "demo_config_ref": f"file:{host}:path:{c['config_path']}",
                    "demo_config_path": c["config_path"], "demo_config_sha256": c["config_sha256"],
                    "demo_script_ref": f"file:{host}:path:{script_path}", "demo_script_path": str(script_path),
                    "demo_script_sha256": script_digest,
                    "simulation": True}
            if index == 0:
                data["host_context"] = host_context
            records.append(record(f"process-{pid}", "process_snapshot", data,
                                  {"basis": "child process launched by collector", "component_ready": c,
                                   "host_context": host_context if index == 0 else None}))
        for i, row in enumerate(listeners):
            records.append(record(f"listener-{i}", "listener_snapshot", {
                "process_ref": process(row["pid"]), "source_endpoint_ref": "endpoint:" + row["local"]},
                {"command": "netstat -ano -p tcp", "lines": [row["line"]]}))
        for i, (left, right) in enumerate(pairs):
            records.append(record(f"socket-{i}", "socket_snapshot", {
                "process_ref": process(left["pid"]), "peer_process_ref": process(right["pid"]),
                "source_endpoint_ref": "endpoint:" + left["local"],
                "destination_endpoint_ref": "endpoint:" + left["peer"]},
                {"command": "netstat -ano -p tcp", "lines": [left["line"], right["line"]]}))
        snapshot = {"schema": "local-core-demo/1", "run_id": run_id, "host": host,
                    "host_snapshot": {"hostname": host, "os": platform.system(), "os_version": platform.version(),
                                      "machine": platform.machine(), "logical_cpus": os.cpu_count(), "observed_at": observed},
                    "description": "simulated roles; observed local processes and TCP sockets",
                    "host_context": host_context, "components": components, "records": records}
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        parser = ServerSnapshotParser()
        manifest = DatasetManifest(tenant_id=f"local-core-demo:{run_id}", source_identity=SOURCE,
            dataset_id=SOURCE, dataset_version=run_id, batch_id=run_id, source_system=SOURCE,
            connector_version="local-core-demo/1", parser_name=parser.name, parser_version=parser.version,
            expected_activity_domains=["process", "network"], expected_record_count=len(records))
        store = SQLiteActivityStore(store_path)
        try:
            report = BatchIngestionService(store, parser).ingest_payloads(manifest, records)
            if report.failed_records:
                raise RuntimeError(f"import failed: {report.failures}")
            store.put_entity_snapshot(EntityIdentity(
                tenant_id=f"local-core-demo:{run_id}", source_identity=SOURCE,
                entity_id=entity_id_for("host", host), entity_type="host",
                aliases=[EntityAlias(source_system=SOURCE, source_id=host)]), SOURCE,
                f"{run_id}-host", snapshot["host_snapshot"])
        finally:
            store.close()
        return {"run_id": run_id, "components": len(components), "listeners": len(listeners),
                "connections": len(pairs), "records": len(records), "imported": report.imported_records,
                "output": str(output), "store": str(store_path)}
    finally:
        for child in children:
            child.terminate()
        for child in children:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--component", choices=ROLES)
    cli.add_argument("--output", type=Path, default=ROOT / "outputs" / "local-core-demo" / "capture.json")
    cli.add_argument("--store", type=Path, default=ROOT / "outputs" / "alert-activities.sqlite")
    cli.add_argument("--config", type=Path)
    args = cli.parse_args()
    if args.component:
        if args.config is None:
            cli.error("--component requires --config")
        component(args.component, args.config)
    else:
        print(json.dumps(capture(args.output, args.store), ensure_ascii=False))
