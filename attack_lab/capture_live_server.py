"""Capture a bounded, read-only TCP/process snapshot via OpsCopilot.

Only matching socket owners, their observed ancestors, executable links and
the exact source lines are saved. The capture is an observation, not a log of
process starts or connection attempts.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from threat_agent.contracts import DatasetManifest  # noqa: E402
from threat_agent.data_foundation import BatchIngestionService, SQLiteActivityStore  # noqa: E402
from threat_agent.data_foundation.adapters.parsers import ServerSnapshotParser  # noqa: E402

SOURCE_SYSTEM = "linux-server-snapshot"
OWNER = re.compile(r'\("([^"\n]+)",pid=(\d+),fd=\d+\)')
PROCESS = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\S+)\s*$")
EXE = re.compile(r"/proc/(\d+)/exe -> (.+)$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _endpoint(value: str, *, wildcard: bool = False) -> tuple[str, int]:
    host, number = value.rsplit(":", 1)
    host = host.strip("[]")
    if "%" in host:
        raise ValueError("scoped IPv6 endpoints require an interface identity")
    if wildcard and host == "*":
        return host, int(number)
    ip = ipaddress.ip_address(host)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip), int(number)


def _endpoint_ref(endpoint: tuple[str, int]) -> str:
    host, port = endpoint
    return f"endpoint:{host}:{port}"


def _process_rows(lines: list[str]) -> dict[int, dict]:
    rows = {}
    for line in lines:
        match = PROCESS.match(line)
        if match:
            pid, parent, name = match.groups()
            rows[int(pid)] = {"pid": int(pid), "ppid": int(parent), "name": name, "line": line}
    return rows


def _socket_rows(lines: list[str], state: str) -> list[dict]:
    rows = []
    for line in lines:
        parts = line.split(None, 5)
        if len(parts) != 6 or parts[0] != state:
            continue
        try:
            local = _endpoint(parts[3], wildcard=state == "LISTEN")
            peer = None if state == "LISTEN" else _endpoint(parts[4])
        except (ValueError, IndexError):
            continue
        owners = [(name, int(pid)) for name, pid in OWNER.findall(parts[5])]
        if owners:
            rows.append({"local": local, "peer": peer, "owners": owners, "line": line})
    return rows


def _paired_sockets(lines: list[str], port: int) -> list[tuple[dict, dict]]:
    rows = _socket_rows(lines, "ESTAB")
    indexed = {}
    for row in rows:
        indexed.setdefault((tuple(row["local"]), tuple(row["peer"])), []).append(row)
    pairs = []
    for row in rows:
        local, peer = tuple(row["local"]), tuple(row["peer"])
        if peer[1] != port or local[1] == port or len(row["owners"]) != 1:
            continue
        reverse_rows = indexed.get((peer, local), [])
        if len(indexed[(local, peer)]) != 1 or len(reverse_rows) != 1:
            continue
        reverse = reverse_rows[0]
        if len(reverse["owners"]) != 1:
            continue
        if row["owners"][0][1] != reverse["owners"][0][1]:
            pairs.append((row, reverse))
    return pairs


def _window(reading: dict, lines: list[str]) -> dict:
    return {"command": reading["command"], "started_at": reading["started_at"],
            "finished_at": reading["finished_at"], "lines": lines}


def build_snapshot(server: str, port: int, readings: dict[str, dict], snapshot_id: str) -> dict:
    """Project only socket pairs with matching owners and stable surrounding ps rows."""
    hostname = "".join(readings["hostname"]["lines"]).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", hostname):
        raise ValueError("hostname command did not return a usable host label")
    before = _process_rows(readings["before"]["lines"])
    after = _process_rows(readings["after"]["lines"])
    stable = {pid: row for pid, row in after.items() if pid in before and
              (row["ppid"], row["name"]) == (before[pid]["ppid"], before[pid]["name"])}
    pairs = []
    for left, right in _paired_sockets(readings["sockets"]["lines"], port):
        left_name, left_pid = left["owners"][0]
        right_name, right_pid = right["owners"][0]
        if (left_pid in stable and right_pid in stable and stable[left_pid]["name"] == left_name
                and stable[right_pid]["name"] == right_name):
            pairs.append((left, right))
    if not pairs:
        raise ValueError("no matching two-sided TCP connections with stable observed owners")
    selected = {owner[1] for pair in pairs for row in pair for owner in row["owners"]}
    roots = set(selected)
    for pid in list(selected):
        seen = set()
        while pid in stable and pid not in seen:
            seen.add(pid)
            parent = stable[pid]["ppid"]
            if not parent or parent not in stable:
                break
            selected.add(parent)
            pid = parent
    exe_lines = {}
    for line in readings["executables"]["lines"]:
        match = EXE.search(line)
        if match and int(match.group(1)) in roots:
            exe_lines[int(match.group(1))] = (match.group(2), line)

    def process_ref(pid: int) -> str:
        return f"process:{hostname}:{pid}:seen-{snapshot_id}"

    common = {"host_id": hostname, "source_system": SOURCE_SYSTEM}
    records = []
    for pid in sorted(selected):
        row = stable[pid]
        data = {"pid": pid, "process_ref": process_ref(pid), "process_name": row["name"]}
        parent = row["ppid"]
        if parent in selected:
            data["parent_ref"] = process_ref(parent)
        evidence = [_window(readings["hostname"], readings["hostname"]["lines"]),
                    _window(readings["before"], [before[pid]["line"]]),
                    _window(readings["after"], [row["line"]])]
        if pid in exe_lines:
            path, line = exe_lines[pid]
            data.update(executable=path, file_ref=f"file:{hostname}:path:{path}")
            evidence.append(_window(readings["executables"], [line]))
        subjects = [data["process_ref"]]
        if data.get("parent_ref"):
            subjects.append(data["parent_ref"])
        if data.get("file_ref"):
            subjects.append(data["file_ref"])
        records.append({**common, "event_id": f"{snapshot_id}-process-{pid}",
                        "event_type": "process_snapshot", "observed_at": readings["after"]["finished_at"],
                        "subject_refs": subjects, "data": data, "capture_evidence": evidence})

    for index, (left, right) in enumerate(pairs):
        process, peer = left["owners"][0][1], right["owners"][0][1]
        data = {"process_ref": process_ref(process), "peer_process_ref": process_ref(peer),
                "source_endpoint_ref": _endpoint_ref(left["local"]),
                "destination_endpoint_ref": _endpoint_ref(left["peer"])}
        records.append({**common, "event_id": f"{snapshot_id}-socket-{index}",
                        "event_type": "socket_snapshot", "observed_at": readings["sockets"]["finished_at"],
                        "subject_refs": list(data.values()), "data": data,
                        "capture_evidence": [_window(readings["sockets"], [left["line"], right["line"]])]})

    for index, row in enumerate(_socket_rows(readings["listeners"]["lines"], "LISTEN")):
        for name, pid in row["owners"]:
            if pid not in roots or stable[pid]["name"] != name:
                continue
            data = {"process_ref": process_ref(pid), "source_endpoint_ref": _endpoint_ref(row["local"])}
            records.append({**common, "event_id": f"{snapshot_id}-listener-{index}-{pid}",
                            "event_type": "listener_snapshot", "observed_at": readings["listeners"]["finished_at"],
                            "subject_refs": list(data.values()), "data": data,
                            "capture_evidence": [_window(readings["listeners"], [row["line"]])]})
    return {"schema": "server-snapshot/1.0", "snapshot_id": snapshot_id,
            "server": server, "host_id": hostname, "port": port, "records": records}


def _run(executable: Path, sessions: Path, server: str, command: str) -> dict:
    env = os.environ.copy()
    env["OPSCOPILOT_SESSIONS_FILE"] = str(sessions)
    started = _now()
    kwargs = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
    args = [str(executable), "exec", "--server", server, "--command", command,
            "--intent", "collect-bounded-snapshot", "--timeout-sec", "15", "--max-line-length", "2000"]
    for attempt in range(2):
        try:
            result = subprocess.run(args, env=env, capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", timeout=25, **kwargs)
        except subprocess.TimeoutExpired:
            if attempt == 0:
                continue
            raise
        transient = any(text in result.stderr.lower() for text in (
            "failed to dial", "connection timed out", "connection reset", "connection refused"))
        if result.returncode and transient and attempt == 0:
            continue
        break
    finished = _now()
    if result.returncode:
        raise RuntimeError(f"OpsCopilot {command!r} failed: {result.stderr.strip().splitlines()[-1:]}")
    response = json.loads(result.stdout)
    meta = response.get("meta") or {}
    if not response.get("success") or meta.get("exit_code") != 0:
        raise RuntimeError(f"remote command failed: {command}")
    if meta.get("truncated_lines") or meta.get("long_lines_truncated"):
        raise ValueError(f"remote output was truncated: {command}")
    return {"command": command, "started_at": started, "finished_at": finished,
            "lines": response.get("output", "").splitlines()}


def capture(executable: Path, sessions: Path, server: str, port: int) -> dict:
    if not 1 <= port <= 65535:
        raise ValueError("port must be in 1..65535")
    readings = {}
    readings["hostname"] = _run(executable, sessions, server, "hostname")
    readings["before"] = _run(executable, sessions, server, "ps -eo pid,ppid,comm --sort=pid")
    readings["sockets"] = _run(executable, sessions, server, f"ss -tnp '( sport = :{port} or dport = :{port} )'")
    readings["listeners"] = _run(executable, sessions, server, "ss -lntp")
    pairs = _paired_sockets(readings["sockets"]["lines"], port)
    pids = sorted({owner[1] for pair in pairs for row in pair for owner in row["owners"]})
    if not pids or len(pids) > 32:
        raise ValueError("no bounded set of attributable socket owners")
    readings["executables"] = _run(executable, sessions, server,
                                   "ls -l " + " ".join(f"/proc/{pid}/exe" for pid in pids))
    readings["after"] = _run(executable, sessions, server, "ps -eo pid,ppid,comm --sort=pid")
    return build_snapshot(server, port, readings, uuid.uuid4().hex[:16])


def import_snapshot(snapshot: dict, store_path: Path) -> dict:
    if snapshot.get("schema") != "server-snapshot/1.0" or not snapshot.get("records"):
        raise ValueError("invalid or empty server snapshot")
    snapshot_id, server = str(snapshot["snapshot_id"]), str(snapshot["server"])
    parser = ServerSnapshotParser()
    manifest = DatasetManifest(
        tenant_id=f"server-snapshot:{server}", source_identity="server-snapshot-import",
        dataset_id=f"server-snapshot:{server}", dataset_version=snapshot_id, batch_id=snapshot_id,
        source_system=SOURCE_SYSTEM, connector_version="opscopilot-snapshot/1.0",
        parser_name=parser.name, parser_version=parser.version,
        expected_activity_domains=["process", "network"], expected_record_count=len(snapshot["records"]),
    )
    store = SQLiteActivityStore(store_path)
    try:
        report = BatchIngestionService(store, parser).ingest_payloads(manifest, snapshot["records"])
    finally:
        store.close()
    if report.failed_records:
        raise RuntimeError(f"snapshot import failed: {report.failures}")
    return {"snapshot_id": snapshot_id, "host": snapshot["host_id"], "records": len(snapshot["records"]),
            "imported": report.imported_records, "duplicates": report.duplicate_records,
            "activities": report.produced_activities}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opscopilot", required=True, type=Path)
    parser.add_argument("--sessions", required=True, type=Path)
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--store", type=Path, help="Optionally import the saved snapshot into this data store")
    args = parser.parse_args()
    snapshot = capture(args.opscopilot, args.sessions, args.server, args.port)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    result = {"snapshot_id": snapshot["snapshot_id"], "host": snapshot["host_id"],
              "records": len(snapshot["records"]), "output": str(args.output)}
    if args.store:
        result["ingestion"] = import_snapshot(snapshot, args.store)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
