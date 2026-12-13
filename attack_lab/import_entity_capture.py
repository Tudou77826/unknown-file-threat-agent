"""Import a scoped Linux lab capture into the investigation data layer.

The bundle is the source system; each record retains its actual auditd or
ss-poller evidence. This imports observations, not playbook claims or verdicts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "attack_lab"))

from settle_case import (  # noqa: E402
    _bundle_watch_paths, _filter_window, _load_window, _parse_conn_poll, _scope_to_case,
)
from threat_agent.capability_validation import AuditDProjector, parse_auditd_lines  # noqa: E402
from threat_agent.contracts import DatasetManifest  # noqa: E402
from threat_agent.data_foundation import BatchIngestionService, SQLiteActivityStore  # noqa: E402
from threat_agent.data_foundation.adapters.parsers import LabCaptureParser  # noqa: E402

AUDIT_HEADER = re.compile(r"^type=(\S+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):")
AUDIT_PID = re.compile(r"\bpid=(\d+)\b")
AUDIT_SYSCALL = re.compile(r"\bsyscall=(\d+)\b")
SS_PEER = re.compile(r'(\S+):(\d+)\s+users:\(\(\"([^\"]+)\",pid=(\d+)')
PROCESS_REF = re.compile(r"^(process:.+:)(\d+):(\d{10,})$")
SOURCE_SYSTEM = "linux-lab-bundle"


def _capture_digest(bundle: Path) -> str:
    digest = hashlib.sha256()
    for name in ("window.txt", "audit.log", "conn_poll.log", "workspace.tar.gz"):
        digest.update(name.encode("utf-8") + b"\0")
        digest.update((bundle / name).read_bytes())
    return digest.hexdigest()


def _milliseconds(value: str) -> int:
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return int(stamp.timestamp() * 1000)


def _first_seen_ref(value: str) -> str:
    """Keep the projector's first-seen discriminator without calling it a start time."""
    match = PROCESS_REF.match(value)
    if not match:
        return value
    return f"{match.group(1)}{match.group(2)}:seen-{match.group(3)}"


def _audit_groups(lines: list[str]) -> dict[tuple[int, int], list[dict]]:
    grouped: dict[tuple[int, str], list[str]] = {}
    for line in lines:
        match = AUDIT_HEADER.match(line.strip())
        if match:
            key = (int(float(match.group(2)) * 1000), match.group(3))
            grouped.setdefault(key, []).append(line)
    index: dict[tuple[int, int], list[dict]] = {}
    for (millis, serial), records in grouped.items():
        syscall = next((line for line in records if line.startswith("type=SYSCALL ")), "")
        pid = AUDIT_PID.search(syscall)
        syscall_number = AUDIT_SYSCALL.search(syscall)
        if pid and syscall_number:
            index.setdefault((millis, int(pid.group(1))), []).append(
                {"audit_serial": serial, "syscall": syscall_number.group(1), "lines": records}
            )
    return index


def _ss_rows(path: Path) -> dict[tuple[int, str, int], list[dict]]:
    rows: dict[tuple[int, str, int], list[dict]] = {}
    stamp = 0
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line.isdigit():
            stamp = int(line)
            continue
        match = SS_PEER.search(line)
        if not match or not stamp:
            continue
        peer = match.group(1).strip("[]").split("%")[0]
        key = (int(match.group(4)), peer, int(match.group(2)))
        rows.setdefault(key, []).append({"observed_at_ms": stamp, "line": line})
    return rows


def _event_pid(event: dict) -> int:
    data = event["data"]
    ref = data.get("process_ref") or data.get("child_ref") or data.get("acting_process_ref")
    match = PROCESS_REF.match(str(ref or ""))
    if not match:
        raise ValueError(f"event {event['event_id']} has no attributable process")
    return int(match.group(2))


def collect_observations(bundle: Path, case_id: str, host_id: str) -> tuple[str, list[dict]]:
    """Project only captured process, file and socket evidence from this run."""
    bundle = bundle.resolve(strict=True)
    start, end = _load_window(bundle)
    raw_lines = (bundle / "audit.log").read_text(encoding="utf-8", errors="replace").splitlines()
    window_lines = _filter_window(raw_lines, start, end)
    envelopes = parse_auditd_lines(window_lines, host_id=host_id)
    envelopes.extend(_parse_conn_poll(bundle, host_id))
    scoped = _scope_to_case(envelopes, case_id, None, extra_watch=_bundle_watch_paths(bundle))
    process_events = [e for e in scoped if e.kind == "process"]
    pid_counts = Counter(int(e.payload["pid"]) for e in process_events)
    if any(count > 1 for count in pid_counts.values()):
        raise ValueError("multiple executions for a PID cannot be assigned a verified lifecycle")
    observed_times = {int(e.payload["pid"]): _milliseconds(e.captured_at) for e in process_events}
    observed_pids = set(observed_times)
    scoped = [e for e in scoped if e.kind == "process" or (
        e.kind in {"file", "network"} and int(e.payload.get("pid", 0)) in observed_pids
        and _milliseconds(e.captured_at) >= observed_times[int(e.payload["pid"])]
    )]
    if not scoped or not any(e.kind == "process" for e in scoped):
        raise ValueError("capture has no attributable process events")
    events = AuditDProjector(host_id=host_id).project_batch(scoped)
    parents = {}
    for event in events:
        if event["event_type"] != "process_parent_relation":
            continue
        parent = PROCESS_REF.match(event["data"]["parent_ref"])
        child = PROCESS_REF.match(event["data"]["child_ref"])
        if parent and child and observed_times[int(parent.group(2))] <= observed_times[int(child.group(2))]:
            parents[event["data"]["child_ref"]] = event["data"]["parent_ref"]
    audit = _audit_groups(window_lines)
    sockets = _ss_rows(bundle / "conn_poll.log")
    bundle_digest = _capture_digest(bundle)
    projected = []
    for original in events:
        if original["event_type"] not in {"process_exec", "file_event", "network_connection"}:
            continue
        event = dict(original)
        event["data"] = dict(original["data"])
        pid = _event_pid(event)
        collector = original["source_system"]
        if collector == "auditd-collector/1":
            allowed = {
                "process_exec": {"59", "322"},
                "file_event": {"2", "85", "87", "257", "263", "82", "264", "316"},
                "network_connection": {"42"},
            }[original["event_type"]]
            evidence = [item for item in audit.get((_milliseconds(original["observed_at"]), pid), [])
                        if item["syscall"] in allowed]
            if len(evidence) != 1:
                raise ValueError(f"missing or ambiguous audit source for {original['event_id']}")
            raw = {"file": "audit.log", "groups": evidence}
        elif collector == "ss-poller/1":
            data = original["data"]
            key = (pid, str(data["remote_ip"]), int(data["remote_port"]))
            first = int(data.get("first_ms") or _milliseconds(original["observed_at"]))
            last = int(data.get("last_ms") or first)
            rows = [row for row in sockets.get(key, []) if first <= row["observed_at_ms"] <= last]
            if len(rows) != int(data.get("observed_count", 1)):
                raise ValueError(f"missing socket-poll evidence for {original['event_id']}")
            raw = {"file": "conn_poll.log", "rows": rows}
            event["event_type"] = "connection_observed"
            event["data"]["poll_samples"] = event["data"].pop("observed_count", 1)
        else:
            raise ValueError(f"unsupported lab collector {collector}")
        event["source_system"] = SOURCE_SYSTEM
        event["data"]["capture_collector"] = collector
        event["data"]["process_identity_basis"] = "first-observed-exec"
        if original["event_type"] == "process_exec":
            parent = parents.get(event["data"].get("process_ref"))
            if parent:
                event["data"]["parent_ref"] = parent
        for field in ("process_ref", "parent_ref", "child_ref", "acting_process_ref"):
            if event["data"].get(field):
                event["data"][field] = _first_seen_ref(str(event["data"][field]))
        event["subject_refs"] = [_first_seen_ref(ref) for ref in original["subject_refs"]]
        path = (event["data"].get("executable") if event["event_type"] == "process_exec"
                else event["data"].get("path") if event["event_type"] == "file_event" else None)
        if path:
            file_ref = f"file:{host_id}:path:{path}"
            event["data"]["file_ref"] = file_ref
            if file_ref not in event["subject_refs"]:
                event["subject_refs"].append(file_ref)
        event["capture_evidence"] = {
            "bundle_id": bundle_digest,
            "collector": collector,
            "window_start_ms": start,
            "window_end_ms": end,
            "raw": raw,
        }
        projected.append(event)
    if not any(e["event_type"] == "connection_observed" for e in projected):
        raise ValueError("capture has no attributable socket observations")
    return bundle_digest, projected


def import_capture(bundle: Path, store_path: Path, *, case_id: str, host_id: str) -> dict:
    digest, events = collect_observations(bundle, case_id, host_id)
    parser = LabCaptureParser()
    manifest = DatasetManifest(
        tenant_id=f"lab-capture:{case_id}:{digest[:16]}", source_identity="lab-bundle-import",
        dataset_id=f"lab-capture:{case_id}", dataset_version=digest[:16], batch_id=digest[:16],
        source_system=SOURCE_SYSTEM, connector_version="lab-bundle-import/1.0",
        parser_name=parser.name, parser_version=parser.version,
        expected_activity_domains=["process", "file", "network"], expected_record_count=len(events),
    )
    store = SQLiteActivityStore(store_path)
    try:
        existing = store.connection.execute(
            "SELECT payload_json FROM raw_records WHERE tenant_id=? AND source_system=? LIMIT 1",
            (manifest.tenant_id, SOURCE_SYSTEM),
        ).fetchone()
        if existing and json.loads(existing["payload_json"]).get("host_id") != host_id:
            raise ValueError("this capture was already imported with a different host label")
        report = BatchIngestionService(store, parser).ingest_payloads(manifest, events)
    finally:
        store.close()
    if report.failed_records:
        raise RuntimeError(f"capture import incomplete: {report.failed_records} records failed")
    return {"bundle_id": digest, "host_label": host_id, "records": len(events),
            "imported": report.imported_records, "duplicates": report.duplicate_records,
            "activities": report.produced_activities, "domains": report.activity_domains}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--store", type=Path, required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--host-id", required=True,
                        help="Explicit capture host label; not a discovered hostname")
    args = parser.parse_args()
    print(json.dumps(import_capture(args.bundle, args.store, case_id=args.case_id, host_id=args.host_id),
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
