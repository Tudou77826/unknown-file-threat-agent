"""Run a bounded WSL workload and build separate ETL and SecAgent stores."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))

from threat_agent.bootstrap.report_scenario import alert_payload, register_sample
from threat_agent.case_management import SingleHostBoundaryPolicy, initialize_state
from threat_agent.contracts import DatasetManifest, FileHash, ToolRuntimeContext, UnknownFileAlert
from threat_agent.data_foundation import (
    BatchIngestionService, ReferenceEventParser, SQLiteActivityStore, SQLiteAlertStore,
    SituationalAwarenessDataAdapter,
)
from threat_agent.data_foundation.adapters.parsers import ServerSnapshotParser
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from threat_agent.judgment import InvestigationToolGateway


SOURCE = "wsl-reports"
LABELS = {"repeated_export": "同一报表重复导出", "outside_plan": "导出部门与任务计划不符"}


def collect(profile, rounds, interval, seed):
    if profile not in ("normal", "mixed") or not 1 <= rounds <= 30 or not 0 <= interval <= 60:
        raise ValueError("invalid lab parameters")
    # Only network setup needs root. Do not fall back to the host network on failure.
    launch = (
        "/usr/sbin/ip link set dev lo up; "
        "exec /usr/bin/setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs "
        "/usr/bin/python3 -IB ./workload.py"
    )
    params = dict(profile=profile, rounds=rounds, interval=interval, seed=seed)
    result = subprocess.run(
        ["wsl.exe", "-d", "Ubuntu-24.04", "-u", "root", "--exec",
         "/usr/bin/unshare", "--net", "/bin/sh", "-ec", launch],
        cwd=HERE, input=json.dumps(params), text=True, encoding="utf-8", errors="replace",
        capture_output=True, timeout=60 + rounds * (interval + 85),
    )
    if result.returncode:
        raise RuntimeError("WSL collection failed: " + (result.stderr or result.stdout)[-1800:])
    return json.loads(result.stdout)


def warehouse(path, records):
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE raw_events(event_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        db.executemany("INSERT INTO raw_events VALUES (?,?)", (
            (row["event_id"], json.dumps(row, ensure_ascii=False)) for row in records
        ))
        db.executescript((HERE / "warehouse.sql").read_text(encoding="utf-8"))
        counts = Counter(r["event_type"] for r in records)
        joined = db.execute("SELECT count(*) FROM export_detail").fetchone()[0]
        jobs = [dict(r) for r in db.execute("SELECT * FROM job_rollup ORDER BY first_write")]
        if not joined or len(jobs) != counts["job_plan"] or any(
            joined != counts[k] for k in ("http_access", "file_event", "network_connection")
        ):
            raise ValueError("incomplete evidence: unmatched plans, requests, connections or files")
        findings = [dict(r) for r in db.execute("SELECT * FROM findings ORDER BY written_at")]
        return jobs, findings


class ReportParser(ReferenceEventParser):
    name = "wsl-report-events"
    version = "1.0"

    def parse(self, record, payload):
        data = payload["data"]
        if payload["event_type"] == "process_snapshot":
            process, = ServerSnapshotParser().parse(record, payload)
            return [process.model_copy(update={"command_line": data["cmdline"]})]
        activity, = super().parse(record, payload)
        if activity.activity_type == "file":
            return [activity.model_copy(update={"content_digest": data["sha256"], "outcome": "success"})]
        if activity.activity_type == "network":
            return [activity.model_copy(update={"source_endpoint_ref": data["source_endpoint_ref"]})]
        return [activity]


def validate_query(port, payload, finding):
    """Exercise the actual investigation tools, without a model or external calls."""
    state = initialize_state(payload)
    ids = dict(tenant_id="default", case_id=state.case_id, run_id=uuid.uuid4().hex)
    gateway = InvestigationToolGateway(port, SingleHostBoundaryPolicy(**ids))
    context = ToolRuntimeContext(**ids, scope=state.scope)

    def query(tool, **args):
        result = gateway.invoke(tool, args, context, state.tool_ledger)
        if not hasattr(result, "activities"):
            raise RuntimeError(f"query failed: {tool}: {result}")
        return result.activities

    files = query("query_file_activities", file_refs=state.scope.entity_ids,
                  operations=["write"], limit=1000)
    anchor, = [f for f in files if f.path == payload["File_path"]]
    refs = [anchor.acting_process_ref]
    processes = query("query_process_activities", process_refs=refs)
    network = query("query_network_activities", process_refs=refs)
    if anchor.source_record_id != finding["file_event"] or not any(
        p.source_record_id == finding["process_event"] for p in processes
    ) or not any(n.source_record_id == finding["network_event"] for n in network):
        raise ValueError("missing evidence for file, worker or connection")
    application = query("query_extension_activities", host_refs=state.scope.host_ids, limit=1000)
    evidence = {a.source_record_id: a for a in [anchor, *processes, *network, *application]}
    keys = ["file_event", "process_event", "network_event", "http_event", "plan_event"]
    raw_refs = [evidence[finding[k]].activity_id for k in keys]
    result = gateway.invoke("get_raw_records", {"activity_refs": raw_refs}, context, state.tool_ledger)
    raw = {r.source_record_id: r.payload["data"] for r in result.records}
    if len(raw) != len(keys) or any(raw[finding[k]]["request_id"] != finding["request_id"]
                                    for k in ("file_event", "network_event", "http_event")):
        raise ValueError("incomplete raw evidence or request ID mismatch")
    plan, response = raw[finding["plan_event"]], raw[finding["http_event"]]
    if plan["job_id"] != response["job_id"] or plan["job_id"] != finding["job_id"]:
        raise ValueError("job plan mismatch")
    return {"file_event": anchor.source_record_id, "worker": finding["worker"],
            "connections_by_worker": len(network), "raw_request_id": finding["request_id"],
            "planned": plan["expected_teams"], "observed": response["team"],
            "evidence": {k: finding[k] for k in keys}}


def ingest(directory, records, findings):
    path = directory / "activities.sqlite"
    batch_id = directory.name
    parser = ReportParser()
    manifest = DatasetManifest(
        tenant_id="default", dataset_id=SOURCE, dataset_version="1", batch_id=batch_id,
        source_system=SOURCE, connector_version="1", parser_name=parser.name, parser_version=parser.version,
        expected_record_count=len(records),
    )
    with closing(SQLiteActivityStore(path)) as store, closing(SQLiteAlertStore(path)) as alerts:
        report = BatchIngestionService(store, parser).ingest_payloads(manifest, records)
        if report.failed_records or report.imported_records != len(records):
            raise RuntimeError(f"incomplete import: {report.failures[:2]}")
        port = SituationalAwarenessDataAdapter(
            SQLiteUnifiedInvestigationDataAdapter(store), alerts=alerts.query_alerts,
        )
        results = []
        for index, finding in enumerate(findings, 1):
            alert = UnknownFileAlert(
                tenant_id="default", source_system=SOURCE, source_record_id=finding["file_event"],
                host_ref=records[0]["host_id"], detected_at=datetime.now(timezone.utc),
                file_path=finding["path"], process_ref=finding["worker"], pid=finding["pid"],
                parent_pid=finding["parent_pid"], process_name=finding["executable"],
                file_hash=FileHash(algorithm="sha256", digest=finding["sha256"]),
                raw_reference=f"warehouse.sqlite#findings/{finding['file_event']}",
            )
            alerts.upsert_alert(alert)
            payload = alert_payload(alert)
            name = f"alert-{index:02d}.json"
            write_json(directory / name, payload)
            results.append({"input": name, "rule": finding["rule"], "job_id": finding["job_id"],
                            "verified": validate_query(port, payload, finding)})
        return report.produced_activities, results


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build(directory, records):
    directory.mkdir(parents=True, exist_ok=False)
    with (directory / "events.jsonl").open("w", encoding="utf-8") as stream:
        for row in records:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
    jobs, findings = warehouse(directory / "warehouse.sqlite", records)
    activities, alerts = ingest(directory, records, findings)
    register_sample(directory / "activities.sqlite", directory / "warehouse.sqlite")
    summary = {"events": dict(Counter(r["event_type"] for r in records)),
               "activities": activities, "jobs": jobs, "alerts": alerts}
    write_json(directory / "summary.json", summary)
    lines = [
        "# 报表导出调查样本", "",
        f"本轮共 {len(jobs)} 个任务，{activities} 条标准化活动，{len(alerts)} 条规则告警。",
        "订单为模拟数据。进程、回环通信与文件写入均在 Ubuntu 中实际发生。", "",
        "| 任务 | 计划部门 | 实际部门 | 写入份数 | 不同内容数 | 规则结果 |",
        "|---|---|---|---:|---:|---|",
    ]
    for job in jobs:
        links = [f"[{LABELS[a['rule']]}]({a['input']})" for a in alerts if a["job_id"] == job["job_id"]]
        lines.append(f"| {job['job_id'][:8]} | {', '.join(json.loads(job['teams']))} "
                     f"| {job['actual_teams']} | {job['files']} "
                     f"| {job['distinct_bodies']} | {'、'.join(links) or '未命中'} |")
    lines += ["", "规则命中只说明需要核查。报表均在隔离环境内生成，不能据此认定恶意或外传。",
              "有告警时，脚本通过 SecAgent 调查工具核对文件、进程、网络、任务计划及服务端访问原文。未调用模型。",
              "", "原始记录见 events.jsonl，明细与统计见 warehouse.sqlite，调查库为 activities.sqlite。"]
    (directory / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=["normal", "mixed"], default="mixed")
    parser.add_argument("--rounds", type=int, default=1, help="1–30 rounds")
    parser.add_argument("--interval", type=int, default=0, help="0–60 seconds between rounds")
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()
    records = collect(**vars(args))
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:6]
    directory = ROOT / "outputs" / SOURCE / run
    summary = build(directory, records)
    print(directory / "summary.md")
    print(f"{len(summary['jobs'])} jobs, {summary['activities']} activities, {len(summary['alerts'])} alerts")


if __name__ == "__main__":
    main()
