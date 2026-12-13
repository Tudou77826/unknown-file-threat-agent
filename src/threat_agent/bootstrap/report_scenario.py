"""Expose one WSL export sample from the configured local activity store.

The lab owns the event-to-job mapping. Only an opaque alert identifier travels
back from the browser at launch. Never send the simulation's rule labels or
expected answers to the investigator.
"""
from __future__ import annotations

from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from ..case_management.application.alert_intake import map_alert_to_payload
from ..case_management.application.intake import derive_case_id
from ..contracts import UnknownFileAlert

SOURCE = "wsl-reports"
EVENT = "scene:wsl-reports"
RULES = {"repeated_export": "重复导出", "outside_plan": "部门错配"}


def register_sample(store_path: Path, warehouse_path: Path) -> None:
    """Keep a small scene index with the workbench copy, including older captures."""
    with closing(sqlite3.connect(warehouse_path.resolve().as_uri() + "?mode=ro", uri=True)) as wh:
        wh.row_factory = sqlite3.Row
        jobs = {row["job_id"]: dict(row) for row in wh.execute(
            "SELECT job_id, teams, planned_files, files, distinct_bodies, written_bytes, "
            "first_write, last_write FROM job_rollup ORDER BY first_write, job_id"
        )}
        for job in jobs.values():
            job["teams"] = json.loads(job["teams"])
            job["actual"] = []
            job["records"] = []
        for row in wh.execute("SELECT * FROM export_detail ORDER BY written_at, request_id"):
            job = jobs[row["job_id"]]
            job["actual"].append(row["team"])
            job["pid"] = row["pid"]
            job["records"].extend(row[key] for key in (
                "plan_event", "server_event", "process_event", "network_event", "http_event", "file_event",
            ))
        for job in jobs.values():
            job["records"] = list(dict.fromkeys(job["records"]))
        findings = [dict(row) for row in wh.execute(
            "SELECT job_id, file_event, rule, written_at FROM findings ORDER BY written_at, file_event"
        )]
    with closing(sqlite3.connect(store_path)) as db, db:
        active = {row[0] for row in db.execute(
            "SELECT source_record_id FROM normalized_activities WHERE tenant_id='default' AND source_system=?",
            (SOURCE,),
        )}
        if not active or active != {eid for job in jobs.values() for eid in job["records"]}:
            raise ValueError("活动库与导出任务的记录不一致，无法注册场景")
        db.execute("CREATE TABLE IF NOT EXISTS report_scenario (source TEXT PRIMARY KEY, metadata TEXT NOT NULL)")
        db.execute("INSERT OR REPLACE INTO report_scenario VALUES (?, ?)", (
            SOURCE, json.dumps({"jobs": list(jobs.values()), "findings": findings}),
        ))


def alert_payload(alert: UnknownFileAlert) -> dict:
    payload, error = map_alert_to_payload(alert)
    if error:
        raise ValueError("该记录缺少可调查的文件路径或摘要")
    # Many jobs produce byte-identical files. Use the individual observation as case identity.
    payload["File_id"] = f"{SOURCE}-{alert.source_record_id}"
    if alert.process_ref and payload.get("Detail"):
        start = alert.process_ref.rsplit(":", 1)[-1]
        if start.isdigit():
            payload["Detail"]["context"][0]["processStartTime"] = int(start)
    return payload


def read_sample(path: Path) -> dict | None:
    if not path.is_file():
        return None
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='report_scenario'").fetchone():
            return None
        item = db.execute("SELECT metadata FROM report_scenario WHERE source=?", (SOURCE,)).fetchone()
        if item is None:
            return None
        metadata = json.loads(item[0])
        domains = db.execute(
            "SELECT host_ref, activity_type, count(*) FROM normalized_activities "
            "WHERE tenant_id='default' AND source_system=? GROUP BY host_ref, activity_type", (SOURCE,),
        ).fetchall()
        if len({row[0] for row in domains}) != 1:
            return None
        alerts = {key: UnknownFileAlert.model_validate_json(raw) for key, raw in db.execute(
            "SELECT source_record_id, payload_json FROM security_alerts "
            "WHERE tenant_id='default' AND source_system=? AND host_ref=?", (SOURCE, domains[0][0]),
        )}
    items = []
    for finding in metadata["findings"]:
        record_id = finding["file_event"]
        if record_id not in alerts:
            continue
        payload = alert_payload(alerts[record_id])
        items.append({**finding, "label": RULES.get(finding["rule"], "导出异常"),
                      "case_id": derive_case_id(payload), "payload": payload, "runs": []})
    jobs = metadata["jobs"]
    return {
        "event_id": EVENT, "kind": "report_exports", "dataset_id": SOURCE,
        "title": "订单报表导出", "host": domains[0][0], "source_label": "WSL 仿真",
        "source": "WSL 仿真", "data_domains": [{"type": key, "count": n} for _, key, n in domains],
        "activity_count": sum(n for _, _, n in domains), "job_count": len(jobs),
        "alert_count": len(items), "rule_counts": dict(Counter(a["label"] for a in items)),
        "jobs": jobs, "alerts": items,
    }


def activities(path: Path, *, job_id, activity_type, q, page, page_size):
    scene = read_sample(path)
    if not scene:
        raise KeyError(EVENT)
    filters = ["r.tenant_id='default'", "r.source_system=?"]
    params = [SOURCE]
    if job_id:
        job = next((j for j in scene["jobs"] if j["job_id"] == job_id), None)
        if job is None:
            raise KeyError(job_id)
        filters.append("r.source_record_id IN (" + ",".join("?" for _ in job["records"]) + ")")
        params.extend(job["records"])
    if activity_type:
        filters.append("a.activity_type=?")
        params.append(activity_type)
    if q.strip():
        filters.append("instr(lower(r.payload_json),lower(?))>0")
        params.append(q.strip())
    sql = (" FROM raw_records r JOIN normalized_activities a "
           "USING(tenant_id,source_system,source_record_id) WHERE " + " AND ".join(filters))
    page_size = min(100, max(5, page_size))
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        total = db.execute("SELECT count(*)" + sql, params).fetchone()[0]
        pages = max(1, (total + page_size - 1) // page_size)
        page = min(max(1, page), pages)
        rows = db.execute(
            "SELECT r.payload_json, a.activity_type" + sql +
            " ORDER BY r.observed_at,r.source_record_id LIMIT ? OFFSET ?",
            [*params, page_size, (page-1)*page_size],
        ).fetchall()
    return {"event_id": EVENT, "page": page, "page_size": page_size, "total_pages": pages,
            "total_filtered": total, "total_event_activities": scene["activity_count"],
            "records": [{"activity_type": kind, "raw": json.loads(raw)} for raw, kind in rows]}
