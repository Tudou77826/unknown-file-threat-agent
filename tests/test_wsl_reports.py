"""Offline rule/port checks plus an opt-in end-to-end run in Ubuntu."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from attack_lab.wsl_reports.run import build, collect, warehouse
from attack_lab.wsl_reports.workload import HOST, event
from threat_agent.bootstrap.report_scenario import EVENT
from threat_agent.bootstrap.settings import AppSettings
from threat_agent.bootstrap.workbench_bindings import build_event_service
from threat_agent.case_management import RunService, RunServiceConfig
from threat_agent.contracts import RunExecutionOutcome
from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api.routes import create_app


def example(expected, deliveries):
    server = f"process:{HOST}:1:1700000000000"
    process = f"process:{HOST}:2:1700000000100"
    rows = [
        event("process_snapshot", "process", {"process_ref": server, "pid": 1, "cmdline": "app"}, server),
        event("process_snapshot", "process", {
            "process_ref": process, "pid": 2, "parent_ref": server, "ppid": 1,
            "executable": "/usr/bin/python3", "cmdline": "worker",
        }, process),
        event("job_plan", "reports", {
            "job_id": "job", "expected_teams": expected, "planned_files": len(expected),
            "process_ref": server,
        }, server),
    ]
    for i, team in enumerate(deliveries):
        digest = hashlib.sha256(team.encode()).hexdigest()
        refs = {"job_id": "job", "request_id": f"request-{i}"}
        ports = {"client_port": 30000+i, "server_port": 5000}
        file = f"file:{HOST}:{digest}"
        rows += [
            event("network_connection", "network", {
                **refs, **ports, "outcome": "success", "process_ref": process,
                "source_endpoint_ref": f"endpoint:127.0.0.1:{30000+i}",
            }, process, "endpoint:127.0.0.1:5000"),
            event("http_access", "reports", {
                **refs, **ports, "team": team, "sha256": digest, "status": 200,
                "body_bytes": len(team), "process_ref": server,
            }, server),
            event("file_event", "file", {
                **refs, "sha256": digest, "file_ref": file, "path": f"/tmp/r{i}.csv",
                "acting_process_ref": process, "operation": "write", "bytes": len(team),
            }, process, file),
        ]
        rows[-1]["observed_at"] = f"2026-12-01T12:00:0{i}+00:00"
    return rows


@pytest.mark.parametrize("expected,actual,rule", [
    (["a", "b", "c", "d"], ["a", "b", "c", "d"], None),
    (["a"], ["a", "a"], None),
    (["a"], ["a", "a", "a", "a"], "repeated_export"),
    (["a"], ["b"], "outside_plan"),
])
def test_aggregate_rules_and_real_gateway(tmp_path, expected, actual, rule):
    out = tmp_path / "case"
    summary = build(out, example(expected, actual))
    assert [a["rule"] for a in summary["alerts"]] == ([rule] if rule else [])
    assert summary["jobs"][0]["files"] == len(actual)
    assert summary["activities"] == 3 + 3 * len(actual)
    if rule:
        assert (out / "alert-01.json").is_file()
        verified = summary["alerts"][0]["verified"]
        assert verified["observed"] == actual[-1] and len(verified["evidence"]) == 5
        assert verified["connections_by_worker"] == len(actual)
    with closing(sqlite3.connect(out / "activities.sqlite")) as db:
        assert db.execute("SELECT count(*) FROM security_alerts").fetchone()[0] == int(bool(rule))


def test_slow_repeated_writes_do_not_trigger(tmp_path):
    rows = example(["a"], ["a"] * 3)
    rows[-1]["observed_at"] = "2026-12-01T12:01:01+00:00"
    assert not warehouse(tmp_path / "slow.sqlite", rows)[1]


def test_workbench_selects_exact_alert_without_copying_or_leaking_rules(tmp_path):
    first = example(["a"], ["a"] * 4)
    second = example(["b"], ["a"])[2:]
    for event_row in second:
        data = event_row["data"]
        data["job_id"] = "another-job"
        if "request_id" in data:
            data["request_id"] = "another-request"
    second[-1]["data"]["path"] = "/tmp/another.csv"
    out = tmp_path / "sample"
    build(out, first + second)
    settings = AppSettings.load(env_file=tmp_path / "absent", environ={
        "WORKBENCH_ALERT_ACTIVITY_STORE_PATH": str(out / "activities.sqlite"),
        "DEMO_DATA_STORE_PATH": str(tmp_path / "reference.sqlite"),
        "DEMO_RUNTIME_STORE_PATH": str(tmp_path / "runtime.sqlite"),
    })
    events = build_event_service(settings)
    calls = []

    class Offline:
        def execute(self, request, *, emit):
            calls.append(request)
            return RunExecutionOutcome(artifacts={}, result_summary="test")

    with closing(RunService(
        RunServiceConfig(tenant_id=settings.application.default_tenant), execution=Offline(),
        resolve_case=lambda *_: "unused", store_path=settings.demo.runtime_store_path,
    )) as runs, TestClient(create_app(InMemoryCaseReadStore(), demo_run_service=runs,
                                      event_service=events)) as client:
        url = f"/api/events/{EVENT}"
        listing = client.get("/api/events").json()["events"]
        assert len(listing) == 3 and listing[0]["event_id"] == EVENT
        assert listing[0]["activity_count"] == len(first + second)
        assert listing[0]["alert_count"] == 2 and listing[0]["job_count"] == 2
        assert "选择告警" in client.get("/workbench/events").text
        html = client.get(f"/workbench/events/{EVENT}").text
        assert "发起调查" in html and "/workbench/data" not in html
        detail = client.get(url).json()
        assert len({a["case_id"] for a in detail["alerts"]}) == 2
        assert len({a["payload"]["File_hash"] for a in detail["alerts"]}) == 1
        assert client.get(url+"/activities?job_id=unknown").status_code == 404
        filtered = client.get(url+"/activities?job_id=another-job&activity_type=file").json()
        assert filtered["total_filtered"] == 1
        assert filtered["records"][0]["raw"]["event_id"] == second[-1]["event_id"]
        assert client.get(url+"/activities?q=another-request").json()["total_filtered"] == 3
        assert len(client.get(url+"/activities?page_size=5&page=2").json()["records"]) == 5
        assert client.post(url+"/alerts/unknown/investigate").status_code == 404
        alert = next(a for a in detail["alerts"] if a["job_id"] == "another-job")
        route = "/alerts/" + alert["file_event"] + "/investigate"
        assert client.post("/api/events/ref:c2-benign-reference"+route).status_code == 404
        launched = client.post(url+route, json={"File_path": "wrong"})
        assert launched.status_code == 202
        run_id = launched.json()["run_id"]
        deadline = time.monotonic() + 5
        while runs.is_run_active(run_id) and time.monotonic() < deadline:
            time.sleep(.02)
        assert len(calls) == 1 and calls[0].case_id == alert["case_id"]
        assert calls[0].alert == alert["payload"]
        assert calls[0].alert["File_path"] == "/tmp/another.csv"
        assert "outside_plan" not in json.dumps(calls[0].alert)
        refreshed = client.get(url).json()["alerts"]
        assert [a["job_id"] for a in refreshed if a["runs"]] == ["another-job"]
        listing = client.get("/api/events").json()["events"]
        assert len(listing) == 3 and listing[0]["investigated"] == 1
        with closing(sqlite3.connect(out / "activities.sqlite")) as db:
            assert db.execute("SELECT count(*) FROM security_alerts WHERE source_system='workbench-manual'").fetchone()[0] == 0
            assert db.execute("SELECT count(*) FROM security_alerts WHERE source_system='wsl-reports'").fetchone()[0] == 2


@pytest.mark.parametrize("broken", ["sha256", "request_id", "client_port"])
def test_partial_correlation_fails_closed(tmp_path, broken):
    rows = example(["a"], ["a"])
    rows[-2]["data"][broken] = "different"
    with pytest.raises(ValueError, match="incomplete evidence"):
        warehouse(tmp_path / "broken.sqlite", rows)


@pytest.mark.skipif(os.getenv("SECAGENT_TEST_WSL") != "1", reason="requires local Ubuntu-24.04")
def test_isolated_wsl_workload(tmp_path):
    records = collect("mixed", 1, 0, 16)
    summary = build(tmp_path / "wsl", records)
    assert {a["rule"] for a in summary["alerts"]} == {"repeated_export", "outside_plan"}
    assert len(summary["jobs"]) == 4 and len(summary["alerts"]) == 2
    assert summary["events"]["file_event"] == summary["events"]["network_connection"] == 10
    for row in records:
        if row["event_type"] == "process_snapshot":
            assert row["data"]["uid"] != 0
        if row["event_type"] == "file_event":
            assert row["data"]["inotify"]["mask"] & 8
