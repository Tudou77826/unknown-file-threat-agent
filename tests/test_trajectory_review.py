"""调查梳理：事实计算、模型输出核对、页面与接口。"""

from __future__ import annotations

import json
from contextlib import nullcontext
from pathlib import Path
import sqlite3
import time
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from threat_agent.bootstrap.comparison_records import collect_comparison
from threat_agent.bootstrap.trajectory_review import TrajectoryReviewService
from threat_agent.case_management import RunService, RunServiceConfig, SQLiteInvestigationRuntimeStore
from threat_agent.contracts import RunExecutionOutcome
from threat_agent.data_foundation.ports import UnsupportedDataQuery
from threat_agent.judgment.application import tool_observation
from threat_agent.presentation.api.routes import create_app
from threat_agent.presentation.read_model.store import InMemoryCaseReadStore
from threat_agent.trajectory_review import (
    AnalystContext, ReviewRejected, StoredRecord, analyse, build_facts, facts as facts_module,
)
from threat_agent.trajectory_review.analyst import render_facts
from threat_agent.trajectory_review.models import ASPECTS

FILE = "/tmp/x/agent"
QUOTE = "已查实它只启动了自己"


def _row(name, kind, at, payload):
    return ("t", name, kind, at, "edr", f"raw-{name}", "host:h1", json.dumps(payload.get("subject_refs", [])),
            json.dumps(payload))


def _database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE normalized_activities (tenant_id, activity_id, activity_type, observed_at, source_system,"
        " source_record_id, host_ref, subject_refs_json, payload_json)")
    connection.executemany("INSERT INTO normalized_activities VALUES (?,?,?,?,?,?,?,?,?)", [
        _row("p1", "process", "2026-01-01T00:00:01Z", {
            "operation": "execute", "executable": FILE, "process_ref": "process:h1:10", "file_ref": "file:f",
            "path": FILE}),
        _row("p2", "process", "2026-01-01T00:00:02Z", {
            "operation": "execute", "executable": "/bin/sh", "command_line": "sh -c 'id'",
            "process_ref": "process:h1:11", "parent_process_ref": "process:h1:10"}),
        _row("p3", "process", "2026-01-01T00:00:03Z", {
            "operation": "execute", "executable": "/bin/other", "process_ref": "process:h1:99"}),
        _row("k1", "package", "2026-01-01T00:00:04Z", {"operation": "ownership_observed", "path": FILE}),
        _row("s1", "service", "2026-01-01T00:00:05Z", {"operation": "enable", "service_name": "agent",
                                                    "executable_ref": "file:f"}),
    ])
    connection.commit()
    connection.close()


def _events():
    query = {"kind": "tool", "details": {
        "tool_name": "query_process_activities", "arguments": {"executable": FILE, "host_refs": ["host:h1"]},
        "returned_count": 1, "evidence_ids": ["p1"]}}
    return [
        {"kind": "model_output", "details": {"phase": "judgment_planning", "message_batches": [
            [{"content": QUOTE + "，不用再查了"}]]}},
        query,
        {"kind": "round", "details": {"round": 1}},
        query,
        {"kind": "round", "details": {"round": 2}},
        {"kind": "model_output", "details": {"call": "synthesize", "output": {
            "verdict_level": "likely_malicious", "verdict_summary": "可疑", "units": [{"text": "它持续外联。"}]}}},
        {"kind": "model_output", "details": {"call": "semantic_review", "output": {
            "findings": [{"claim": "它持续外联", "reason": "只有一条"}]}}},
        {"kind": "validation", "details": {"issues": [{"message": "报告原文：它持续外联；核对意见：只有一条"}]}},
        {"kind": "report", "details": {"verdict": "insufficient_evidence", "publication_status": "fallback"}},
    ]


def test_new_review_steps_show_what_was_disputed_and_what_was_corrected():
    report = {"verdict_level": "suspicious", "verdict_summary": "可疑", "units": [{"text": "约 90 秒内完成。"}]}
    events = [
        ("model_output", {"call": "synthesize", "output": report}),
        ("model_output", {"call": "verdict_review", "output": {"level": "unknown", "why": "内容没看到"}}),
        ("gate", {"action": "verdict_disputed", "drafted": "suspicious", "why": "内容没看到", "question": "脚本内容"}),
        ("tool", {"tool_name": "query_file_contents", "arguments": {}, "returned_count": 0}),
        ("round", {"round": 3}),
        ("model_output", {"call": "rejudge_judgment", "output": report}),
        ("repair", {"action": "wording_fixed", "edits": [{"claim": "约 90 秒", "replacement": "120 秒"}]}),
        ("report", {"verdict": "suspicious", "publication_status": "grounded"}),
    ]
    facts = build_facts([(index, kind, "", details) for index, (kind, details) in enumerate(events, 1)], [],
                        run_name="r", case_name="c")
    assert [(step.kind, step.passed) for step in facts.steps] == [
        ("report", None), ("check", False), ("query", None), ("report", None), ("check", True), ("publish", None)]
    assert "可疑" in facts.steps[1].findings[0].claim and "脚本内容" in facts.steps[1].findings[0].reason
    assert facts.steps[4].findings[0].reason == "已改成“120 秒”"


def _review(**changes):
    def step(ref, status, **extra):
        return {"step": ref, "status": status, "did": "查了", **extra}

    review = {
        "headline": "第一次查进程时条件太窄", "origin_step": "S1", "story": ["只按路径查，<b>漏了</b> R2。"],
        "steps": [
            step("S1", "origin", missed="它启动的命令", missed_records=["R2"], misread="其实还启动了命令", quote=QUOTE),
            step("S2", "missed_chance"), step("S3", "affected"), step("S4", "ok"), step("S5", "affected"),
        ],
        "aspects": [{"aspect": key, "status": "ok", "answer": "没问题"} for key in ASPECTS],
        "fixes": [{"where": "tool", "change": "查到程序时带出它启动的进程", "why": "漏了子进程",
                   "verify": "第 1 轮能看到命令", "refs": ["S1"]}],
        "uncertain": [],
    }
    return {**review, **changes}


class _Model:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def stream(self, messages):
        self.requests.append(messages)
        yield self.answers.pop(0)


@pytest.fixture
def service(tmp_path):
    root = tmp_path / "eval" / "base"
    artifacts = root / "runs" / "case-a_cfg_1" / "artifacts"
    artifacts.mkdir(parents=True)
    _database(artifacts / "activities.sqlite")
    (artifacts / "events.jsonl").write_text(
        "\n".join(json.dumps({"sequence": index, **event}, ensure_ascii=False)
                  for index, event in enumerate(_events(), 1)), encoding="utf-8")
    (artifacts / "case_input.json").write_text(json.dumps({"File_path": FILE}), encoding="utf-8")
    (artifacts / "judgment.json").write_text(json.dumps({
        "verdict": {"level": "insufficient_evidence"}, "publication_status": "fallback",
        "created_at": "2026-01-01T01:00:00Z"}), encoding="utf-8")
    (artifacts.parent / "run_record.json").write_text(json.dumps({"case_ref": "case-a"}), encoding="utf-8")
    (root / "cases.json").write_text(json.dumps([
        {"case_id": "case-a", "ground_truth": {"label": "malicious", "verdict_level": "confirmed_malicious"}}]),
        encoding="utf-8")
    return TrajectoryReviewService(
        eval_root=tmp_path / "eval", output_root=tmp_path / "out", case_roots=[], skills_root=tmp_path / "skills",
        model_factory=lambda: _Model(json.dumps(_review())), model_name="strong-model")


SOURCE = "eval:base/case-a_cfg_1"


def test_facts_show_what_the_filter_hid_and_where_a_claim_began(service):
    facts = service.facts(SOURCE)

    assert [step.kind for step in facts.steps] == ["query", "query", "report", "check", "publish"]
    first, second = facts.steps[0].calls[0], facts.steps[1].calls[0]
    assert first.returned == ["R1"]
    assert first.missed == ["R2", "R3"]  # 有关联的排在前面
    assert first.blocked_by == [f"程序路径等于 {FILE}"]
    assert second.repeats == "S1"
    assert facts.record("R2").related and not facts.record("R3").related
    assert {record.ref: record.state for record in facts.records} == {
        "R1": "returned", "R2": "filtered", "R3": "filtered", "R4": "withheld", "R5": "not_queried"}
    assert facts.steps[3].findings[0].first_version == 1
    assert facts.correct is False


def test_wrong_database_is_never_reported_as_missed_records(service, tmp_path):
    database = tmp_path / "eval/base/runs/case-a_cfg_1/artifacts/activities.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("UPDATE normalized_activities SET activity_id = 'other-' || activity_id")
    connection.commit()
    connection.close()

    facts = service.facts(SOURCE)

    assert not facts.database_available
    assert not any(call.missed for step in facts.steps for call in step.calls)


@pytest.mark.parametrize("change, complaint", [
    ({"origin_step": "S2"}, "origin_step"),
    ({"steps": _review()["steps"][:-1]}, "steps 必须"),
    ({"steps": [{**_review()["steps"][0], "quote": "模型没说过的话"}, *_review()["steps"][1:]]}, "找不到"),
    ({"steps": [{**_review()["steps"][0], "missed_records": ["R1"]}, *_review()["steps"][1:]]}, "不是这一步漏掉的"),
    ({"steps": [{**_review()["steps"][0], "missed_records": ["R4"]}, *_review()["steps"][1:]]}, "不是这一步漏掉的"),
    ({"aspects": []}, "aspects 必须"),
])
def test_unsupported_review_is_sent_back_with_the_reason(service, change, complaint):
    model = _Model(json.dumps(_review(**change)), "```json\n" + json.dumps(_review()) + "\n```")

    review, usage = analyse(service.facts(SOURCE), model, AnalystContext())

    assert review.origin_step == "S1" and usage["attempts"] == 2
    assert complaint in model.requests[1][-1][1]


def test_review_is_refused_when_it_never_matches_the_facts(service):
    with pytest.raises(ReviewRejected):
        analyse(service.facts(SOURCE), _Model("不是 JSON", "{}", json.dumps(_review(origin_step=None))),
                AnalystContext())


def test_page_shows_facts_first_then_the_saved_review(service):
    client = TestClient(create_app(InMemoryCaseReadStore(), review_service=service))
    before = client.get("/workbench/review", params={"source": SOURCE}).text
    assert f"第 1 轮查进程时加了条件“程序路径等于 {FILE}”，漏了 1 条相关记录" in before
    assert "从头到尾没有查过“系统服务”，库里有 1 条相关记录" in before
    assert "第 2 轮又查进程，和第 1 轮的结果一样" in before
    assert "让 strong-model 梳理" in before

    assert client.post("/api/trajectory-review", params={"source": SOURCE}).status_code == 202
    for _ in range(100):
        job = client.get("/api/trajectory-review/job", params={"source": SOURCE}).json()
        if job["status"] != "running":
            break
        time.sleep(0.05)
    assert job["status"] == "completed", job

    after = client.get("/workbench/review", params={"source": SOURCE}).text
    assert "第一次查进程时条件太窄" in after and "从这里走偏" in after and QUOTE in after
    assert "<b>漏了</b>" not in after  # 模型文字一律转义
    assert "sh -c" in after
    assert service.headlines("base") == {"case-a_cfg_1": "第一次查进程时条件太窄"}

    saved = service.saved(SOURCE)
    saved["review"]["steps"].pop()
    service._path(SOURCE).write_text(json.dumps(saved), encoding="utf-8")
    assert service.view(SOURCE)["saved"] is None  # 步骤对不上的旧梳理不再显示


def test_failed_review_reports_why_and_saves_nothing(service):
    service.model_factory = lambda: _Model("x", "x", "x")
    service.start(SOURCE)
    for _ in range(100):
        if service.job(SOURCE)["status"] != "running":
            break
        time.sleep(0.05)
    assert service.job(SOURCE)["status"] == "failed" and service.job(SOURCE)["error"]
    assert service.saved(SOURCE) is None


@pytest.mark.parametrize("source", ["eval:../x", "eval:base/missing", "eval:base/../../x", "junk"])
def test_unknown_or_unsafe_source_is_not_found(service, source):
    client = TestClient(create_app(InMemoryCaseReadStore(), review_service=service))
    assert client.get("/workbench/review", params={"source": source}).status_code == 404


# -- 正常调查：结束后自动对照，直接标在运行页上 --------------------------------


def _activity(name, at="2026-01-01T00:00:01Z", kind="process", **payload):
    body = {"activity_id": name, "activity_type": kind, "observed_at": at, "source_system": "edr",
            "source_record_id": f"raw-{name}", "host_ref": "h1", **payload}
    return SimpleNamespace(model_dump=lambda mode: dict(body))


class _Data:
    """外部数据源：按类返回分页，可以指定某一类不支持或出错。"""

    def __init__(self, **pages):
        self.pages = pages
        self.queries = []

    def __getattr__(self, name):
        kind = name.removeprefix("query_")

        def query(request):
            self.queries.append(request)
            pages = self.pages.get(kind, [[]])
            if isinstance(pages, Exception):
                raise pages
            index = int(request.cursor or 0)
            following = str(index + 1) if index + 1 < len(pages) else None
            return SimpleNamespace(activities=pages[index],
                                   execution_boundary=SimpleNamespace(next_cursor=following))

        return query


PARENT = _activity("p1", executable=FILE, process_ref="process:h1:10", path=FILE)
CHILD = _activity("p2", "2026-01-01T00:00:02Z", executable="/bin/sh", command_line="sh -c 'id'",
                  process_ref="process:h1:11", parent_process_ref="process:h1:10")
TOOL = {"tool_name": "query_process_activities", "arguments": {"host_refs": ["h1"], "executable": FILE},
        "returned_count": 1, "evidence_ids": ["p1"],
        "result": {"activities": [{"activity_id": "p1", "host_ref": "h1", "observed_at": "2026-01-01T00:00:01Z"}]}}


def test_comparison_repeats_the_query_without_conditions():
    data = _Data(process=[[PARENT], [CHILD]], network=UnsupportedDataQuery("没有"), file=RuntimeError("超时"))

    found = collect_comparison(data, [{"kind": "tool", **TOOL}], tenant_id="t", case_id="c", run_id="r")

    first = data.queries[0]
    assert first.host_refs == ["h1"] and first.executable is None
    # 时间段取调查实际看过的范围，前后各留一小时
    assert (first.start_time.isoformat(), first.end_time.isoformat()) == (
        "2025-12-31T23:00:01+00:00", "2026-01-01T01:00:01+00:00")
    assert [record["activity_id"] for record in found["records"]] == ["p1", "p2"]
    assert found["failed"] == ["file"] and found["partial"] == []


def test_comparison_never_scans_everything_or_runs_forever():
    data = _Data()
    assert collect_comparison(data, [{"kind": "report"}], tenant_id="t", case_id="c", run_id="r") is None
    assert data.queries == []

    ticks = iter([0, 0, *[100] * 20])
    found = collect_comparison(_Data(process=[[PARENT], [CHILD]]), [{"kind": "tool", **TOOL}],
                               tenant_id="t", case_id="c", run_id="r", clock=lambda: next(ticks))
    assert len(found["records"]) == 1
    assert found["partial"] == ["process"] and "network" in found["failed"]


class _Execution:
    def __init__(self, error=None):
        self.error = error

    def execute(self, request, *, emit):
        emit("tool", "查进程", TOOL)
        emit("round", "第 1 轮", {"round": 1})
        emit("skill", "加载调查技能", {"tool_name": "load_skill", "skill_name": "linux-unknown-file"})
        emit("round", "第 2 轮", {"round": 2})
        if self.error:
            raise self.error
        return RunExecutionOutcome(artifacts={"alert_payload": {"File_path": FILE}}, result_summary="完成")


def _workbench(tmp_path, data, error=None):
    runs = RunService(RunServiceConfig(tenant_id="t"), execution=_Execution(error),
                      resolve_case=lambda dataset, profile: "case-1",
                      runtime_store=SQLiteInvestigationRuntimeStore(tmp_path / "runtime.sqlite"))
    service = TrajectoryReviewService(
        eval_root=tmp_path / "eval", output_root=tmp_path / "out", case_roots=[], skills_root=tmp_path / "skills",
        runs=runs, open_data=lambda: nullcontext(data))
    runs.on_finished(service.compare)
    client = TestClient(create_app(InMemoryCaseReadStore(), None, runs, review_service=service))
    return runs, service, client


def _finish(runs):
    run_id = runs.start("dataset", "l3-x")
    for _ in range(200):
        if not runs.is_run_active(run_id):
            return run_id
        time.sleep(0.02)
    raise AssertionError("调查没有结束")


@pytest.mark.parametrize("error", [None, RuntimeError("模型服务断开")])
def test_run_page_marks_what_each_step_missed(tmp_path, error):
    runs, _service, client = _workbench(tmp_path, _Data(process=[[PARENT, CHILD]]), error)

    page = client.get(f"/workbench/runs/{_finish(runs)}").text

    assert f"第 1 轮查进程时加了条件“程序路径等于 {FILE}”，漏了 1 条相关记录" in page
    trajectory, review = page.split('id="run-pane-review"')
    assert "调查进展" in trajectory and "漏了" not in trajectory  # 执行轨迹保持原样
    assert "sh -c" in review and "一步一步看" in review
    assert "第 2 轮" in page and "读调查技能" in page and "linux-unknown-file" in page
    assert ("模型服务断开" in page) is bool(error)


def test_reading_a_skill_is_told_to_the_model_as_success():
    facts = build_facts([
        (1, "skill", "", {"tool_name": "load_skill", "skill_name": "linux-unknown-file"}),
        (2, "round", "", {"round": 1})], [], run_name="r", case_name="c")
    text = render_facts(facts, AnalystContext())
    assert "读调查技能（load_skill）：linux-unknown-file；读取成功" in text
    assert "没有相关记录" not in text


def test_old_review_link_opens_the_run_page(tmp_path):
    runs, _service, client = _workbench(tmp_path, _Data())
    run_id = _finish(runs)
    response = client.get("/workbench/review", params={"source": f"run:{run_id}"}, follow_redirects=False)
    assert response.headers["location"] == f"/workbench/runs/{run_id}"
    assert client.get("/workbench/runs/none").status_code == 404


def test_comparison_failure_never_touches_the_result(tmp_path):
    runs, service, client = _workbench(tmp_path, _Data())
    service.open_data = lambda: (_ for _ in ()).throw(RuntimeError("数据源断开"))
    run_id = _finish(runs)
    assert runs.get_investigation(run_id).run.status == "completed"
    page = client.get(f"/workbench/runs/{run_id}").text
    assert "当时没有留下对照数据，看不出有没有漏查" in page and "漏了" not in page

    service.view = lambda source: 1 / 0
    page = client.get(f"/workbench/runs/{run_id}").text
    assert "调查进展" in page and 'data-run-tab="review"' not in page


def test_page_waits_while_the_comparison_is_running(tmp_path):
    runs, service, client = _workbench(tmp_path, _Data())
    service.compare = lambda run_id: None
    runs.on_finished(service.compare)
    run_id = _finish(runs)
    service._comparing.add(run_id)
    page = client.get(f"/workbench/runs/{run_id}").text
    assert "正在和数据库对照" in page and "comparing=true" in page
    assert client.get("/api/trajectory-review/job", params={"source": f"run:{run_id}"}).json()["comparing"] is True


def test_empty_old_run_is_not_blamed_with_todays_database(tmp_path):
    runs, service, _client = _workbench(tmp_path, _Data(process=[[CHILD]]))
    runs.on_finished(lambda run_id: None)
    run_id = _finish(runs)
    service.live_comparison = True
    assert not service.run_facts(run_id).database_available
    service._live.clear()
    service.open_data = lambda: nullcontext(_Data(process=[[PARENT, CHILD]]))
    facts = service.run_facts(run_id)
    assert facts.steps[0].calls[0].missed == ["R2"] and "现在的数据库" in facts.notes[0]


def _record(name, **payload):
    return StoredRecord(name, "process", "2026-01-01T00:00:01Z", "edr", f"raw-{name}", "h1", payload)


def test_rows_beyond_what_the_model_is_shown_are_not_counted_as_seen():
    assert facts_module.SHOWN_ACTIVITIES == tool_observation._MAX_BRIEF_ACTIVITIES
    rows = [_record(f"p{index}", process_ref=f"process:h1:{index}", file_ref="file:f") for index in range(52)]
    facts = build_facts(
        [(1, "tool", "", {"tool_name": "query_process_activities", "arguments": {"host_refs": ["h1"]},
                          "returned_count": 52, "evidence_ids": ["p0"],
                          "result": {"activities": [{"activity_id": row.activity_id} for row in rows]}}),
         (2, "round", "", {"round": 1})], rows, run_name="r", case_name="c")
    call = facts.steps[0].calls[0]
    assert len(call.returned) == 50 and call.hidden == call.missed == ["R51", "R52"]
    assert call.blocked_by == []


def test_busy_parent_process_does_not_make_everything_related():
    rows = [_record("target", process_ref="process:h1:t", parent_process_ref="process:h1:1", path=FILE),
            _record("child", process_ref="process:h1:c", parent_process_ref="process:h1:t"),
            *[_record(f"n{index}", process_ref=f"process:h1:n{index}", parent_process_ref="process:h1:1")
              for index in range(40)]]
    facts = build_facts([(1, "tool", "", {"tool_name": "query_process_activities", "evidence_ids": ["target"],
                                          "arguments": {"executable": "x"}}), (2, "round", "", {"round": 1}),
                         (3, "tool", "", {"tool_name": "query_process_activities", "evidence_ids": ["child"],
                                          "debug_replay": True})],
                        rows, run_name="r", case_name="c", target_path=FILE)
    assert {item.activity_id for item in facts.records if item.related} == {"target", "child"}
    # 调测重放追加的查询不算这次调查查到的
    assert facts.record("R2").state == "filtered"
