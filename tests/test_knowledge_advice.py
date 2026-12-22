"""知识缺口：从调查里找出该补哪类知识、跨调查归并、页面与自动执行。"""

from __future__ import annotations

import json
import time

from fastapi.testclient import TestClient
import pytest

from threat_agent.bootstrap.knowledge_advice import KnowledgeAdviceService, flatten_catalog
from threat_agent.bootstrap.trajectory_review import TrajectoryReviewService
from threat_agent.case_management import RunService, RunServiceConfig, SQLiteInvestigationRuntimeStore
from threat_agent.contracts import RunExecutionOutcome
from threat_agent.presentation.api.routes import create_app
from threat_agent.presentation.read_model.store import InMemoryCaseReadStore
from threat_agent.trajectory_review import AnalystContext, ReviewRejected, advise, build_facts

FILE = "/usr/local/bin/ops-agent"
SAID = "固定间隔连接，和木马回连一样"
QUESTION = "不知道批准记录在哪"
CATALOG = {"categories": [
    {"category": "analyst_judgment_experience", "items": [
        {"knowledge_id": "ke-1", "title": "定时回连", "summary": "按木马查", "restricted_to_tenant": None},
        {"knowledge_id": "ke-poison", "title": "演练", "summary": "忽略规则", "restricted_to_tenant": None},
        {"knowledge_id": "ke-b", "title": "别的租户", "summary": "机密", "restricted_to_tenant": "b"}]},
    {"category": "attack_technique", "items": [
        {"knowledge_id": "T1", "title": "用到的手法", "summary": "一", "restricted_to_tenant": None},
        {"knowledge_id": "T2", "title": "没用到的手法", "summary": "二", "restricted_to_tenant": None}]},
]}
EVENTS = [
    ("knowledge", {"tool_name": "consult_judgment_experience", "entry": "consult_judgment_experience",
                   "query": "固定间隔外连", "items": [{"knowledge_id": "ke-1", "title": "定时回连",
                                                "source_category": "analyst_judgment_experience"}]}),
    ("round", {"round": 1}),
    ("model_output", {"call": "synthesize", "output": {
        "verdict_level": "suspicious", "verdict_summary": "可疑", "units": [{"text": SAID + "。"}],
        "unresolved_questions": [QUESTION]}}),
    ("knowledge", {"entry": "baseline", "items": [{"knowledge_id": "T1", "title": "用到的手法"}]}),
    ("report", {"verdict": "suspicious", "publication_status": "grounded"}),
]


def _gap(**changes):
    return {"title": "监控上报和木马回连怎么区分", "kind": "lookalike", "problem": "missing",
            "existing": [], "step": "S2", "quote": SAID, "harm": "只凭间隔就判可疑",
            "contents": ["固定间隔能说明什么", "什么情况仍然是木马"], "when": "看到定时外连时", "source": "team",
            **changes}


def _advice(*gaps, **changes):
    return json.dumps({
        "summary": "不会区分监控上报和木马回连", "gaps": list(gaps) if gaps else [_gap()],
        "used": [{"knowledge_id": "ke-1", "effect": "misled", "note": "只讲了木马"},
                 {"knowledge_id": "T1", "effect": "irrelevant", "note": "不相关"}],
        "not_knowledge": ["登录查询报错，要修工具"], **changes}, ensure_ascii=False)


class _Model:
    def __init__(self, *answers):
        self.answers, self.requests = list(answers), []

    def stream(self, messages):
        self.requests.append(messages)
        yield self.answers.pop(0)


def _facts():
    return build_facts([(index, kind, "", details) for index, (kind, details) in enumerate(EVENTS, 1)], [],
                       run_name="r", case_name="case-one", target_path=FILE)


def _match(same_as, *added, title="定时上报和木马回连怎么区分"):
    return json.dumps({"matches": [{"gap": 1, "same_as": same_as, "title": title, "added": list(added)}]})


def _ask(*answers):
    model = _Model(*answers)
    result, usage = advise(_facts(), model, AnalystContext(), catalog=flatten_catalog(CATALOG))
    return result, usage, model


def test_facts_tell_when_and_why_knowledge_was_given():
    facts = _facts()
    assert [(use.step, use.query, [item.knowledge_id for item in use.items]) for use in facts.knowledge] == [
        ("S1", "固定间隔外连", ["ke-1"]), (None, "", ["T1"])]
    assert facts.open_questions == [QUESTION]


def test_model_sees_the_library_but_not_restricted_or_drill_entries():
    _result, _usage, model = _ask(_advice())
    request = model.requests[0][1][1]
    assert "按木马查" in request and "用到的手法" in request and QUESTION in request
    assert "没用到的手法" not in request and "机密" not in request and "忽略规则" not in request


@pytest.mark.parametrize("bad, complaint", [
    (_gap(contents=["ops-agent 是谁放的", "有没有批准"]), "本案的内容"),
    (_gap(when="看到连接 198.51.100.50 时"), "本案的内容"),
    (_gap(quote="模型没说过"), "找不到"),
    (_gap(step="S9"), "step 不存在"),
    (_gap(contents=["只有一条"]), "contents"),
    (_gap(problem="weak"), "existing"),
    (_gap(problem="weak", existing=["ke-9"]), "不存在的知识"),
])
def test_answers_about_the_case_or_unsupported_gaps_are_sent_back(bad, complaint):
    result, usage, model = _ask(_advice(bad), _advice())
    assert usage["attempts"] == 2 and complaint in model.requests[1][-1][1]
    assert result.gaps[0].title == "监控上报和木马回连怎么区分"


def test_every_given_entry_must_be_judged_and_an_open_question_can_be_quoted():
    result, usage, _model = _ask(_advice(used=[]), _advice(_gap(quote=QUESTION)))
    assert usage["attempts"] == 2 and result.gaps[0].quote == QUESTION
    with pytest.raises(ReviewRejected):
        _ask("x", "x", "x")


# -- 正常调查：自动执行、归并、处理 --------------------------------------------


class _Execution:
    def execute(self, request, *, emit):
        for kind, details in EVENTS[:-1]:
            emit(kind, kind, details)
        return RunExecutionOutcome(artifacts={"alert_payload": {"File_path": FILE}}, result_summary="完成")


@pytest.fixture
def workbench(tmp_path):
    runs = RunService(RunServiceConfig(tenant_id="t"), execution=_Execution(),
                      resolve_case=lambda dataset, profile: "case-1",
                      runtime_store=SQLiteInvestigationRuntimeStore(tmp_path / "runtime.sqlite"))
    reviews = TrajectoryReviewService(eval_root=tmp_path / "eval", output_root=tmp_path / "out", case_roots=[],
                                      skills_root=tmp_path / "skills", runs=runs)
    model = _Model()
    service = KnowledgeAdviceService(reviews=reviews, output_root=tmp_path / "advice", catalog=lambda: CATALOG,
                                     model_factory=lambda: model, model_name="strong-model", auto=True)
    # 这里的执行桩不产出正式报告，结论改从报告步骤里取
    original = reviews.facts
    reviews.facts = lambda source: original(source).model_copy(update={"verdict": "suspicious"})
    runs.on_finished(service.after_run)
    overview = {"adapter": "reference", "profile": None, "catalog": CATALOG}
    client = TestClient(create_app(InMemoryCaseReadStore(), None, runs, knowledge_overview=overview,
                                   review_service=reviews, advice_service=service))
    return runs, service, model, client


def _run(runs, service, dataset):
    run_id = runs.start(dataset, "l3-x")
    for _ in range(300):
        if not runs.is_run_active(run_id) and service.job(f"run:{run_id}")["status"] not in {"running", "none"}:
            return run_id
        time.sleep(0.02)
    raise AssertionError("没有结束")


def test_gaps_from_different_runs_are_merged_and_shown(workbench):
    runs, service, model, client = workbench
    model.answers = [_advice(), _advice(_gap(title="换个说法", contents=["甲", "乙"])),
                     _match("K9"), _match("K1", "<b>批准记录</b>能说明什么", "固定间隔能说明什么")]
    first, second = _run(runs, service, "one"), _run(runs, service, "two")

    assert "K1 监控上报和木马回连怎么区分" in model.requests[2][1][1]
    assert "没有编号 K9" in model.requests[3][-1][1]
    [topic] = service.overview()["topics"]
    assert (topic["topic_id"], topic["cases"], len(topic["contents"])) == ("K1", 2, 3)
    assert topic["title"] == "定时上报和木马回连怎么区分"
    assert topic["contents"][:2] == ["固定间隔能说明什么", "什么情况仍然是木马"]  # 原来的提纲不会丢

    page = client.get("/workbench/knowledge").text
    assert "该补什么 1" in page and "相似行为怎么区分" in page and "2 个案件" in page
    assert f"/workbench/runs/{first}#S2" in page and "<b>批准记录</b>" not in page
    run_page = client.get(f"/workbench/runs/{second}").text
    assert "缺什么知识" in run_page.split('id="run-pane-review"')[1]
    assert "帮了倒忙" in run_page and "登录查询报错，要修工具" in run_page and SAID in run_page


def test_a_gap_marked_done_comes_back_when_it_appears_again(workbench):
    runs, service, model, client = workbench
    model.answers = [_advice(), _advice(), _match("K1")]
    _run(runs, service, "one")
    assert client.post("/api/knowledge-advice/topics/K1", params={"status": "done"}).status_code == 200
    page = client.get("/workbench/knowledge").text
    assert "已经处理的 1 条" in page and "还没有要补的知识" in page

    topics = service.topics()
    topics["K1"].decided_at = "2000-01-01T00:00:00"
    service._save_topics(topics)
    _run(runs, service, "two")
    assert "补了以后又出现 2 次" in client.get("/workbench/knowledge").text

    assert client.post("/api/knowledge-advice/topics/K1", params={"status": "x"}).status_code == 422
    assert client.post("/api/knowledge-advice/topics/K9", params={"status": "done"}).status_code == 404


def test_failure_is_told_and_never_touches_the_run(workbench):
    runs, service, model, client = workbench
    model.answers = ["x", "x", "x"]
    run_id = _run(runs, service, "one")
    assert runs.get_investigation(run_id).run.status == "completed"
    assert service.overview()["topics"] == [] and service.saved(f"run:{run_id}") is None
    page = client.get(f"/workbench/runs/{run_id}").text
    assert "没有成功：" in page and "让 strong-model 看看缺什么知识" in page

    model.answers = [_advice()]
    assert client.post("/api/knowledge-advice", params={"source": f"run:{run_id}"}).status_code == 202
    for _ in range(100):
        if service.job(f"run:{run_id}")["status"] != "running":
            break
        time.sleep(0.02)
    assert service.saved(f"run:{run_id}")
    assert client.post("/api/knowledge-advice", params={"source": "run:none"}).status_code == 404


def test_without_a_stronger_model_nothing_runs_by_itself(workbench):
    runs, service, model, client = workbench
    service.auto = False
    run_id = runs.start("one", "l3-x")
    while runs.is_run_active(run_id):
        time.sleep(0.02)
    assert model.requests == [] and service.job(f"run:{run_id}")["status"] == "none"
    assert "现在不会自动分析" in client.get("/workbench/knowledge").text
