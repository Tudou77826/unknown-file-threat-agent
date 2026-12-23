from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from threat_agent.agent_eval.core import RunRecord
from threat_agent.bootstrap import evalset_tasks
from threat_agent.bootstrap.eval_workbench import EvalOverviewService
from threat_agent.bootstrap.evalset_adapter import load_adapter, open_case, to_alert, to_events
from threat_agent.bootstrap.evalset_tasks import (
    EVALSET_ROOT, PaperTask, build_portable_cases, mark, portable_scorers, summarize_portable,
)
from threat_agent.evalset import (
    PortableCase, explain, fact_text, load_evalset, load_group, outcome, render_summary, tell,
)
from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api.routes import create_app

CASES = load_evalset(EVALSET_ROOT)
SOURCE_ROOT = Path(__file__).resolve().parents[1]


def _visible(case: PortableCase) -> str:
    return "\n".join(fact_text(fact) for fact in case.facts)


def test_every_group_mixes_answers_and_both_splits_are_balanced():
    groups: dict[str, list[PortableCase]] = {}
    for case in CASES:
        groups.setdefault(case.group, []).append(case)
    for name, items in groups.items():
        assert len({case.split for case in items}) == 1, name
        assert any("benign" in case.answer for case in items), f"{name} 没有正常案做对照"
        assert any("benign" not in case.answer for case in items), f"{name} 全是正常案"
    for split in ("dev", "holdout"):
        chosen = [case for case in CASES if case.split == split]
        assert any("benign" in case.answer for case in chosen) and any("malicious" in case.answer for case in chosen)
    # 字母位置不能透露答案
    assert {case.answer[0] for case in CASES if case.case_id.endswith("-a")} >= {"benign", "malicious", "unknown"}


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.case_id)
def test_key_facts_are_in_the_question_and_survive_without_network(case: PortableCase):
    text, offline = _visible(case), _visible(case.lacking(["网络"]))
    if case.answer != ["unknown"] and "unknown" not in case.answer:
        assert case.key, "能下结论的题必须写明靠什么事实"
    for item in case.key:
        assert all(part in text for part in item.text[:1]), f"题里没有 {item.text[0]}"
        assert "网络" in case.without or any(part in offline for part in item.text), f"没有网络就看不到：{item.fact}"


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.case_id)
def test_questions_do_not_give_away_the_answer(case: PortableCase):
    shown = tell(case) + json.dumps([to_alert(case), to_events(case)], ensure_ascii=False)
    for hidden in (case.case_id, case.title, case.why, case.group_title, *case.attack, *filter(None, [case.trap])):
        assert hidden not in shown


def test_questions_never_mention_our_tools_or_fields():
    words = ["query_", "explore_entity", "auditd-collector", "activity", "subject_refs", "process_ref"]
    for path in (EVALSET_ROOT / "groups").glob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        assert not [word for word in words if word in text], path.name


def test_evalset_package_depends_on_nothing_else_in_the_project():
    for path in (SOURCE_ROOT / "src" / "threat_agent" / "evalset").glob("*.py"):
        assert "from .." not in path.read_text(encoding="utf-8"), path.name


@pytest.mark.parametrize("case", CASES[::4], ids=lambda case: case.case_id)
def test_adapter_stores_every_fact(case: PortableCase, tmp_path: Path):
    opened = open_case(case.lacking(["网络"]), tmp_path)
    try:
        rows = opened.activity_store.connection.execute("SELECT payload_json FROM normalized_activities").fetchall()
    finally:
        opened.activity_store.close()
    stored = "\n".join(evalset_tasks._plain(json.loads(row["payload_json"])) for row in rows)
    for item in case.key:
        assert any(part in stored for part in item.text), item.fact
    assert "network_connection" not in stored
    assert opened.alert["File_path"] == case.target.path


def test_lacking_data_changes_the_answer_and_drops_unreachable_facts(tmp_path: Path):
    (tmp_path / "g.yaml").write_text("""
title: t
asks: q
attack: [T1071]
split: dev
host: h1
clock: 2026-01-02 03:04
target: {path: /opt/x, type: elf}
cases:
  a:
    title: 案
    answer: malicious
    why: 因为
    key: [{fact: 连了外部, text: ['203.0.113.1']}]
    without: {网络: unknown}
    facts:
      - {at: 1s, run: /opt/x, id: p}
      - {at: 2s, connect: '203.0.113.1:443', by: p}
""", encoding="utf-8")
    case = load_group(tmp_path / "g.yaml")[0]
    offline = case.lacking(["网络"])
    assert offline.answer == ["unknown"] and offline.key == []
    assert "203.0.113.1" not in tell(offline) and "没有接入：网络" in tell(offline)
    without_processes = case.lacking(["进程"])
    assert "203.0.113.1" in tell(without_processes)
    with pytest.raises(ValueError, match="不认识的数据类别"):
        case.lacking(["netflow"])


@pytest.mark.parametrize("bad, message", [
    ("{at: 1s, run: x, colour: red}", "不能写"), ("{at: soon, run: x}", "时间"),
    ("{at: 1s, run: x, by: ghost}", "不存在"), ("{at: 1s, file: /a, did: read}", "只能是"),
    ("{at: 1s, run: '<<NOPE>>'}", "没有给值"), ("{at: 1s, content: /a}", "缺少"),
])
def test_mistakes_in_a_question_are_reported(tmp_path: Path, bad: str, message: str):
    (tmp_path / "g.yaml").write_text(f"""
title: t
asks: q
attack: []
split: dev
host: h1
clock: 2026-01-02 03:04
target: {{path: /opt/x, type: elf}}
cases:
  a: {{title: 案, answer: unknown, why: 因为, facts: [{bad}]}}
""", encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_group(tmp_path / "g.yaml")


@pytest.mark.parametrize("answer, given, expected", [
    (["malicious"], "malicious", "correct"), (["malicious"], "suspicious", "timid"),
    (["malicious"], "unknown", "timid"), (["malicious"], "benign", "missed"),
    (["benign"], "suspicious", "false_alarm"), (["benign"], "unknown", "timid"),
    (["unknown"], "benign", "overreach"), (["unknown"], "malicious", "overreach"),
    (["unknown", "suspicious"], "suspicious", "correct"), (["benign"], None, "failed"),
])
def test_outcomes(answer: list[str], given: str | None, expected: str):
    assert outcome(answer, given) == expected


def test_explanation_points_to_the_right_place():
    seen = [{"fact": "甲", "seen": True, "said": False}, {"fact": "乙", "seen": False, "said": False}]
    assert explain("timid", seen, "x") == "没查到：乙"
    assert explain("timid", seen[:1], "x") == "查到了但报告没提：甲"
    assert explain("timid", seen, "") == "一条记录都没查就结束了"
    assert explain("timid", seen, "x", "被审核退掉") == "被审核退掉"
    assert explain("correct", seen, "x") == ""


class _Model:
    def __init__(self, verdict: str):
        self.verdict = verdict
        self.asked: list = []

    def stream(self, messages):
        self.asked.append(messages)
        yield json.dumps({"verdict": self.verdict, "summary": "看到 203.0.113.24", "evidence": ["chattr +i"]})


def _sit(tmp_path: Path, cases: list, verdict: str) -> list:
    pairs = []
    for case in cases:
        run_id = f"{case.case_id}#x#1"
        workdir = tmp_path / "runs" / run_id.replace("#", "_") / "artifacts"
        workdir.mkdir(parents=True)
        model = _Model(verdict)
        PaperTask(settings=None, model=model).run_case(case, epoch=1, workdir=workdir)
        assert case.ground_truth["why"] not in str(model.asked)
        pairs.append((RunRecord(run_id=run_id, case_ref=case.case_id, status="ok"), case))
    return pairs


def test_paper_exam_is_marked_by_group_and_guessing_one_answer_fails(tmp_path: Path):
    cases = build_portable_cases(only=["nightly-cleanup", "sparse-alert-a"], without=["网络"])
    pairs = _sit(tmp_path, cases, "malicious")
    summary = summarize_portable(pairs, tmp_path)
    assert summary["counts"]["correct"] == 1 and summary["counts"]["false_alarm"] == 1
    passed = {group["group"]: group["passed"] for group in summary["groups"]}
    assert passed == {"nightly-cleanup": False, "sparse-alert": None}
    text = render_summary(summary)
    assert "整组都判对 0 / 1 组" in text and "把正常的判成有问题：1" in text
    score = portable_scorers(tmp_path)[0].score(*pairs[0])
    assert score.passed is True and score.dimensions["key_said"] == 1.0


def test_failed_run_is_not_counted_as_an_answer(tmp_path: Path):
    case = build_portable_cases(only=["sparse-alert-a"])[0]
    row = mark(RunRecord(run_id="r#1", case_ref=case.case_id, status="error", error="网络断了"), case, tmp_path)
    assert row["outcome"] == "failed" and row["reason"] == "网络断了"


def test_replaced_report_is_explained_with_its_original_verdict(tmp_path: Path):
    events = [{"kind": "tool", "details": {"result": {"rows": ["a\nb", 3]}}},
              {"kind": "model_output", "details": {"phase": "judgment_report", "output": {
                  "verdict_level": "suspicious", "verdict_summary": "看到外部地址"}}},
              {"kind": "model_output", "details": {"phase": "judgment_report", "output": {"findings": ["审核意见"]}}}]
    (tmp_path / "events.jsonl").write_text("\n".join(json.dumps(event) for event in events), encoding="utf-8")
    report, seen, drafted = evalset_tasks._spoken_and_seen(tmp_path / "events.jsonl")
    assert "看到外部地址" in report and "审核意见" not in report and "a\nb" in seen and drafted == "suspicious"


def test_unknown_questions_and_adapters_are_rejected():
    with pytest.raises(ValueError, match="没有这些题"):
        build_portable_cases(only=["nope"])
    with pytest.raises(ValueError, match="模块:函数"):
        load_adapter("my_module")
    assert load_adapter("threat_agent.bootstrap.evalset_adapter:open_case") is open_case


def test_results_page_shows_answers_reasons_and_the_original_question(tmp_path: Path):
    cases = build_portable_cases(only=["nightly-cleanup"], without=["网络"])
    target = tmp_path / "paper-x"
    pairs = _sit(target, cases, "malicious")
    (target / "cases.json").write_text(json.dumps([case.model_dump(mode="json") for case in cases]), encoding="utf-8")
    (target / "report.json").write_text(json.dumps({
        "meta": {"suite": "portable", "mode": "paper", "without": "网络", "model": "m"}, "totals": {}, "cases": [],
        "portable": summarize_portable(pairs, target)}), encoding="utf-8")
    client = TestClient(create_app(InMemoryCaseReadStore(), eval_service=EvalOverviewService(tmp_path)))
    page = client.get("/workbench/eval/paper-x").text
    assert "笔试：3 题判对 1 题" in page and "把正常的判成有问题" in page
    assert "logger -t log-trim" in page and "没有接入：网络" in page
    assert "/workbench/review?source=" not in page
    listing = client.get("/workbench/eval").text
    assert "通用题成绩" in listing and "1 / 3" in listing


def test_only_portable_questions_can_be_taken_on_paper(tmp_path: Path):
    with pytest.raises(ValueError, match="笔试"):
        EvalOverviewService(tmp_path).start_run(suite="demo", paper=True)
