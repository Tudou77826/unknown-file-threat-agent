"""考完要能直接看出比上次好还是差。"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from threat_agent.bootstrap.eval_compare import compare_reports, compare_with, render_comparison
from threat_agent.bootstrap.eval_workbench import EvalOverviewService
from threat_agent.evalset import outcome, summarize_groups
from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api.routes import create_app


def _report(answers: dict[str, tuple[str, str | None]], *, when="2026-01-01T00:00:00", seconds=100.0):
    """题名 → (正确答案, 系统给出)。"""

    rows, cases = [], []
    for name, (answer, given) in answers.items():
        result = outcome([answer], given)
        rows.append({"case_id": name, "run_id": f"{name}#1", "title": f"案件{name}", "group": name, "group_title": name,
                     "group_size": 1, "answer": [answer], "why": "", "given": given, "outcome": result,
                     "facts": [], "reason": "没查到：外联" if result == "missed" else ""})
        cases.append({"case_id": name, "pass_at_k": {"all_epochs_passed": result == "correct"}, "runs": [{
            "status": "error" if given is None else "ok",
            "metrics_raw": {"duration_seconds": seconds, "model_calls": 10, "tool_calls": 12}}]})
    return {"meta": {"mode": "live", "suite": "portable", "generated_at": when}, "totals": {}, "dimensions": {},
            "cases": cases, "portable": summarize_groups(rows)}


GOOD = {f"q{index}": ("malicious", "malicious") for index in range(20)}


def test_unfinished_runs_and_missed_attacks_are_always_worse():
    for given, words in ((None, "没跑完"), ("benign", "判成了正常")):
        # 只错一题，数量上在波动范围内，也必须报变差
        compared = compare_reports(_report(GOOD | {"q1": ("malicious", "unknown")}), _report(GOOD | {"q0": ("malicious", given)}))
        assert compared["tone"] == "worse" and words in compared["headline"]
        assert [row["case_id"] for row in compared["worse"]] == ["q0"]
        assert [row["case_id"] for row in compared["better"]] == ["q1"]


def test_small_swings_are_not_called_progress():
    one = GOOD | {"q0": ("malicious", "suspicious")}
    many = GOOD | {f"q{index}": ("malicious", "suspicious") for index in range(6)}
    assert compare_reports(_report(one), _report(GOOD))["tone"] == "same"
    assert compare_reports(_report(many), _report(GOOD))["tone"] == "better"
    assert compare_reports(_report(GOOD), _report(many))["tone"] == "worse"


def test_only_questions_taken_both_times_are_compared():
    compared = compare_reports(_report(GOOD), _report({"q0": ("malicious", "malicious"), "new": ("benign", "unknown")}))
    assert compared["questions"] == 1 and compared["only_shared"] and not compared["worse"]
    with pytest.raises(ValueError, match="没有重合"):
        compare_reports(_report(GOOD), _report({"new": ("benign", "benign")}))


def _save(root: Path, name: str, report) -> None:
    (root / name).mkdir()
    (root / name / "report.json").write_text(json.dumps(report), encoding="utf-8")


def test_last_matching_exam_is_found_and_shown_on_the_page(tmp_path: Path):
    now = _report(GOOD | {"q0": ("malicious", "benign")}, when="2026-01-09T00:00:00", seconds=130.0)
    _save(tmp_path, "old", _report(GOOD, when="2026-01-02T00:00:00"))
    _save(tmp_path, "last", _report(GOOD, when="2026-01-05T00:00:00"))
    _save(tmp_path, "part", _report({"q0": ("malicious", "malicious")}, when="2026-01-06T00:00:00"))
    _save(tmp_path, "now", now)
    assert compare_with(tmp_path, "now", now)["against"] == "last"
    assert compare_with(tmp_path, "old", _report(GOOD, when="2026-01-02T00:00:00")) is None
    with pytest.raises(ValueError, match="没有这次考试"):
        compare_with(tmp_path, "now", now, "nope")
    text = render_comparison(compare_with(tmp_path, "now", now))
    assert "和 last 比：变差了" in text and "没查到：外联" in text and "| 平均每题用时（秒） | 100.0 | 130.0 |" in text

    client = TestClient(create_app(InMemoryCaseReadStore(), eval_service=EvalOverviewService(tmp_path)))
    page = client.get("/workbench/eval/now").text
    assert "和上次比" in page and "有恶意的被判成了正常" in page and "案件q0" in page
    assert "<option value='last' selected>" in page and "<option value='old'>" in page and "value='part'" not in page
    assert "<option value='old' selected>" in client.get("/workbench/eval/now?against=old").text
    assert client.get("/workbench/eval/now?against=nope").status_code == 404
    assert "和上次比" not in client.get("/workbench/eval/old").text


def test_comparison_tells_which_added_knowledge_was_used():
    before, after = _report(GOOD), _report(GOOD | {"q1": ("malicious", "unknown")})
    for report, used in ((before, {"q0": ["old"]}), (after, {"q0": ["old", "exp-1"], "q1": ["exp-1"]})):
        for group in report["portable"]["groups"]:
            for row in group["rows"]:
                row["knowledge"] = used.get(row["case_id"], [])
    text = render_comparison(compare_reports(before, after))
    assert "exp-1（新）：用在 2 题，其中判对 1 题" in text and "- old：用在 1 题，其中判对 1 题" in text
    assert "自己补的知识" not in render_comparison(compare_reports(_report(GOOD), _report(GOOD)))
