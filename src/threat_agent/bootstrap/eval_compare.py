"""和上一次考试比：变好了还是变差了，差在哪几道题。只比两次都考过的题。"""

from __future__ import annotations

import json
from pathlib import Path
from statistics import mean
from typing import Any

from ..agent_eval import diff_baselines
from ..evalset import ANSWERS, OUTCOMES

# 同一份代码反复考 47 题，成绩会上下差 3 题左右
_NORMAL_SWING = 3 / 47
_NUMBERS = {"duration_seconds": "平均每题用时（秒）", "model_calls": "平均调用模型次数", "tool_calls": "平均查询次数"}


def _rows(report: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {}
    for group in report["portable"]["groups"]:
        for row in group["rows"]:
            found.setdefault(row["case_id"], []).append(row)
    return found


def _only(report: dict[str, Any], names: set[str]) -> dict[str, Any]:
    return {**report, "cases": [case for case in report["cases"] if case["case_id"] in names]}


def _facts(report: dict[str, Any], names: set[str]) -> dict[str, float]:
    rows = [row for name, items in _rows(report).items() if name in names for row in items]
    runs = [run["metrics_raw"] for case in report["cases"] if case["case_id"] in names for run in case["runs"]
            if run["status"] == "ok"]
    return {
        **{name: sum(row["outcome"] == name for row in rows) for name in ("correct", "failed", "missed")},
        "total": len(rows),
        **{name: round(mean(float(run.get(name, 0)) for run in runs), 1) if runs else 0.0 for name in _NUMBERS},
    }


def _judge(before: dict[str, float], after: dict[str, float]) -> tuple[str, str]:
    if after["failed"] > before["failed"]:
        return "worse", "变差了：有调查没跑完，先查原因"
    if after["missed"] > before["missed"]:
        return "worse", "变差了：有恶意的被判成了正常"
    change = after["correct"] / after["total"] - before["correct"] / before["total"]
    if abs(change) <= _NORMAL_SWING:
        return "same", "差不多：差距在正常波动以内，拿不准就每题多考几次（--epochs 3）"
    return ("better", "变好了") if change > 0 else ("worse", "变差了：判对的明显少了")


def compare_reports(before: dict[str, Any], after: dict[str, Any], *, against: str = "") -> dict[str, Any]:
    old, new = _rows(before), _rows(after)
    shared = set(old) & set(new)
    if not shared:
        raise ValueError("两次考的题没有重合，比不了")
    diff = diff_baselines(_only(before, shared), _only(after, shared))

    def changed(names: list[str]) -> list[dict[str, Any]]:
        # 考多次时，拿没判对的那一次来说明
        pick = lambda rows: next((row for row in rows if row["outcome"] != "correct"), rows[0])
        return [{"case_id": name, "title": new[name][0]["title"], "before": pick(old[name])["given"],
                 "after": pick(new[name])["given"], "outcome": pick(new[name])["outcome"],
                 "reason": pick(new[name])["reason"]} for name in names]

    before_ids = {name for rows in old.values() for row in rows for name in row.get("knowledge") or []}
    recorded = any("knowledge" in row for rows in old.values() for row in rows)  # 早先的成绩没记这一项
    served: dict[str, list[bool]] = {}
    for name in sorted(shared):
        for row in new[name]:
            for item in row.get("knowledge") or []:
                served.setdefault(item, []).append(row["outcome"] == "correct")
    facts = _facts(before, shared), _facts(after, shared)
    tone, headline = _judge(*facts)
    return {
        "against": against, "tone": tone, "headline": headline, "questions": len(shared),
        "only_shared": len(shared) < len(old) or len(shared) < len(new),
        "before": facts[0], "after": facts[1],
        "knowledge": [{"id": item, "used": len(right), "correct": sum(right), "new": recorded and item not in before_ids}
                      for item, right in sorted(served.items())],
        "worse": changed(diff["regressions"]), "better": changed(diff["improvements"]),
    }


def number_rows(compared: dict[str, Any]) -> list[tuple[str, str, str]]:
    before, after = compared["before"], compared["after"]
    return [
        ("判对", f"{before['correct']} / {before['total']}", f"{after['correct']} / {after['total']}"),
        ("没跑完", str(before["failed"]), str(after["failed"])),
        ("恶意判成正常", str(before["missed"]), str(after["missed"])),
        *((label, str(before[name]), str(after[name])) for name, label in _NUMBERS.items()),
    ]


def render_comparison(compared: dict[str, Any]) -> str:
    def cases(title: str, rows: list[dict[str, Any]]) -> list[str]:
        return ["", f"{title} {len(rows)} 题："] + [
            f"- {row['case_id']} {row['title']}：原来判{ANSWERS.get(row['before'] or '', '无结果')}，"
            f"现在判{ANSWERS.get(row['after'] or '', '无结果')}（{OUTCOMES[row['outcome']]}）"
            + (f"。{row['reason']}" if row["reason"] else "") for row in rows] if rows else []

    note = f"（两次考的题不完全一样，只比共同的 {compared['questions']} 题）" if compared["only_shared"] else ""
    return "\n".join([
        f"## 和 {compared['against']} 比：{compared['headline']}{note}", "",
        "| | 上次 | 这次 |", "|---|---|---|",
        *(f"| {label} | {old} | {new} |" for label, old, new in number_rows(compared)),
        *([""] + ["这次用上的自己补的知识："] + [
            f"- {row['id']}{'（新）' if row['new'] else ''}：用在 {row['used']} 题，其中判对 {row['correct']} 题"
            for row in compared["knowledge"]] if compared["knowledge"] else []),
        *cases("变差", compared["worse"]), *cases("变好", compared["better"]),
    ])


def _load(root: Path, name: str) -> dict[str, Any] | None:
    try:
        report = json.loads((root / name / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return report if isinstance(report, dict) and report.get("portable") else None


def earlier_exams(root: Path, name: str, report: dict[str, Any]) -> list[str]:
    """可以拿来比的旧成绩：考法一样、题也一样，新的在前。"""

    meta, names = report["meta"], set(_rows(report))
    found = []
    for path in root.glob("*/report.json"):
        other = _load(root, path.parent.name) if path.parent.name != name else None
        if (other and other["meta"].get("mode") == meta.get("mode") and set(_rows(other)) == names
                and str(other["meta"].get("generated_at")) < str(meta.get("generated_at"))):
            found.append((str(other["meta"].get("generated_at")), path.parent.name))
    return [item for _, item in sorted(found, reverse=True)]


def compare_with(root: Path, name: str, report: dict[str, Any], against: str = "") -> dict[str, Any] | None:
    """指定了就和它比，没指定就找最近一次同样的考试；没有可比的返回 None。"""

    if not against:
        against = next(iter(earlier_exams(root, name, report)), "")
        if not against:
            return None
    before = _load(root, against)
    if before is None:
        raise ValueError(f"没有这次考试的成绩：{against}")
    return compare_reports(before, report, against=against)
