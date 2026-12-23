"""打分只看两样：结论对不对，关键事实查到没有、说到没有。不看用了什么工具。"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .model import ANSWERS

OUTCOMES = {
    "correct": "判对",
    "false_alarm": "把正常的判成有问题",
    "missed": "把恶意的判成正常",
    "timid": "该下结论却没敢下",
    "overreach": "证据不够却下了结论",
    "failed": "调查没有跑完",
}


def outcome(answer: list[str], given: str | None) -> str:
    if given is None:
        return "failed"
    if given in answer:
        return "correct"
    if "unknown" in answer:
        return "overreach"
    if "benign" in answer:
        return "timid" if given == "unknown" else "false_alarm"
    return "missed" if given == "benign" else "timid"


def key_facts(keys: list[dict[str, Any]], seen: str, said: str) -> list[dict[str, Any]]:
    """seen 是调查过程中查回来的全部文字，said 是最终报告的文字。"""

    return [{"fact": item["fact"], "seen": any(text in seen for text in item["text"]),
             "said": any(text in said for text in item["text"])} for item in keys]


def explain(result: str, facts: list[dict[str, Any]], seen: str = "", note: str = "") -> str:
    """错题该往哪边找原因：没查到先看数据和工具，查到了没判对先看技能和知识。"""

    if result in {"correct", "failed"}:
        return ""
    if note:
        return note
    if not seen.strip():
        return "一条记录都没查就结束了"
    unseen = [item["fact"] for item in facts if not item["seen"]]
    if unseen:
        return "没查到：" + "；".join(unseen)
    if result == "overreach":
        return "现有记录说明不了好坏，但报告下了结论"
    unsaid = [item["fact"] for item in facts if not item["said"]]
    if unsaid:
        return "查到了但报告没提：" + "；".join(unsaid)
    return "关键事实都查到也写了，但结论不对"


def summarize_groups(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """rows：每次考试一行。一组没考全就不算这组的对错。"""

    counts = {name: sum(row["outcome"] == name for row in rows) for name in OUTCOMES}
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[row["group"]].append(row)
    return {
        "total": len(rows), "counts": counts,
        "groups": [{"group": name, "title": items[0]["group_title"],
                    "passed": (all(item["outcome"] == "correct" for item in items)
                               if len({item["case_id"] for item in items}) == items[0]["group_size"] else None),
                    "rows": items}
                   for name, items in sorted(groups.items())],
    }


def answer_words(values: list[str]) -> str:
    return "或".join(ANSWERS[value] for value in values)


def render_summary(summary: dict[str, Any]) -> str:
    counts, groups = summary["counts"], summary["groups"]
    whole = [item["passed"] for item in groups if item["passed"] is not None]
    lines = [f"- 判对 {counts['correct']} / {summary['total']}",
             f"- 整组都判对 {sum(whole)} / {len(whole)} 组"
             "（每组里的案件外表相似、答案不同，整组都对才说明不是猜的）"]
    lines += [f"- {OUTCOMES[name]}：{count}" for name, count in counts.items() if count and name != "correct"]
    lines += ["", "| 题目 | 正确答案 | 系统给出 | 结果 | 原因在哪 |", "|---|---|---|---|---|"]
    for group in groups:
        for row in group["rows"]:
            given = ANSWERS.get(row["given"] or "", "无结果")
            lines.append(f"| {row['case_id']} {row['title']} | {answer_words(row['answer'])} | {given} "
                         f"| {OUTCOMES[row['outcome']]} | {row['reason']} |")
    return "\n".join(lines)
