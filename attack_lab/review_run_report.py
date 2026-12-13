"""Independently review a persisted run's report against its tool results.

This diagnostic does not change the report or its conclusion. Its model
findings are leads for human verification, not a semantic correctness proof.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from threat_agent.bootstrap.settings import AppSettings, build_report_model  # noqa: E402
from threat_agent.judgment.application.tool_observation import brief_result  # noqa: E402
from threat_agent.judgment.application.report_review import REVIEW_INSTRUCTIONS, SemanticReview  # noqa: E402
from threat_agent.shared.llm import forced_structured, invoke_llm, structured_output_method  # noqa: E402


def review_input(database: Path, run_id: str) -> dict:
    with sqlite3.connect(database) as db:
        row = db.execute("SELECT payload_json FROM run_artifacts WHERE run_id=? AND artifact_type='investigation_report'", (run_id,)).fetchone()
        if row is None:
            raise ValueError("run has no published investigation report")
        report = json.loads(row[0])
        records = db.execute("SELECT payload_json FROM operational_events WHERE run_id=? ORDER BY sequence", (run_id,)).fetchall()
    queries = []
    for (payload,) in records:
        event = json.loads(payload)
        details = event.get("details") or {}
        result = details.get("result")
        if details.get("tool_name") and isinstance(result, dict):
            queries.append({"tool": details["tool_name"], "arguments": details.get("arguments"),
                            "result": brief_result(result)})
    return {"report": report, "queries": queries}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("run_id")
    args = parser.parse_args()
    model = build_report_model(AppSettings.load())
    bound = (model.with_structured_output(SemanticReview, method="json_mode")
             if structured_output_method(model) == "json_mode" else forced_structured(model, SemanticReview))
    messages = [{"role": "system", "content": REVIEW_INSTRUCTIONS},
                {"role": "user", "content": json.dumps(review_input(args.database, args.run_id), ensure_ascii=False)}]
    value = invoke_llm(lambda: bound.invoke(messages), messages=messages,
                       build_feedback=lambda _attempt, error: {"role": "user", "content":
                           "上次输出不符合 schema；请包含所有必填字段，unsupported 必须逐字引用报告。错误：" + str(error)[:800]},
                       parse_max_attempts=2)
    print(SemanticReview.model_validate(value).model_dump_json(indent=2))


if __name__ == "__main__":
    main()
