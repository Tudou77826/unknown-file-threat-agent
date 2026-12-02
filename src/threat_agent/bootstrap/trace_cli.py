"""Offline trace inspection & export CLI for workbench SQLite runs and eval artifacts.

Examples:
    python -m threat_agent.bootstrap.trace_cli --eval-dir outputs/eval/r12-validation-v2/runs/<run>
    python -m threat_agent.bootstrap.trace_cli --eval-dir <run> --event 12
    python -m threat_agent.bootstrap.trace_cli --db outputs/demo-reference.sqlite --list
    python -m threat_agent.bootstrap.trace_cli --db outputs/demo-reference.sqlite --run-id <id> --format json --out trace.json
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from ..contracts import InvestigationReport, InvestigationRun, InvestigationRunReadModel, OperationalEvent
from ..presentation.api.run_trace import (
    get_eval_trace_event,
    project_eval_run_trace,
    project_run_trace,
)


def _list_db_runs(db_path: Path) -> list[dict[str, str]]:
    conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT tenant_id, run_id, case_id, dataset_id, profile_id, status, stage "
            "FROM investigation_runs ORDER BY rowid DESC"
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def _load_db_investigation(db_path: Path, run_id: str, tenant_id: str | None = None) -> InvestigationRunReadModel:
    conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        if tenant_id:
            row = conn.execute(
                "SELECT tenant_id, dataset_id, profile_id, payload_json FROM investigation_runs "
                "WHERE tenant_id=? AND run_id=?",
                (tenant_id, run_id),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT tenant_id, dataset_id, profile_id, payload_json FROM investigation_runs "
                "WHERE run_id=? LIMIT 1",
                (run_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"Run not found in {db_path}: {run_id}")
        resolved_tenant = str(row["tenant_id"])
        run = InvestigationRun.model_validate_json(row["payload_json"])
        event_rows = conn.execute(
            "SELECT payload_json FROM operational_events WHERE tenant_id=? AND run_id=? ORDER BY sequence ASC",
            (resolved_tenant, run_id),
        ).fetchall()
        events = [OperationalEvent.model_validate_json(r["payload_json"]) for r in event_rows]
        artifact_row = conn.execute(
            "SELECT payload_json FROM run_artifacts WHERE tenant_id=? AND run_id=? AND artifact_type='investigation_report'",
            (resolved_tenant, run_id),
        ).fetchone()
        report = (
            InvestigationReport.model_validate_json(artifact_row["payload_json"])
            if artifact_row is not None
            else None
        )
        return InvestigationRunReadModel(
            run=run,
            reference_dataset_id=str(row["dataset_id"]),
            profile_id=str(row["profile_id"]),
            events=events,
            investigation_report=report,
        )
    finally:
        conn.close()


def _load_db_event(db_path: Path, run_id: str, sequence: int, tenant_id: str | None = None) -> dict[str, Any] | None:
    conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        if tenant_id:
            row = conn.execute(
                "SELECT payload_json FROM operational_events WHERE tenant_id=? AND run_id=? AND sequence=?",
                (tenant_id, run_id, sequence),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT payload_json FROM operational_events WHERE run_id=? AND sequence=? LIMIT 1",
                (run_id, sequence),
            ).fetchone()
        if row is None:
            return None
        return OperationalEvent.model_validate_json(row["payload_json"]).model_dump(mode="json")
    finally:
        conn.close()


def format_trace_summary(trace: dict[str, Any]) -> str:
    manifest = trace.get("run_manifest") or {}
    cfg = manifest.get("configuration") or {}
    summary = trace.get("summary") or {}
    outcome = trace.get("outcome_and_grounding") or {}

    lines = [
        f"=== Trace v{trace.get('schema_version')} | run={trace.get('run_id')} | case={trace.get('case_id')} ===",
        f"status={trace.get('run_status')}  source={manifest.get('source')}  verdict={outcome.get('verdict')}  publication={outcome.get('publication_status')}",
        f"steps={summary.get('step_count', 0)}  tool_calls={summary.get('tool_call_count', 0)}  "
        f"tool_errors={summary.get('tool_error_count', 0)}  context_events={summary.get('context_event_count', 0)}  "
        f"gates={summary.get('gate_event_count', 0)}  rejudges={summary.get('rejudge_count', 0)}  "
        f"degraded={summary.get('degraded')}  tokens={summary.get('total_tokens', 0)}",
    ]
    if cfg:
        lines.append(
            f"models: planner={cfg.get('model')} report={cfg.get('report_model')} "
            f"pipeline={cfg.get('report_pipeline')} prompt_sha={str(cfg.get('system_prompt_sha256') or '')[:12]}"
        )
    loaded_skills = outcome.get("loaded_skill_names") or []
    lines.append(f"loaded_skills: {', '.join(loaded_skills) if loaded_skills else '(none)'}")
    lines.append(
        f"grounding: authorized_activities={outcome.get('authorized_activity_count', 0)}  "
        f"cited_refs={outcome.get('cited_ref_count', 0)}  uncited_activities={outcome.get('uncited_activity_count', 0)}"
    )

    steps = trace.get("steps") or []
    if steps:
        lines.append("\n-- Steps --")
        for step in steps:
            tc_parts = []
            for tc in step.get("tool_calls") or []:
                tag = f"{tc['tool_name']}[{tc['status']}"
                if tc.get("returned_count") is not None:
                    tag += f",n={tc['returned_count']}"
                if tc.get("error_type"):
                    tag += f",{tc['error_type']}"
                if tc.get("reduced"):
                    tag += f",red={tc['reduced'].get('compression_ratio')}"
                tag += f",seq={tc.get('start_seq')}->{tc.get('end_seq')}]"
                tc_parts.append(tag)
            lines.append(
                f"  #{step['step_id']} ({step['origin']}) in={step.get('input_seq')} out={step.get('output_seq')} "
                f"msgs={step.get('input_message_count')} ms={step.get('duration_ms')} "
                + ("tools=" + ", ".join(tc_parts) if tc_parts else f"reply={step.get('assistant_preview', '')[:80]}")
            )

    ctx = trace.get("context_events") or []
    if ctx:
        lines.append("\n-- Context Events --")
        for item in ctx:
            if item.get("type") == "reducer_applied":
                detail_str = (
                    f"tool={item.get('tool_name')} {item.get('original_chars')}->{item.get('reduced_chars')} "
                    f"ratio={item.get('compression_ratio')}"
                )
            elif item.get("type") == "archive":
                parts = []
                for k in ("archive_id", "round_span", "removed_messages", "estimated_tokens", "reason"):
                    if item.get(k) is not None:
                        parts.append(f"{k}={item[k]}")
                detail_str = " ".join(parts) or str(item.get("message") or "")
            else:
                detail_str = str(item.get("message") or item.get("tool_name") or item.get("capture_error") or "")
            lines.append(f"  seq={item.get('sequence')} type={item.get('type')} {detail_str}")

    gates = trace.get("gates_and_limits") or []
    if gates:
        lines.append("\n-- Gates & Limits --")
        for item in gates:
            extra = []
            for key in ("action", "attempt", "error_type", "error_dimension", "previous_verdict", "new_verdict", "publication_status", "verdict", "issue_codes"):
                if item.get(key) is not None:
                    extra.append(f"{key}={item[key]}")
            lines.append(f"  seq={item.get('sequence')} kind={item.get('kind')} " + " ".join(extra))

    limitations = trace.get("limitations") or []
    if limitations:
        lines.append("\n-- Limitations --")
        for note in limitations:
            lines.append(f"  - {note}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--eval-dir", type=Path, help="Eval run directory (or its artifacts/ directory)")
    source_group.add_argument("--db", type=Path, help="Workbench SQLite database path")
    parser.add_argument("--list", action="store_true", help="List runs in --db and exit")
    parser.add_argument("--run-id", help="Run ID to inspect (required with --db unless --list)")
    parser.add_argument("--tenant", default=None, help="Optional tenant_id filter for --db")
    parser.add_argument("--event", type=int, default=None, help="Drill down into raw event JSON by sequence number")
    parser.add_argument("--format", choices=["summary", "json"], default="summary")
    parser.add_argument("--out", type=Path, default=None, help="Write JSON output to file")
    args = parser.parse_args(argv)

    if args.db is not None:
        if args.list:
            runs = _list_db_runs(args.db)
            if args.format == "json":
                print(json.dumps({"runs": runs}, ensure_ascii=False, indent=2))
            else:
                for row in runs:
                    print(f"{row['run_id']}  case={row['case_id']}  dataset={row['dataset_id']}  status={row['status']}  stage={row['stage']}")
            return 0
        if not args.run_id:
            parser.error("--run-id is required with --db (or pass --list)")
        if args.event is not None:
            event = _load_db_event(args.db, args.run_id, args.event, tenant_id=args.tenant)
            if event is None:
                print(f"Event sequence {args.event} not found for run {args.run_id}", file=sys.stderr)
                return 1
            text = json.dumps(event, ensure_ascii=False, indent=2, default=str)
            if args.out:
                args.out.write_text(text + "\n", encoding="utf-8")
            else:
                print(text)
            return 0
        investigation = _load_db_investigation(args.db, args.run_id, tenant_id=args.tenant)
        trace = project_run_trace(investigation)
    else:
        if args.event is not None:
            event = get_eval_trace_event(args.eval_dir, args.event)
            if event is None:
                print(f"Event sequence {args.event} not found under {args.eval_dir}", file=sys.stderr)
                return 1
            text = json.dumps(event, ensure_ascii=False, indent=2, default=str)
            if args.out:
                args.out.write_text(text + "\n", encoding="utf-8")
            else:
                print(text)
            return 0
        trace = project_eval_run_trace(args.eval_dir)

    if args.out:
        args.out.write_text(json.dumps(trace, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    if args.format == "json":
        print(json.dumps(trace, ensure_ascii=False, indent=2, default=str))
    else:
        print(format_trace_summary(trace))
    return 0


if __name__ == "__main__":
    sys.exit(main())
