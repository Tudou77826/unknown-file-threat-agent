"""Unified 5-block trace projection over workbench runs and offline eval artifacts.

Follows a two-tier observability layout:
- Index tier (this projection): compact JSON with 5 factual blocks
  (``run_manifest``, ``steps``, ``context_events``, ``gates_and_limits``,
  ``outcome_and_grounding``) plus lightweight counters and a flat event index.
- Drill-down tier: full raw event payloads fetched on demand by ``sequence``
  (via ``/api/runs/{run_id}/trace/events/{sequence}`` or ``trace_cli --event``).
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ...contracts import InvestigationRunReadModel, OperationalEvent
from .conversation import project_conversation

SCHEMA_VERSION = 2

_TIMELINE_KEYS = (
    "phase", "framework_node", "reported_model", "status", "error_type",
    "error_code", "error_dimension", "tool_name", "tool_call_id", "tool_stage",
    "query_id", "returned_count", "skill_name", "reference_path", "content_sha256",
    "report_id", "publication_status", "action", "attempt", "round", "degraded",
    "model_rounds", "tool_calls", "tool_traces", "recorded_planner_tokens", "stop_reason",
    "capture_truncated", "capture_error",
)


def _assistant_preview(message_batches: Any, limit: int = 240) -> str:
    if not isinstance(message_batches, list):
        return ""
    for batch in message_batches:
        if not isinstance(batch, list):
            continue
        for message in batch:
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if isinstance(content, str) and content.strip():
                text = " ".join(content.strip().split())
                return text[:limit] + ("..." if len(text) > limit else "")
            if isinstance(content, list):
                parts = [
                    str(item.get("text", "")).strip()
                    for item in content
                    if isinstance(item, dict) and item.get("text")
                ]
                joined = " ".join(" ".join(parts).split())
                if joined:
                    return joined[:limit] + ("..." if len(joined) > limit else "")
    return ""


def _input_message_count(message_batches: Any) -> int | None:
    if not isinstance(message_batches, list) or not message_batches:
        return None
    first = message_batches[0]
    return len(first) if isinstance(first, list) else None


def _collect_report_cited_refs(report: Any) -> list[str]:
    if report is None:
        return []
    refs: set[str] = set()
    verdict = getattr(report, "verdict", None)
    if verdict is not None:
        refs.update(getattr(verdict, "supporting_refs", None) or [])
        refs.update(getattr(verdict, "contradicting_refs", None) or [])
    for field in ("key_evidence", "counter_evidence", "current_situation", "affected_scope"):
        for item in getattr(report, field, None) or []:
            refs.update(getattr(item, "supporting_refs", None) or [])
    return sorted(str(ref) for ref in refs if ref)


def _collect_dict_cited_refs(judgment_payload: dict[str, Any] | None) -> list[str]:
    if not isinstance(judgment_payload, dict):
        return []
    refs: set[str] = set()
    verdict = judgment_payload.get("verdict")
    if isinstance(verdict, dict):
        refs.update(verdict.get("supporting_refs") or [])
        refs.update(verdict.get("contradicting_refs") or [])
    for field in ("key_evidence", "counter_evidence", "current_situation", "affected_scope"):
        for item in judgment_payload.get(field) or []:
            if isinstance(item, dict):
                refs.update(item.get("supporting_refs") or [])
    return sorted(str(ref) for ref in refs if ref)


def project_events_trace(
    events: list[OperationalEvent],
    *,
    run_id: str,
    case_id: str,
    run_status: str,
    stage: str = "",
    error_type: str | None = None,
    source: str = "workbench",
    report_summary: dict[str, Any] | None = None,
    cited_refs_override: list[str] | None = None,
    event_detail_template: str | None = None,
) -> dict[str, Any]:
    ordered = sorted(events, key=lambda event: event.sequence)
    replay = project_conversation(ordered, run_status=run_status)
    limitations = list(replay["limitations"])

    manifest_config: dict[str, Any] | None = None
    middlewares: list[str] = []
    loaded_skills: list[dict[str, Any]] = []

    steps_by_call: dict[str, dict[str, Any]] = {}
    steps: list[dict[str, Any]] = []
    tool_calls_by_id: dict[str, dict[str, Any]] = {}
    tool_requests: dict[str, str] = {}
    context_events: list[dict[str, Any]] = []
    gates_and_limits: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []

    report_event_details: dict[str, Any] = {}
    degraded = False
    stop_reason: str | None = None
    total_tokens = 0

    for event in ordered:
        d = event.details or {}
        kind = str(d.get("kind") or event.event_type)
        at = event.created_at.isoformat()

        # -- flat index row (backward-compatible) ----------------------------
        row: dict[str, Any] = {
            "sequence": event.sequence, "at": at,
            "kind": kind, "node": event.node, "stage": event.stage,
        }
        for key in _TIMELINE_KEYS:
            if d.get(key) is not None:
                row[key] = d[key]
        if event.duration_ms is not None or d.get("tool_duration_ms") is not None:
            row["duration_ms"] = d.get("tool_duration_ms", event.duration_ms)
        if event.token_usage:
            row["token_usage"] = dict(event.token_usage)

        # -- 1. run_manifest signals -----------------------------------------
        if d.get("planner_configuration") is not None:
            manifest_config = d["planner_configuration"]
        if isinstance(d.get("middlewares"), list) and d["middlewares"]:
            middlewares = [str(item) for item in d["middlewares"]]
        if kind == "skill" and d.get("skill_name") and d.get("status") != "error":
            loaded_skills.append({
                "sequence": event.sequence,
                "at": at,
                "skill_name": d.get("skill_name"),
                "reference_path": d.get("reference_path"),
                "content_sha256": d.get("content_sha256"),
            })

        # -- 2. steps[] (model calls + nested tool calls) --------------------
        call_id = str(d.get("call_id") or "")
        if call_id and kind in {"model_input", "model_output"}:
            step = steps_by_call.get(call_id)
            if step is None:
                step = {
                    "step_id": len(steps) + 1,
                    "origin": d.get("phase") or event.node or "unknown",
                    "call_id": call_id,
                    "framework_node": d.get("framework_node"),
                    "reported_model": d.get("reported_model"),
                    "input_seq": None,
                    "output_seq": None,
                    "input_message_count": None,
                    "token_usage": {},
                    "duration_ms": None,
                    "status": "ok",
                    "error_type": None,
                    "assistant_preview": "",
                    "tool_calls": [],
                }
                steps_by_call[call_id] = step
                steps.append(step)
            row["call_id"] = call_id
            if kind == "model_input":
                if step["input_seq"] is None:
                    step["input_seq"] = event.sequence
                msg_count = _input_message_count(d.get("message_batches"))
                if msg_count is not None:
                    step["input_message_count"] = msg_count
                if d.get("reported_model") and not step["reported_model"]:
                    step["reported_model"] = d.get("reported_model")
                if d.get("framework_node") and not step["framework_node"]:
                    step["framework_node"] = d.get("framework_node")
            else:
                step["output_seq"] = event.sequence
                if event.token_usage:
                    step["token_usage"] = dict(event.token_usage)
                    total_tokens += int(
                        event.token_usage.get("total_tokens")
                        or (
                            int(event.token_usage.get("input_tokens") or 0)
                            + int(event.token_usage.get("output_tokens") or 0)
                        )
                    )
                if event.duration_ms is not None:
                    step["duration_ms"] = event.duration_ms
                if d.get("status") == "error":
                    step["status"] = "error"
                    step["error_type"] = d.get("error_type")
                preview = _assistant_preview(d.get("message_batches"))
                if preview:
                    step["assistant_preview"] = preview
                for batch in d.get("message_batches") or []:
                    for message in batch if isinstance(batch, list) else []:
                        if not isinstance(message, dict):
                            continue
                        for tool in message.get("tool_calls") or []:
                            if not isinstance(tool, dict) or not tool.get("id"):
                                continue
                            tid = str(tool["id"])
                            tool_requests[tid] = call_id
                            tc = tool_calls_by_id.get(tid)
                            if tc is None:
                                tc = {
                                    "tool_call_id": tid,
                                    "tool_name": str(tool.get("name") or ""),
                                    "start_seq": None,
                                    "end_seq": None,
                                    "status": "pending",
                                    "error_type": None,
                                    "duration_ms": None,
                                    "query_id": None,
                                    "returned_count": None,
                                    "reduced": None,
                                }
                                tool_calls_by_id[tid] = tc
                                step["tool_calls"].append(tc)

        if kind == "tool_message":
            tid = str(d.get("tool_call_id") or "")
            tool_stage = str(d.get("tool_stage") or "")
            tc = tool_calls_by_id.get(tid) if tid else None
            if tc is None and tid:
                tc = {
                    "tool_call_id": tid,
                    "tool_name": str(d.get("tool_name") or ""),
                    "start_seq": None,
                    "end_seq": None,
                    "status": "pending",
                    "error_type": None,
                    "duration_ms": None,
                    "query_id": None,
                    "returned_count": None,
                    "reduced": None,
                }
                tool_calls_by_id[tid] = tc
            if tc is not None:
                if d.get("tool_name") and not tc["tool_name"]:
                    tc["tool_name"] = str(d.get("tool_name"))
                if tool_stage == "start":
                    tc["start_seq"] = event.sequence
                elif tool_stage in {"end", "error", "intercepted"}:
                    tc["end_seq"] = event.sequence
                    tc["status"] = (
                        "intercepted"
                        if tool_stage == "intercepted"
                        else str(d.get("status") or ("error" if tool_stage == "error" else "success"))
                    )
                    if d.get("error_type"):
                        tc["error_type"] = str(d.get("error_type"))
                    if d.get("tool_duration_ms") is not None:
                        tc["duration_ms"] = d.get("tool_duration_ms")
                    if d.get("query_id") is not None:
                        tc["query_id"] = d.get("query_id")
                    if d.get("returned_count") is not None:
                        tc["returned_count"] = d.get("returned_count")
            # Track recall tool usage in context_events as well
            if tool_stage in {"end", "error"} and str(d.get("tool_name") or "").startswith("recall"):
                context_events.append({
                    "sequence": event.sequence,
                    "at": at,
                    "type": "recall",
                    "tool_name": d.get("tool_name"),
                    "tool_call_id": tid or None,
                    "status": d.get("status") or tool_stage,
                })

        if d.get("tool_call_id") in tool_requests:
            row["requested_by_call_id"] = tool_requests[d["tool_call_id"]]

        # -- 3. context_events[] ---------------------------------------------
        event_message = str(d.get("message") or "")
        if kind == "context":
            ctx_entry: dict[str, Any] = {
                "sequence": event.sequence,
                "at": at,
                "message": event_message,
            }
            for k in (
                "tool_call_id", "tool_name", "original_chars", "reduced_chars",
                "compression_ratio", "dropped_top_keys", "archive_id", "round_span",
                "removed_messages", "estimated_tokens", "model_rounds",
                "reason", "handle",
            ):
                if d.get(k) is not None:
                    ctx_entry[k] = d[k]
            if d.get("original_chars") is not None:
                ctx_entry["type"] = "reducer_applied"
                tid = str(d.get("tool_call_id") or "")
                if tid in tool_calls_by_id:
                    tool_calls_by_id[tid]["reduced"] = {
                        "original_chars": d.get("original_chars"),
                        "reduced_chars": d.get("reduced_chars"),
                        "compression_ratio": d.get("compression_ratio"),
                        **(
                            {"dropped_top_keys": d["dropped_top_keys"]}
                            if d.get("dropped_top_keys")
                            else {}
                        ),
                    }
            elif d.get("archive_id") is not None or "归档" in event_message:
                ctx_entry["type"] = "archive"
                tid = str(d.get("tool_call_id") or "")
                if tid in tool_calls_by_id:
                    tc = tool_calls_by_id[tid]
                    tc["end_seq"] = event.sequence
                    tc["status"] = "error" if ("拒绝" in event_message or d.get("reason")) else "success"
            else:
                ctx_entry["type"] = "context"
            context_events.append(ctx_entry)
        elif d.get("capture_truncated") or d.get("capture_error"):
            context_events.append({
                "sequence": event.sequence,
                "at": at,
                "type": "capture_truncated" if d.get("capture_truncated") else "capture_error",
                "kind": kind,
                "captured_characters": d.get("captured_characters"),
                "capture_error": d.get("capture_error"),
            })

        # -- 4. gates_and_limits[] -------------------------------------------
        if kind in {"gate", "tool_error"}:
            gate_entry: dict[str, Any] = {
                "sequence": event.sequence,
                "at": at,
                "kind": kind,
                "message": event_message,
            }
            for k in (
                "action", "attempt", "tool_name", "tool_call_id", "error_type",
                "error_dimension", "previous_verdict", "new_verdict",
                "issue_codes", "issues",
            ):
                if d.get(k) is not None:
                    gate_entry[k] = d[k]
            gates_and_limits.append(gate_entry)
            if d.get("error_type") == "BudgetExhausted":
                degraded = True
                stop_reason = "budget_exhausted"
        elif kind == "graph":
            if d.get("degraded"):
                degraded = True
            if d.get("stop_reason"):
                stop_reason = str(d["stop_reason"])
        elif kind == "report":
            report_event_details = dict(d)
            gates_and_limits.append({
                "sequence": event.sequence,
                "at": at,
                "kind": "report_published",
                "report_id": d.get("report_id"),
                "publication_status": d.get("publication_status"),
                "verdict": d.get("verdict"),
                "rejudgments_used": d.get("rejudgments_used"),
            })

        timeline.append(row)

    if manifest_config is None:
        limitations.append("本次运行未记录规划配置快照。")

    # -- 5. outcome_and_grounding --------------------------------------------
    authorized_refs = list(report_event_details.get("authorized_activity_refs") or [])
    cited_refs = (
        list(cited_refs_override)
        if cited_refs_override is not None
        else list(report_event_details.get("cited_refs") or [])
    )
    authorized_count = (
        int(report_event_details["authorized_activity_count"])
        if report_event_details.get("authorized_activity_count") is not None
        else len(authorized_refs)
    )
    uncited_count = (
        int(report_event_details["uncited_activity_count"])
        if report_event_details.get("uncited_activity_count") is not None
        else len(set(authorized_refs) - set(cited_refs))
    )
    effective_report = None
    if report_summary or report_event_details:
        effective_report = {
            "id": (report_summary or {}).get("id") or report_event_details.get("report_id"),
            "publication_status": (report_summary or {}).get("publication_status") or report_event_details.get("publication_status"),
            "verdict": (report_summary or {}).get("verdict") or report_event_details.get("verdict"),
        }

    all_tool_calls = [tc for step in steps for tc in step["tool_calls"]]
    tool_error_count = sum(1 for tc in all_tool_calls if tc["status"] in {"error", "intercepted"})
    rejudge_count = sum(1 for item in gates_and_limits if item.get("action") == "rejudge")

    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "case_id": case_id,
        "run_status": run_status,
        "stage": stage,
        "error_type": error_type,
        "report": effective_report,
        "conversation_capture": replay["status"],
        "limitations": limitations,
        "event_detail_template": event_detail_template,
        "last_sequence": ordered[-1].sequence if ordered else 0,
        "summary": {
            "step_count": len(steps),
            "tool_call_count": len(all_tool_calls),
            "tool_error_count": tool_error_count,
            "context_event_count": len(context_events),
            "gate_event_count": len(gates_and_limits),
            "rejudge_count": rejudge_count,
            "degraded": degraded,
            "total_tokens": total_tokens,
        },
        "run_manifest": {
            "run_id": run_id,
            "case_id": case_id,
            "source": source,
            "run_status": run_status,
            "stage": stage,
            "error_type": error_type,
            "middlewares": middlewares,
            "configuration": manifest_config,
            "loaded_skills": loaded_skills,
        },
        "steps": steps,
        "context_events": context_events,
        "gates_and_limits": gates_and_limits,
        "outcome_and_grounding": {
            "report_id": effective_report.get("id") if effective_report else None,
            "publication_status": effective_report.get("publication_status") if effective_report else None,
            "verdict": effective_report.get("verdict") if effective_report else None,
            "rejudgments_used": report_event_details.get("rejudgments_used"),
            "degraded": degraded,
            "stop_reason": stop_reason,
            "authorized_activity_count": authorized_count,
            "authorized_activity_refs": authorized_refs,
            "cited_ref_count": len(cited_refs),
            "cited_refs": cited_refs,
            "uncited_activity_count": uncited_count,
            "loaded_skill_names": sorted({str(item["skill_name"]) for item in loaded_skills}),
        },
        "events": timeline,
    }


def project_run_trace(investigation: InvestigationRunReadModel) -> dict[str, Any]:
    run = investigation.run
    report = investigation.investigation_report
    report_summary = (
        {
            "id": report.report_id,
            "publication_status": report.publication_status,
            "verdict": report.verdict.level.value,
        }
        if report is not None
        else None
    )
    cited = _collect_report_cited_refs(report) if report is not None else None
    return project_events_trace(
        investigation.events,
        run_id=run.run_id,
        case_id=run.case_id,
        run_status=run.status,
        stage=run.stage,
        error_type=run.error_type,
        source="workbench",
        report_summary=report_summary,
        cited_refs_override=cited,
        event_detail_template=f"/api/runs/{quote(run.run_id, safe='')}/trace/events/{{sequence}}",
    )


def _resolve_eval_artifacts_dir(run_dir: Path) -> tuple[Path, Path]:
    path = Path(run_dir)
    if (path / "events.jsonl").exists():
        return path.parent if path.name == "artifacts" else path, path
    if (path / "artifacts" / "events.jsonl").exists():
        return path, path / "artifacts"
    raise FileNotFoundError(f"events.jsonl not found under {path}")


def _parse_event_timestamp(raw: Any) -> datetime:
    if isinstance(raw, str) and raw:
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime(1970, 1, 1, tzinfo=timezone.utc)


def _eval_event_type(kind: str) -> str:
    if kind in {"model_input", "model_output", "thinking"}:
        return "model"
    if kind in {"tool_message", "tool_call", "tool_result", "skill", "knowledge"}:
        return "tool"
    if kind in {"tool_error", "error"}:
        return "error"
    if kind in {"gate", "report", "verdict"}:
        return "validation"
    if kind in {"run"}:
        return "run"
    return "graph"


def load_eval_events(run_dir: Path) -> tuple[list[OperationalEvent], dict[str, Any]]:
    """Load events.jsonl + optional run_record/judgment/read_model from an eval run directory."""
    root_dir, artifacts_dir = _resolve_eval_artifacts_dir(run_dir)
    record_path = root_dir / "run_record.json"
    record = json.loads(record_path.read_text(encoding="utf-8")) if record_path.exists() else {}
    judgment_path = artifacts_dir / "judgment.json"
    judgment = json.loads(judgment_path.read_text(encoding="utf-8")) if judgment_path.exists() else None
    read_model_path = artifacts_dir / "read_model.json"
    read_model = json.loads(read_model_path.read_text(encoding="utf-8")) if read_model_path.exists() else None

    run_id = str(record.get("run_id") or root_dir.name)
    case_id = str(
        record.get("case_ref")
        or (read_model or {}).get("case_id")
        or root_dir.name
    )
    run_status = str(record.get("status") or ("completed" if judgment else "unknown"))

    events: list[OperationalEvent] = []
    for idx, line in enumerate((artifacts_dir / "events.jsonl").read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except ValueError:
            continue
        details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
        seq = int(raw.get("sequence") or idx)
        kind = str(raw.get("kind") or "graph")
        merged_details = {"kind": kind, "message": str(raw.get("message") or ""), **details}
        usage = details.get("token_usage") if isinstance(details.get("token_usage"), dict) else {}
        duration = details.get("duration_ms")
        stage_val = str(details.get("stage") or "investigating").strip() or "investigating"
        events.append(
            OperationalEvent(
                tenant_id="eval",
                case_id=case_id,
                run_id=run_id,
                event_id=f"eval-event-{seq}",
                sequence=seq,
                event_type=_eval_event_type(kind),
                stage=stage_val,
                node=str(details.get("node") or ""),
                source_identity="eval-artifacts",
                correlation_id=run_id,
                created_at=_parse_event_timestamp(raw.get("at")),
                duration_ms=float(duration) if isinstance(duration, (int, float)) and duration >= 0 else None,
                token_usage={k: int(v) for k, v in usage.items() if isinstance(v, (int, float))},
                details=merged_details,
            )
        )

    meta = {
        "run_id": run_id,
        "case_id": case_id,
        "run_status": run_status,
        "error_type": record.get("error"),
        "judgment": judgment,
        "read_model": read_model,
    }
    return events, meta


def project_eval_run_trace(run_dir: Path) -> dict[str, Any]:
    events, meta = load_eval_events(run_dir)
    judgment = meta.get("judgment")
    report_summary = None
    cited = None
    if isinstance(judgment, dict):
        verdict = judgment.get("verdict") if isinstance(judgment.get("verdict"), dict) else {}
        report_summary = {
            "id": judgment.get("report_id"),
            "publication_status": judgment.get("publication_status"),
            "verdict": verdict.get("level"),
        }
        cited = _collect_dict_cited_refs(judgment)
    return project_events_trace(
        events,
        run_id=meta["run_id"],
        case_id=meta["case_id"],
        run_status=meta["run_status"],
        stage="completed" if meta["run_status"] in {"ok", "completed"} else "",
        error_type=meta.get("error_type"),
        source="eval",
        report_summary=report_summary,
        cited_refs_override=cited,
        event_detail_template=None,
    )


def get_eval_trace_event(run_dir: Path, sequence: int) -> dict[str, Any] | None:
    events, _ = load_eval_events(run_dir)
    for event in events:
        if event.sequence == sequence:
            return event.model_dump(mode="json")
    return None
