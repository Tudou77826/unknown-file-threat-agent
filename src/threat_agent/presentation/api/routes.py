"""Workbench HTTP surface: APIs + pages. Thin layer over injected services.

Architecture rules (test_architecture_dependencies): this package consumes
stable contracts and its own Port protocols only — every capability is
composed in bootstrap and injected here.
"""

from __future__ import annotations

import csv
import html
import io
import json
import logging
import time
from urllib.parse import quote
from pathlib import Path
from typing import Any, Literal, Protocol

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse

from ...shared.errors import SourceUnavailable
from ...contracts import (
    ApprovalDecision,
    InvestigationCreateRequest,
    InvestigationRunReadModel,
)
from ...contracts.run_operations import RunOperationBusy
from ..projection.case_projector import case_read_payload
from ..read_model.store import CaseReadStore
from ..read_model.demo_store import DemoComparisonStore
from . import pages
from .knowledge_advice_page import render_advice, render_gaps
from .review_page import render_review, render_run_review
from .run_trace import project_run_trace
from .conversation import project_conversation, render_conversation, render_conversation_content


class DemoRunServicePort(Protocol):
    def start(self, dataset_id: str, profile_id: str) -> str: ...
    def get_investigation(self, run_id: str) -> InvestigationRunReadModel | None: ...
    def list_runs(self) -> list: ...
    def get_trajectory(self, run_id: str): ...
    def get_trace_event(self, run_id: str, sequence: int): ...
    def start_alert(self, raw_alert: dict) -> str: ...
    def get_evidence(self, run_id: str, ref: str) -> list: ...
    def list_audit(self, *, action=None, run_id=None, limit=300) -> list: ...
    def case_index(self) -> list: ...
    def knowledge_stats(self) -> dict: ...


class ApprovalServicePort(Protocol):
    def list_pending(self) -> list: ...
    def decide(self, run_id: str, decision) -> dict: ...


class DebugServicePort(Protocol):
    def list_checkpoints(self, run_id: str) -> list: ...
    def state_summary(self, run_id: str, checkpoint_id: str): ...
    def resume(self, run_id: str, checkpoint_id: str, *, value=None) -> dict: ...
    def start_resume(self, run_id: str, checkpoint_id: str, *, value=None) -> None: ...


class EventServicePort(Protocol):
    def list_events(self) -> list: ...
    def event_detail(self, event_id: str) -> dict: ...
    def scene_alert(self, event_id: str, alert_id: str) -> dict: ...
    def data_sources(self, event_id: str | None = None) -> list: ...
    def data_samples(self, activity_type: str, limit: int = 20) -> list: ...
    def search_entities(self, *, text="", entity_type=None, limit=50, cursor=None) -> dict: ...
    def entity_detail(self, entity_ref: str, *, cursor=None, observation_cursor=None,
                      snapshot_cursor=None, alert_cursor=None, candidate_cursor=None) -> dict: ...
    def record_submitted_alert(self, raw_alert: dict[str, Any]) -> None: ...


class AlertIntakePort(Protocol):
    """One manual poll round of the automatic alert intake connector."""

    def poll_once(self): ...

    def recent_events(self, limit: int = 20) -> list: ...


class ModelServiceSettingsPort(Protocol):
    """Management-plane read/write for the model-service block (bootstrap
    owns the .env file; the page only sees validated values)."""

    def read(self) -> dict: ...
    def save(self, payload: dict) -> dict: ...


class EvalServicePort(Protocol):
    """Read-only view over persisted agent_eval baseline outputs."""

    def list_baselines(self) -> dict: ...
    def get_baseline(self, name: str) -> dict: ...


def _fmt_dur(value):
    if value is None:
        return "—"
    return f"{value:.0f}ms" if value < 1000 else f"{value / 1000:.1f}s"


def _fmt_token(u):
    """Compact token figure for event rows (never raw JSON)."""

    if not u:
        return "—"
    inpt = u.get("input_tokens") or u.get("prompt_tokens") or 0
    out = u.get("output_tokens") or u.get("completion_tokens") or 0

    def k(n: int) -> str:
        return f"{n / 1000:.1f}k" if n >= 1000 else str(n)

    return f"↑{k(inpt)} ↓{k(out)}"


def fmt_token_pair(u: dict) -> str:
    """Compact human token figure: 192.4k / 18.6k."""

    if not u:
        return "—"
    inpt = u.get("input_tokens") or u.get("prompt_tokens") or 0
    out = u.get("output_tokens") or u.get("completion_tokens") or 0

    def k(n: int) -> str:
        return f"{n / 1000:.1f}k" if n >= 1000 else str(n)

    return f"{k(inpt)} / {k(out)}"


logger = logging.getLogger(__name__)


class TrajectoryReviewPort(Protocol):
    def view(self, source: str) -> dict[str, Any]: ...

    def headlines(self, baseline: str) -> dict[str, str]: ...

    def start(self, source: str) -> dict[str, Any]: ...

    def job(self, source: str) -> dict[str, Any]: ...


class KnowledgeAdvicePort(Protocol):
    def view(self, source: str) -> dict[str, Any]: ...

    def overview(self) -> dict[str, Any]: ...

    def start(self, source: str) -> dict[str, str]: ...

    def job(self, source: str) -> dict[str, str]: ...

    def decide(self, topic_id: str, status: str) -> None: ...


def create_app(
    store: CaseReadStore,
    demo_store: DemoComparisonStore | None = None,
    demo_run_service: DemoRunServicePort | None = None,
    approval_service: ApprovalServicePort | None = None,
    debug_service: DebugServicePort | None = None,
    knowledge_overview: dict | None = None,
    event_service: EventServicePort | None = None,
    settings_overview: dict | None = None,
    model_service_settings: ModelServiceSettingsPort | None = None,
    alert_intake: AlertIntakePort | None = None,
    case_preview: bool = False,
    skills_overview: dict | None = None,
    eval_service: EvalServicePort | None = None,
    review_service: TrajectoryReviewPort | None = None,
    advice_service: KnowledgeAdvicePort | None = None,
) -> FastAPI:
    app = FastAPI(title="Unknown File Threat Agent", version="2.0")

    @app.exception_handler(SourceUnavailable)
    async def source_unavailable(_request, _error):
        return JSONResponse(status_code=503, content={"detail": "外部数据源读取失败，请检查适配包与连接状态"})

    def load(case_id: str, tenant_id: str):
        item = store.get(tenant_id, case_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Case not found")
        return item

    def _run_or_404(run_id: str) -> InvestigationRunReadModel:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        item = demo_run_service.get_investigation(run_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Investigation run not found")
        return item

    # ------------------------------------------------------------- health

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/assets/vendor/vis-network-10.1.5.min.js", include_in_schema=False)
    def vis_network_asset() -> FileResponse:
        asset = Path(__file__).parent / "static" / "vendor" / "vis-network-10.1.5.min.js"
        return FileResponse(asset, media_type="application/javascript",
                            headers={"Cache-Control": "public, max-age=31536000, immutable"})

    # ------------------------------------------------------------- cases

    @app.get("/api/cases/{case_id}")
    def get_case(case_id: str, x_tenant_id: str = Header(default="default")) -> dict:
        return case_read_payload(load(case_id, x_tenant_id))

    @app.get("/cases/{case_id}")
    def case_page(case_id: str, x_tenant_id: str = Header(default="default")):
        return RedirectResponse("/workbench")

    # ------------------------------------------------------------- demo data

    @app.get("/api/datasets")
    def list_datasets() -> dict[str, Any]:
        items = []
        for dataset_id in (demo_store.dataset_ids() if demo_store is not None else []):
            item = demo_store.get(dataset_id)
            items.append({
                "dataset_id": dataset_id,
                "profiles": [
                    {"profile_id": profile.profile_id, "level": profile.level}
                    for profile in (item.profiles if item else [])
                ],
            })
        return {"datasets": items}

    # ------------------------------------------------------------- runs

    @app.post("/api/investigations", status_code=202)
    def start_investigation(payload: InvestigationCreateRequest) -> dict[str, str]:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        try:
            run_id = demo_run_service.start(payload.reference_dataset_id, payload.profile_id)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return {"run_id": run_id, "status": "queued", "location": f"/api/runs/{run_id}"}

    @app.get("/api/investigations/{run_id}")
    def get_investigation_alias(run_id: str) -> dict[str, Any]:
        return _run_or_404(run_id).model_dump(mode="json")

    @app.get("/api/runs")
    def list_runs() -> dict[str, Any]:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        summaries = []
        for item in demo_run_service.list_runs():
            payload = item.model_dump(mode="json")
            detail = demo_run_service.get_investigation(item.run.run_id)
            report = getattr(detail, "investigation_report", None) if detail else None
            payload["report_available"] = bool(report)
            verdict_obj = getattr(report, "verdict", None) if report else None
            verdict_lvl = getattr(verdict_obj, "level", None) if verdict_obj else None
            payload["verdict_level"] = getattr(verdict_lvl, "value", verdict_lvl)
            payload["publication_status"] = getattr(report, "publication_status", None) if report else None
            token: dict[str, int] = {}
            rounds_count = 0
            total_ms = 0.0
            for event in (getattr(detail, "events", None) or []):
                for key, value in (getattr(event, "token_usage", None) or {}).items():
                    token[key] = token.get(key, 0) + int(value)
                details = getattr(event, "details", None) or {}
                if details.get("kind") == "round":
                    rounds_count += 1
                if getattr(event, "duration_ms", None):
                    total_ms += float(event.duration_ms)
            payload["token_usage"] = token
            payload["rounds_count"] = rounds_count
            started = getattr(item.run, "started_at", None)
            completed = getattr(item.run, "completed_at", None)
            if started and completed:
                payload["duration_seconds"] = round(max(0.0, (completed - started).total_seconds()), 1)
            elif total_ms > 0:
                payload["duration_seconds"] = round(total_ms / 1000.0, 1)
            else:
                payload["duration_seconds"] = None
            # Display labels: templates consume these instead of raw enum values.
            payload["source_label"] = pages.dataset_zh(item.dataset_id)
            payload["profile_label"] = pages.profile_zh(item.profile_id)
            payload["status_label"] = pages.STATUS_ZH.get(item.run.status, item.run.status)
            payload["stage_label"] = pages.stage_zh(item.run.stage)
            summaries.append(payload)
        return {"runs": summaries}

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        return _run_or_404(run_id).model_dump(mode="json")

    @app.get("/api/runs/{run_id}/trace")
    def run_trace(run_id: str) -> dict[str, Any]:
        return project_run_trace(_run_or_404(run_id))

    @app.get("/api/runs/{run_id}/trace/events/{sequence}")
    def trace_event(run_id: str, sequence: int) -> dict[str, Any]:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        event = demo_run_service.get_trace_event(run_id, sequence)
        if event is None:
            raise HTTPException(status_code=404, detail="Recorded event not found")
        return event.model_dump(mode="json")

    @app.get("/api/runs/{run_id}/conversation")
    def get_conversation(run_id: str) -> dict[str, Any]:
        investigation = _run_or_404(run_id)
        return project_conversation(investigation.events, run_status=investigation.run.status)

    @app.get("/workbench/runs/{run_id}/conversation", response_class=HTMLResponse)
    def conversation_page(run_id: str, embedded: bool = False) -> str:
        investigation = _run_or_404(run_id)
        projection = project_conversation(investigation.events, run_status=investigation.run.status)
        return (render_conversation_content(run_id, projection, embedded=True)
                if embedded else render_conversation(run_id, projection))

    @app.post("/api/runs/{run_id}/replay", status_code=202)
    def replay_run(run_id: str) -> dict[str, str]:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        try:
            new_run_id = demo_run_service.replay(run_id)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return {"run_id": new_run_id, "status": "queued"}

    @app.get("/api/runs/{run_id}/evidence/{ref}")
    def run_evidence(run_id: str, ref: str) -> dict[str, Any]:
        _run_or_404(run_id)
        events = demo_run_service.get_evidence(run_id, ref)
        return {"ref": ref, "events": [e.model_dump(mode="json") for e in events]}

    @app.get("/api/runs/{run_id}/events/stream")
    def run_event_stream(run_id: str, until: int | None = None) -> StreamingResponse:
        _run_or_404(run_id)

        def generate():
            last = 0
            idle = 0
            while True:
                current = demo_run_service.get_investigation(run_id)
                if current is None:
                    return
                fresh = [e for e in current.events if e.sequence > last]
                for event in fresh:
                    last = event.sequence
                    payload = json.dumps(event.model_dump(mode="json"), ensure_ascii=False)
                    yield "data: " + payload + chr(10) + chr(10)
                if until is not None and last >= until:
                    return
                if not fresh:
                    idle += 1
                    if idle > 240:
                        return
                    time.sleep(0.5)
                else:
                    idle = 0

        return StreamingResponse(
            generate(), media_type="text/event-stream",
            headers={"Cache-Control": "no-cache"},
        )

    # ------------------------------------------------------------- intake

    @app.post("/api/intake", status_code=202)
    def intake_alert(payload: dict[str, Any]) -> dict[str, str]:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        alert = payload.get("alert")
        if not isinstance(alert, dict) or not alert:
            raise HTTPException(status_code=422, detail="alert payload is required")
        record_alert = getattr(event_service, "record_submitted_alert", None)
        if callable(record_alert):
            try:
                record_alert(alert)
            except ValueError as error:
                raise HTTPException(status_code=400, detail=str(error)) from error
        run_id = demo_run_service.start_alert(alert)
        return {"run_id": run_id, "status": "queued", "location": f"/api/runs/{run_id}"}

    @app.post("/api/intake/batch", status_code=202)
    def intake_batch(payload: dict[str, Any]) -> dict[str, Any]:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        alerts = payload.get("alerts")
        if not isinstance(alerts, list) or not alerts:
            raise HTTPException(status_code=422, detail="alerts array is required")
        accepted, failed, run_ids = 0, 0, []
        for alert in alerts:
            if not isinstance(alert, dict) or not alert:
                failed += 1
                continue
            try:
                record_alert = getattr(event_service, "record_submitted_alert", None)
                if callable(record_alert):
                    record_alert(alert)
                run_ids.append(demo_run_service.start_alert(alert))
                accepted += 1
            except Exception:
                failed += 1
        return {"accepted": accepted, "failed": failed, "run_ids": run_ids}

    @app.post("/api/intake/poll")
    def intake_poll() -> dict[str, Any]:
        """One manual round of the automatic alert intake (demo/test/acceptance)."""
        if alert_intake is None:
            raise HTTPException(status_code=503, detail="Alert intake connector is not configured")
        report = alert_intake.poll_once()
        return {
            "report": report.model_dump(mode="json"),
            "events": alert_intake.recent_events(20),
        }

    # ------------------------------------------------------------- approvals

    @app.get("/api/approvals")
    def list_approvals() -> dict[str, Any]:
        if approval_service is None:
            raise HTTPException(status_code=503, detail="Approval service is not configured")
        approvals = []
        for item in approval_service.list_pending():
            payload = item.model_dump(mode="json")
            # One shared card renderer for both surfaces (desk + inline on the
            # live investigation page) guarantees identical decision UX.
            payload["card_html"] = pages.approval_card_html(item)
            approvals.append(payload)
        return {"approvals": approvals}

    @app.post("/api/approvals/{run_id}")
    def decide_approval(run_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if approval_service is None:
            raise HTTPException(status_code=503, detail="Approval service is not configured")
        try:
            decision = ApprovalDecision.model_validate(payload)
            result = approval_service.decide(run_id, decision)
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except RunOperationBusy as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return result

    # ------------------------------------------------------------- audit

    @app.get("/api/audit")
    def list_audit(
        action: str | None = None,
        run_id: str | None = None,
        action_label: str | None = None,
    ) -> dict[str, Any]:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        if action_label:
            events = demo_run_service.list_audit(run_id=run_id, limit=5000)
            events = [
                e for e in events
                if pages.ACTION_ZH.get(e.action, e.action) == action_label
            ][:300]
        else:
            events = demo_run_service.list_audit(action=action, run_id=run_id)
        payloads = []
        for event in events:
            payload = event.model_dump(mode="json")
            payload["action_label"] = pages.ACTION_ZH.get(event.action, event.action)
            payload["resource_label"] = pages.resource_zh(event.resource_type)
            payload["result_summary"] = pages.display_summary(event.result_summary)
            payloads.append(payload)
        # Distinct translated actions for the filter dropdown.
        actions = sorted({p["action_label"] for p in payloads})
        return {"audit": payloads, "actions": actions}

    @app.get("/api/audit/export.csv")
    def export_audit_csv() -> Response:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["created_at", "action", "resource_type", "resource_ref",
                         "run_id", "case_id", "result_summary"])
        for e in demo_run_service.list_audit(limit=5000):
            # CSV is a deliverable: it goes through the same display gate as the UI.
            writer.writerow([
                e.created_at,
                pages.ACTION_ZH.get(e.action, e.action),
                pages.resource_zh(e.resource_type),
                e.resource_ref,
                e.run_id, e.case_id,
                pages.display_summary(e.result_summary),
            ])
        return Response(
            buffer.getvalue(), media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=audit.csv"},
        )

    # ------------------------------------------------------------- cases / knowledge

    @app.get("/api/cases-view")
    def cases_view() -> dict[str, Any]:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        cases = demo_run_service.case_index()
        for entry in cases:
            payload = demo_run_service.get_investigation(entry["latest_run_id"])
            report = payload.investigation_report if payload else None
            entry["publication_status"] = report.publication_status if report else None
        return {"cases": cases}

    @app.get("/api/settings-view")
    def settings_view() -> dict[str, Any]:
        if settings_overview is None:
            raise HTTPException(status_code=503, detail="Settings surface is not configured")
        return settings_overview

    @app.get("/api/knowledge")
    def knowledge_view() -> dict[str, Any]:
        if knowledge_overview is None or demo_run_service is None:
            raise HTTPException(status_code=503, detail="Knowledge surface is not configured")
        stats = demo_run_service.knowledge_stats()
        stats["recent"] = [
            {**item, "message": pages.translate_knowledge_message(item.get("message") or ""),
             "status_label": pages.KNOWLEDGE_STATUS_ZH.get(item.get("status") or "", item.get("status") or "")}
            for item in stats.get("recent") or []
        ]
        stats["status_labels"] = {
            pages.KNOWLEDGE_STATUS_ZH.get(k, k): v for k, v in (stats.get("by_status") or {}).items()
        }
        stats["category_labels"] = {
            pages.SOURCE_CATEGORY_ZH.get(k, k): v for k, v in (stats.get("by_category") or {}).items()
        }
        return {**knowledge_overview, "stats": stats}

    @app.get("/api/skills")
    def skills_view() -> dict[str, Any]:
        if skills_overview is None:
            return {"skills_dir": "", "count": 0, "skills": []}
        return skills_overview

    @app.get("/api/eval/baselines")
    def list_eval_baselines() -> dict[str, Any]:
        if eval_service is None:
            return {"eval_root": "", "count": 0, "baselines": []}
        return eval_service.list_baselines()

    @app.get("/api/eval/baselines/{name}")
    def get_eval_baseline(name: str) -> dict[str, Any]:
        if eval_service is None:
            raise HTTPException(status_code=503, detail="Eval service is not configured")
        try:
            detail = eval_service.get_baseline(name)
            if review_service is not None:
                detail["review_headlines"] = review_service.headlines(name)
            return detail
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    @app.get("/api/eval/jobs")
    def list_eval_jobs() -> dict[str, Any]:
        if eval_service is None:
            return {"jobs": []}
        return {"jobs": eval_service.list_jobs()}

    @app.post("/api/eval/run", status_code=202)
    def run_eval_baseline(body: dict[str, Any]) -> dict[str, Any]:
        if eval_service is None:
            raise HTTPException(status_code=503, detail="Eval service is not configured")
        try:
            job = eval_service.start_run(
                name=str(body.get("name") or ""),
                suite=str(body.get("suite") or "demo"),
                smoke=bool(body.get("smoke", False)),
                epochs=int(body.get("epochs") or 1),
                paper=bool(body.get("paper", False)),
            )
            return {"job": job}
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except RuntimeError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    # ------------------------------------------------------------- 调查梳理

    def _reviews() -> TrajectoryReviewPort:
        if review_service is None:
            raise HTTPException(status_code=503, detail="调查梳理没有启用")
        return review_service

    @app.get("/workbench/review", response_class=HTMLResponse)
    def review_page(source: str):
        # 工作台里的调查直接在运行页上看，只有评测的调查用单独一页
        if source.startswith("run:"):
            return RedirectResponse(f"/workbench/runs/{quote(source[4:], safe='')}")
        try:
            view = _reviews().view(source)
            return render_review(view, _advice_html(view))
        except KeyError as error:
            raise HTTPException(status_code=404, detail="没有这次调查") from error

    @app.post("/api/trajectory-review", status_code=202)
    def start_review(source: str) -> dict[str, Any]:
        try:
            return _reviews().start(source)
        except KeyError as error:
            raise HTTPException(status_code=404, detail="没有这次调查") from error
        except RuntimeError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.get("/api/trajectory-review/job")
    def review_job(source: str) -> dict[str, Any]:
        return _reviews().job(source)

    # ------------------------------------------------------------- 知识缺口

    def _advice() -> KnowledgeAdvicePort:
        if advice_service is None:
            raise HTTPException(status_code=503, detail="知识缺口分析没有启用")
        return advice_service

    def _advice_html(review: dict[str, Any]) -> str:
        if advice_service is None:
            return ""
        return render_advice(advice_service.view(review["source"]), review["facts"])

    @app.post("/api/knowledge-advice", status_code=202)
    def start_knowledge_advice(source: str) -> dict[str, str]:
        try:
            return _advice().start(source)
        except KeyError as error:
            raise HTTPException(status_code=404, detail="没有这次调查") from error
        except RuntimeError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.get("/api/knowledge-advice/job")
    def knowledge_advice_job(source: str) -> dict[str, str]:
        return _advice().job(source)

    @app.post("/api/knowledge-advice/topics/{topic_id}")
    def decide_knowledge_topic(topic_id: str, status: Literal["open", "done", "dropped"]) -> dict[str, str]:
        try:
            _advice().decide(topic_id, status)
        except KeyError as error:
            raise HTTPException(status_code=404, detail="没有这条建议") from error
        return {"status": status}

    # ------------------------------------------------------------- debug

    @app.get("/api/debug/runs/{run_id}/checkpoints")
    def list_checkpoints(run_id: str) -> dict[str, Any]:
        if debug_service is None:
            raise HTTPException(status_code=503, detail="Debug service is not enabled")
        _run_or_404(run_id)
        try:
            refs = debug_service.list_checkpoints(run_id)
        except KeyError as error:
            # A run may have no rebuildable context; that is a per-run limit,
            # not a missing debug service (which would be 503).
            raise HTTPException(
                status_code=404, detail=f"该运行暂无可回溯的检查点：{error}"
            ) from error
        return {"checkpoints": [ref.model_dump(mode="json") for ref in refs]}

    @app.get("/api/debug/runs/{run_id}/checkpoints/{checkpoint_id}/state")
    def checkpoint_state(run_id: str, checkpoint_id: str) -> dict[str, Any]:
        if debug_service is None:
            raise HTTPException(status_code=503, detail="Debug service is not enabled")
        try:
            summary = debug_service.state_summary(run_id, checkpoint_id)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return summary.model_dump(mode="json")

    @app.post("/api/debug/runs/{run_id}/resume", status_code=202)
    def resume_checkpoint(run_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if debug_service is None:
            raise HTTPException(status_code=503, detail="Debug service is not enabled")
        checkpoint_id = str(payload.get("checkpoint_id") or "")
        if not checkpoint_id:
            raise HTTPException(status_code=422, detail="checkpoint_id is required")
        _run_or_404(run_id)
        try:
            debug_service.start_resume(run_id, checkpoint_id, value=payload.get("value"))
        except RunOperationBusy as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return {"status": "replaying", "checkpoint_id": checkpoint_id}

    # ------------------------------------------------------------- events / data

    @app.get("/api/events")
    def list_events(cursor: str | None = None, limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        if event_service is None:
            raise HTTPException(status_code=503, detail="Event service is not configured")
        page = getattr(event_service, "list_event_page", None)
        if callable(page):
            return page(cursor, limit)
        return {"events": event_service.list_events()}

    @app.get("/api/events/{event_id}")
    def event_detail_route(event_id: str) -> dict[str, Any]:
        if event_service is None:
            raise HTTPException(status_code=503, detail="Event service is not configured")
        try:
            return event_service.event_detail(event_id)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    @app.post("/api/events/{event_id}/alerts/{alert_id}/investigate", status_code=202)
    def investigate_scene_alert(event_id: str, alert_id: str) -> dict[str, str]:
        resolve = getattr(event_service, "scene_alert", None)
        if not callable(resolve) or demo_run_service is None:
            raise HTTPException(status_code=503, detail="调查服务尚未配置")
        try:
            alert = resolve(event_id, alert_id)
        except KeyError as error:
            raise HTTPException(status_code=404, detail="找不到当前场景的告警") from error
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        # Source alerts are already stored. Manual intake would create a second copy.
        run_id = demo_run_service.start_alert(alert)
        return {"run_id": run_id, "status": "queued", "location": f"/api/runs/{run_id}"}

    @app.get("/api/events/{event_id}/graph")
    def event_graph_route(
        event_id: str,
        center: str | None = None,
        hops: int = 2,
        max_nodes: int = 30,
    ) -> dict[str, Any]:
        fn = getattr(event_service, "event_graph", None)
        if not callable(fn):
            raise HTTPException(status_code=503, detail="Event graph service is not configured")
        try:
            return fn(event_id, center=center or None, hops=hops, max_nodes=max_nodes)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    @app.get("/api/events/{event_id}/activities")
    def event_activities_route(
        event_id: str,
        activity_type: str | None = None,
        anchor_only: bool = True,
        q: str = "",
        page: int = 1,
        page_size: int = 30,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        fn = getattr(event_service, "event_activities", None)
        if not callable(fn):
            raise HTTPException(status_code=503, detail="Event activities service is not configured")
        try:
            return fn(
                event_id,
                activity_type=activity_type or None,
                anchor_only=anchor_only,
                q=q,
                page=page,
                page_size=page_size,
                **({"job_id": job_id} if job_id else {}),
            )
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    @app.get("/api/data/sources")
    def data_sources() -> dict[str, Any]:
        if event_service is None:
            raise HTTPException(status_code=503, detail="Event service is not configured")
        return {"sources": event_service.data_sources()}

    @app.get("/api/data/entities")
    def search_entities(text: str = "", entity_type: str | None = None,
                        limit: int = 50, cursor: str | None = None) -> dict[str, Any]:
        search = getattr(event_service, "search_entities", None)
        if not callable(search):
            raise HTTPException(status_code=503, detail="Entity data service is not configured")
        try:
            return search(text=text, entity_type=entity_type or None, limit=limit, cursor=cursor)
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error

    @app.get("/api/data/entity")
    def entity_detail(entity_ref: str, cursor: str | None = None,
                      observation_cursor: str | None = None,
                      snapshot_cursor: str | None = None,
                      alert_cursor: str | None = None,
                      candidate_cursor: str | None = None) -> dict[str, Any]:
        get_entity = getattr(event_service, "entity_detail", None)
        if not callable(get_entity):
            raise HTTPException(status_code=503, detail="Entity data service is not configured")
        try:
            return get_entity(entity_ref, cursor=cursor, observation_cursor=observation_cursor,
                              snapshot_cursor=snapshot_cursor, alert_cursor=alert_cursor,
                              candidate_cursor=candidate_cursor)
        except KeyError as error:
            raise HTTPException(status_code=404, detail="Entity not found") from error
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error

    @app.get("/api/data/sources/{activity_type}")
    def data_samples(activity_type: str) -> dict[str, Any]:
        if event_service is None:
            raise HTTPException(status_code=503, detail="Event service is not configured")
        return {"activity_type": activity_type,
                "records": event_service.data_samples(activity_type)}

    # ------------------------------------------------------------- report export

    @app.get("/api/runs/{run_id}/report.md")
    def export_report(run_id: str) -> Response:
        item = _run_or_404(run_id)
        lines = [f"# 研判报告 · {run_id}"]
        report = item.investigation_report
        if report is None:
            lines.append("\n（本次运行未发布报告）")
        else:
            hosts = ", ".join(report.asserted_host_refs) or "—"
            lines += [
                f"\n**结论**：{pages.VERDICT_ZH.get(report.verdict.level.value, report.verdict.level.value)}  ",
                f"**发布状态**：{pages.PUBLICATION_ZH.get(report.publication_status, report.publication_status)}  ",
                f"**资产**：{hosts}",
                f"\n{report.executive_summary}\n",
            ]
            if report.key_evidence:
                lines.append("\n## 关键证据\n")
                for st in report.key_evidence:
                    lines.append(f"- {st.text}（引用：{', '.join(st.supporting_refs) or '—'}）")
            if report.limitations:
                lines.append("\n## 结论边界\n")
                for text in report.limitations:
                    lines.append(f"- {pages.display_summary(text)}")
        plan = item.response_plan
        if plan is not None and plan.actions:
            lines.append("\n## 处置方案\n")
            for action in plan.actions:
                lines.append(
                    f"- **{pages.ACTION_TYPES_ZH.get(action.action_type, action.action_type)}**"
                    f"（{pages.approval_class_zh(action.approval_class)}）：{action.rationale}"
                )
        markdown = "\n".join(lines)
        return Response(
            markdown, media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename={run_id}-report.md"},
        )

    # ------------------------------------------------------------- pages

    @app.get("/workbench", response_class=HTMLResponse)
    def workbench_page() -> str:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        if case_preview:
            return pages.render_case_preview_runs()
        pending_count = len(approval_service.list_pending()) if approval_service is not None else None
        return pages.render_workbench(pending_count)

    @app.get("/workbench/events", response_class=HTMLResponse)
    def events_page() -> str:
        if case_preview:
            return pages.render_case_preview_events()
        if event_service is None:
            raise HTTPException(status_code=503, detail="Event service is not configured")
        return pages.render_events()

    @app.get("/workbench/events/{event_id}", response_class=HTMLResponse)
    def event_page(event_id: str) -> str:
        if event_service is None:
            raise HTTPException(status_code=503, detail="Event service is not configured")
        try:
            detail = event_service.event_detail(event_id)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        if detail.get("kind") == "external_alert":
            return pages.render_external_event(detail, event_service.data_sources(event_id))
        if detail.get("kind") == "report_exports":
            return pages.render_report_scene(detail)
        sources = event_service.data_sources(event_id)
        domain_zh = {
            "process": "进程与命令", "network": "网络连接", "socket": "网络收发",
            "file": "文件变更", "service": "系统服务", "package": "软件包来源",
            "asset": "资产基线", "extension": "扩展记录",
        }
        if sources:
            sources_html = (
                "<div style='display:flex;flex-direction:column;gap:8px'>"
                + "".join(
                    "<div style='display:flex;align-items:center;gap:10px;border:1px solid var(--line);"
                    "border-radius:10px;padding:8px 12px;background:#fbfbfd'>"
                    f"<span class='pill info'>{html.escape(domain_zh.get(str(item['activity_type']), str(item['activity_type'])))}</span>"
                    f"<b>{item['count']} 条</b>"
                    f"<span class='muted mono' style='margin-left:auto;font-size:10.5px'>"
                    f"{html.escape(str(item.get('first') or '—'))[:19]} 起</span></div>"
                    for item in sources
                )
                + "</div>"
            )
        else:
            sources_html = "<p class='muted'>该事件暂无可访问的活动数据（接入后此处显示各域概览）。</p>"

        payload = detail.get("payload") or {}

        def pick(*keys, default="—"):
            for key in keys:
                if payload.get(key) not in (None, ""):
                    return str(payload[key])
            return default

        sha = pick("File_hash", "fileHash", "file_hash")
        fields = [
            ("告警标识", pick("File_id", "file_id")),
            ("主机资产", pick("Sub_asset", "sub_asset", "source")),
            ("可疑文件路径", pick("File_path", "filePath", "file_path")),
            ("SHA256", (sha[:32] + "…") if len(sha) > 32 else sha),
            ("发现时间", pick("discovery_time", "Discovery_Time")),
            ("上报来源", pick("source", "Source")),
        ]
        fields_html = (
            "<table class='field-table'><tbody>"
            + "".join(
                f"<tr><td>{html.escape(label)}</td><td class='mono' title='{html.escape(value)}'>"
                f"{html.escape(value if len(value) <= 46 else value[:46] + '…')}</td></tr>"
                for label, value in fields
            )
            + "</tbody></table>"
        )
        return pages.render_event_detail(
            event_id=event_id,
            detail=detail,
            fields_html=fields_html,
            sources_html=sources_html,
            runs_html=detail.get("runs_html") or "",
            launch_html=detail.get("launch_html") or "",
        )

    @app.get("/workbench/settings", response_class=HTMLResponse)
    def settings_page() -> str:
        if settings_overview is None:
            raise HTTPException(status_code=503, detail="Settings surface is not configured")
        model_service = None
        if model_service_settings is not None:
            try:
                model_service = model_service_settings.read()
            except Exception:
                model_service = None
        return pages.render_settings(settings_overview, model_service=model_service)

    @app.get("/api/settings/model-service")
    def get_model_service_settings() -> dict[str, Any]:
        if model_service_settings is None:
            raise HTTPException(status_code=503, detail="Model-service settings are not configured")
        return model_service_settings.read()

    @app.post("/api/settings/model-service")
    def save_model_service_settings(payload: dict[str, Any]) -> dict[str, Any]:
        if model_service_settings is None:
            raise HTTPException(status_code=503, detail="Model-service settings are not configured")
        result = model_service_settings.save(payload)
        if result.get("validation_error"):
            raise HTTPException(status_code=422, detail=result["validation_error"])
        return result

    @app.get("/workbench/approvals")
    def approvals_page():
        return RedirectResponse("/workbench")

    @app.get("/workbench/audit")
    def audit_page():
        return RedirectResponse("/workbench")

    @app.get("/workbench/cases")
    def cases_page():
        return RedirectResponse("/workbench")

    @app.get("/workbench/knowledge", response_class=HTMLResponse)
    def knowledge_page() -> str:
        if knowledge_overview is None or demo_run_service is None:
            raise HTTPException(status_code=503, detail="Knowledge surface is not configured")
        gaps_html, gaps_open = render_gaps(advice_service.overview()) if advice_service is not None else ("", 0)
        return pages.render_knowledge(
            knowledge_overview.get("adapter") or "null",
            knowledge_overview.get("profile"),
            knowledge_overview.get("catalog"),
            # Same enriched payload the JSON endpoint serves: one translation
            # gate, so the page can never disagree with the API.
            knowledge_view()["stats"],
            gaps_html=gaps_html, gaps_open=gaps_open,
        )

    @app.get("/workbench/skills", response_class=HTMLResponse)
    def skills_page(skill: str | None = None) -> str:
        return pages.render_skills(skills_overview or {}, skill)

    @app.get("/workbench/eval", response_class=HTMLResponse)
    def eval_list_page() -> str:
        overview = eval_service.list_baselines() if eval_service is not None else {
            "eval_root": "", "count": 0, "baselines": []
        }
        return pages.render_eval_list(overview)

    @app.get("/workbench/eval/{name}", response_class=HTMLResponse)
    def eval_detail_page(name: str) -> str:
        if eval_service is None:
            raise HTTPException(status_code=503, detail="Eval service is not configured")
        try:
            detail = eval_service.get_baseline(name)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        if review_service is not None:
            detail["review_headlines"] = review_service.headlines(name)
        return pages.render_eval_detail(detail)

    @app.get("/workbench/compare", response_class=HTMLResponse)
    def compare_page(a: str = "", b: str = "") -> str:
        if not a or not b:
            raise HTTPException(status_code=422, detail="a and b run ids are required")
        return pages.render_compare(a, b)

    @app.get("/workbench/runs/{run_id}", response_class=HTMLResponse)
    def run_page(run_id: str) -> str:
        if demo_run_service is None:
            raise HTTPException(status_code=503, detail="Investigation runner is not configured")
        investigation = demo_run_service.get_investigation(run_id)
        trajectory = demo_run_service.get_trajectory(run_id)
        if trajectory is None or investigation is None:
            raise HTTPException(status_code=404, detail="Investigation run not found")
        run = investigation.run
        status = run.status

        all_entries = [
            item for r in trajectory.rounds for item in r.entries
        ] + list(trajectory.phase_entries)
        durations = [item.duration_ms for item in all_entries if item.duration_ms]
        max_duration = max(durations) if durations else 0

        def evidence_link(ref, index):
            return f'<a class="evref" data-ref="{html.escape(ref)}" href="#">查看记录 {index}</a>'

        def _smart_summary(item) -> str:
            detail = item.detail or {}
            tool_name = str(detail.get("tool_name") or "")
            if item.kind == "tool" and tool_name:
                label = pages.tool_zh(tool_name)
                args = detail.get("arguments") or detail.get("input") or {}
                arg_bits: list[str] = []
                if isinstance(args, dict):
                    for k in ("host_refs", "operations", "protocols", "text", "entity_type", "operation", "skill_name"):
                        v = args.get(k)
                        if v:
                            val_s = ",".join(str(x) for x in v[:3]) if isinstance(v, list) else str(v)
                            arg_bits.append(f"{k}={val_s}")
                res = detail.get("result") or {}
                cnt_text = ""
                if isinstance(res, dict):
                    for rk in ("activities", "records", "entities", "timeline", "items"):
                        rv = res.get(rk)
                        if isinstance(rv, list):
                            cnt_text = f" → 返回 {len(rv)} 条"
                            break
                arg_str = f"（{' · '.join(arg_bits[:3])}）" if arg_bits else ""
                return f"{label}{arg_str}{cnt_text}"
            return item.summary

        def entries_html(items):
            parts = []
            for item in items:
                refs = " ".join(
                    evidence_link(ref, index)
                    for index, ref in enumerate(item.evidence_refs, start=1)
                ) or "—"
                detail_text = json.dumps(item.detail, ensure_ascii=False, indent=1)
                if item.kind in ("model_input", "model_output") and len(detail_text) > 1200:
                    detail_text = detail_text[:1200] + "\n…（长内容已截断）"
                detail = html.escape(detail_text)
                debug_mark = "<span class='tag debug'>debug</span> " if item.detail.get("debug_replay") else ""
                bar = ""
                if item.duration_ms and max_duration:
                    width = max(2, int(item.duration_ms / max_duration * 100))
                    bar = (f"<div class='wf' title='{html.escape(_fmt_dur(item.duration_ms))}'>"
                           f"<i style='width:{width}%'></i></div>")
                token = " · " + html.escape(_fmt_token(item.token_usage)) if item.token_usage else ""
                dur = (f"<span class='muted mono' style='margin-left:auto'>"
                       f"{html.escape(_fmt_dur(item.duration_ms))}</span>") if item.duration_ms else ""
                parts.append(
                    f"<details class='entry'><summary><span class='tag {html.escape(item.kind)}'>"
                    f"{html.escape(pages.kind_zh(item.kind))}</span>{debug_mark} "
                    f"{html.escape(_smart_summary(item))}{dur}</summary>"
                    f"{bar}<div class='refs'>节点 {html.escape(item.node or '·')} · 证据: {refs}{token}</div>"
                    f"<pre>{detail}</pre></details>"
                )
            return "".join(parts)

        rounds_html = ""
        knowledge_items = []
        skill_items = []
        for round_item in trajectory.rounds:
            for item in round_item.entries:
                if item.kind == "knowledge":
                    knowledge_items.append(item)
                elif item.kind == "skill":
                    skill_items.append(item)
            observation = round_item.observation or "（本轮无观察句）"
            # Kept out of the f-string expression: a backslash inside an
            # f-string expression is a syntax error before Python 3.12.
            entries = entries_html(round_item.entries) or "<p class='muted'>本轮无明细事件</p>"
            rounds_html += (
                f"<div class='round'><h3>第 {round_item.index} 轮</h3>"
                f"<p class='obs'>{html.escape(observation)}</p>"
                f"{entries}"
                f"</div>"
            )
        for item in trajectory.phase_entries:
            if item.kind == "knowledge":
                knowledge_items.append(item)
            elif item.kind == "skill":
                skill_items.append(item)
        available_skills: list[str] = []
        middlewares_list: list[str] = []
        mw_triggers: dict[str, int] = {}
        for event in investigation.events:
            d = event.details or {}
            if not available_skills and isinstance(d.get("available_skills"), list) and d["available_skills"]:
                available_skills = [str(name) for name in d["available_skills"]]
            if not middlewares_list and isinstance(d.get("middlewares"), list) and d["middlewares"]:
                middlewares_list = [str(name) for name in d["middlewares"]]
            mw_name = str(d.get("middleware") or "")
            if mw_name:
                mw_triggers[mw_name] = mw_triggers.get(mw_name, 0) + 1
            else:
                code = str(d.get("code") or d.get("reason_code") or "")
                kind = str(d.get("kind") or "")
                if code == "budget_exhausted" or kind == "gate":
                    mw_triggers["BudgetMiddleware"] = mw_triggers.get("BudgetMiddleware", 0) + 1
                elif code in {"reference_not_authorized", "host_out_of_scope", "time_out_of_scope", "tool_not_allowed"}:
                    mw_triggers["BoundaryMiddleware"] = mw_triggers.get("BoundaryMiddleware", 0) + 1
                elif kind == "context" or "compact" in str(d.get("action") or "").lower():
                    mw_triggers["SummarizationMiddleware"] = mw_triggers.get("SummarizationMiddleware", 0) + 1
                elif d.get("reduced") is True:
                    mw_triggers["ReducerMiddleware"] = mw_triggers.get("ReducerMiddleware", 0) + 1
        phases_html = entries_html(trajectory.phase_entries)
        review_html = ""
        if review_service is not None and status in {"completed", "failed"}:
            try:
                review = review_service.view(f"run:{run_id}")
                review_html = render_run_review(review, _advice_html(review))
            except Exception:  # 梳理只是附加信息，算不出来不能影响看调查本身
                logger.exception("无法对照调查步骤：%s", run_id)
        knowledge_html = "".join(
            pages.knowledge_card_html(item) for item in knowledge_items
        ) or "<p class='muted'>本次运行没有知识检索记录</p>"
        skills_html = pages.run_skills_html(available_skills, skill_items)
        middleware_html = pages.middleware_stack_html(middlewares_list, mw_triggers)

        report = investigation.investigation_report
        if report is not None:
            verdict_key = report.verdict.level.value
            verdict_zh = pages.VERDICT_ZH.get(verdict_key, verdict_key)
            fallback = (
                "<div class='fallback-warn'>⚠ 兜底发布：未通过证据接地校验，本报告不含任何安全结论断言。</div>"
                if report.publication_status == "fallback"
                else ""
            )
            plan = investigation.response_plan
            plan_html = ""
            if plan is not None:
                plan_note = (
                    "<p class='muted' style='margin:4px 0'>本方案为" + html.escape(pages.PLAN_STATUS_ZH.get(plan.status, "建议性"))
                    + "输出：产生需要人工确认的处置动作时，调查会停在此处等待审批。</p>"
                )
                plan_html = (
                    "<h4>处置方案 · "
                    + html.escape(pages.PLAN_STATUS_ZH.get(plan.status, plan.status)) + "</h4>" + plan_note
                    + "".join(
                        "<div class='action-item'><b>"
                        + html.escape(pages.ACTION_TYPES_ZH.get(a.action_type, a.action_type))
                        + "</b> <span class='pill info'>"
                        + html.escape(pages.approval_class_zh(a.approval_class))
                        + "</span><br>" + html.escape(a.rationale or "")
                        + "<br><span class='muted'>业务影响："
                        + html.escape(a.expected_impact or "待评估") + "</span></div>"
                        for a in plan.actions
                    )
                )
            hero_tone = (
                "bad" if verdict_key in ("confirmed_malicious", "likely_malicious")
                else "warn" if verdict_key == "suspicious"
                else "ok" if verdict_key in ("benign", "likely_benign")
                else ""
            )
            pub_label = pages.PUBLICATION_ZH.get(report.publication_status, report.publication_status)
            pub_tone = "ok" if report.publication_status == "grounded" else "warn"

            THREAT_TYPE_ZH = {
                "backdoor_c2": "后门 / C2 远控",
                "data_exfiltration": "数据泄露",
                "ransomware": "勒索软件",
                "other": "其他威胁",
                "unknown": "未明确类型",
            }
            threat_type = str(getattr(report.verdict, "threat_type", "") or "")
            threat_badge = (
                f"<span class='pill info'>{html.escape(THREAT_TYPE_ZH.get(threat_type, threat_type))}</span>"
                if threat_type else ""
            )

            def _statement_cards(statements) -> str:
                return "".join(
                    "<div class='ev-card'><span class='ev-idx'>" + str(idx) + "</span>"
                    "<div class='ev-body'><p class='ev-text'>" + html.escape(st.text) + "</p>"
                    "</div></div>"
                    for idx, st in enumerate(statements, start=1)
                )

            def _derive_fallback_chain(rep) -> list[dict[str, Any]]:
                """Project legacy reports without native attack_chain onto a
                scenario Kill-Chain skeleton so observed vs missing stages are
                immediately visible as a flowchart."""

                ttype = str(getattr(rep.verdict, "threat_type", "") or "unknown")
                is_benign = rep.verdict.level.value in ("benign", "likely_benign")
                if ttype == "data_exfiltration":
                    stages = [
                        ("初始进入", ("ssh", "登录", "入口", "下载", "投递", "来源", "上传")),
                        ("敏感发现", ("发现", "扫描", "探测", "枚举", "discovery")),
                        ("文件读取", ("读取", "敏感", "access", "open", "密钥", "数据库")),
                        ("打包暂存", ("打包", "压缩", "归档", "暂存", "tar", "zip", "staging")),
                        ("外传通道", ("外传", "上传", "外联", "dns", "http", "bytes", "发送", "传输")),
                        ("基线核验", ("基线", "正常", "维护", "备份", "业务")),
                    ]
                elif ttype == "ransomware":
                    stages = [
                        ("初始进入", ("ssh", "登录", "入口", "下载", "投递", "来源")),
                        ("恶意执行", ("执行", "启动", "进程", "bash", "root", "euid")),
                        ("批量加密", ("加密", "重命名", "改写", "熵", "批量", "目录")),
                        ("破坏备份", ("备份", "快照", "删除", "停止服务", "vss", "snapshot")),
                        ("勒索影响", ("勒索", "ransom", "中断", "破坏")),
                        ("基线核验", ("基线", "轮转", "维护", "备份", "业务")),
                    ]
                else:
                    stages = [
                        ("初始进入", ("ssh", "sshd", "登录", "入口", "投递", "下载", "落地来源", "来源")),
                        ("文件落地", ("文件", "写入", "创建", "落地", "替换", "修改")),
                        ("进程执行", ("执行", "进程", "启动", "bash", "root", "euid", "pid", "父子")),
                        ("持久化驻留", ("持久化", "systemd", "service", "服务", "自启", "cron", "启用")),
                        ("外联通信", ("外联", "连接", "443", "端口", "心跳", "socket", "网络", "端点", "c2")),
                        ("远控指令", ("远控", "指令", "命令", "sh", "id", "uname", "交互", "shell")),
                        ("横向与影响", ("横向", "跨主机", "其他主机", "扩散", "影响范围", "外传")),
                    ]

                # Prefer specific key_evidence first and skip generic multi-domain query summaries.
                raw_pool = list(rep.key_evidence or []) + list(rep.current_situation or []) + list(rep.affected_scope or [])
                evidence_pool = [
                    st for st in raw_pool
                    if "均已执行并返回结果" not in st.text and "类活动查询" not in st.text
                ] or raw_pool
                counter_pool = list(rep.counter_evidence or [])
                gaps_pool = list(rep.unresolved_questions or []) + [pages.display_summary(x) for x in (rep.limitations or [])]
                used_texts: set[str] = set()

                out: list[dict[str, Any]] = []
                for idx, (stage_name, kws) in enumerate(stages, start=1):
                    matched_ev = [
                        st for st in evidence_pool
                        if any(kw in st.text.lower() for kw in kws)
                    ]
                    matched_ev.sort(key=lambda st: (st.text in used_texts, -sum(1 for kw in kws if kw in st.text.lower())))
                    matched_ce = [
                        st for st in counter_pool
                        if any(kw in st.text.lower() for kw in kws)
                    ]
                    matched_gap = next(
                        (g for g in gaps_pool if any(kw in g.lower() for kw in kws)),
                        None,
                    )
                    if is_benign and matched_ce:
                        st = matched_ce[0]
                        used_texts.add(st.text)
                        out.append({
                            "step_id": f"ac-{idx:02d}", "stage": stage_name,
                            "status": "benign_explained", "summary": st.text,
                            "supporting_refs": list(st.supporting_refs),
                        })
                    elif matched_ev:
                        st = matched_ev[0]
                        used_texts.add(st.text)
                        refs = list(dict.fromkeys(r for item in matched_ev[:2] for r in item.supporting_refs))
                        out.append({
                            "step_id": f"ac-{idx:02d}", "stage": stage_name,
                            "status": "benign_explained" if is_benign else "observed",
                            "summary": st.text,
                            "supporting_refs": refs,
                        })
                    else:
                        out.append({
                            "step_id": f"ac-{idx:02d}", "stage": stage_name,
                            "status": "missing",
                            "summary": matched_gap or "本次调查未观测到该环节的直接证据",
                            "supporting_refs": [],
                        })
                return out

            native_chain = list(getattr(report, "attack_chain", None) or [])
            chain_is_native = bool(native_chain)
            chain_steps = (
                [s.model_dump(mode="json") for s in native_chain]
                if chain_is_native else _derive_fallback_chain(report)
            )
            malicious_tone = verdict_key in ("confirmed_malicious", "likely_malicious", "suspicious")
            obs_count = sum(1 for s in chain_steps if s["status"] in ("observed", "benign_explained"))
            inf_count = sum(1 for s in chain_steps if s["status"] == "inferred")
            mis_count = sum(1 for s in chain_steps if s["status"] == "missing")
            STATUS_CHIP = {
                "observed": ("已证实", "bad" if malicious_tone else "ok"),
                "benign_explained": ("合法解释", "ok"),
                "inferred": ("间接推测", "warn"),
                "missing": ("未证实", "muted"),
            }
            flow_parts: list[str] = []
            for idx, step in enumerate(chain_steps, start=1):
                st_key = step["status"]
                chip_txt, _chip_cls = STATUS_CHIP.get(st_key, (st_key, "muted"))
                node_cls = (
                    f"chain-node {st_key}"
                    + (" neutral" if st_key == "observed" and not malicious_tone else "")
                )
                flow_parts.append(
                    f"<div class='{node_cls}'>"
                    f"<div class='chain-head'><span class='chain-num'>{idx:02d}</span>"
                    f"<span class='chain-stage'>{html.escape(step['stage'])}</span>"
                    f"<span class='chain-status'>{html.escape(chip_txt)}</span></div>"
                    f"<p class='chain-text'>{html.escape(str(step.get('summary') or ''))}</p>"
                    "</div>"
                )
                if idx < len(chain_steps):
                    flow_parts.append("<div class='chain-arrow' aria-hidden='true'>→</div>")

            obs_color = "#dc2626" if malicious_tone else "#0f766e"
            attack_chain_html = (
                "<div class='report-sec'><h4><span class='bar'></span>攻击链还原流程图"
                + (f" <span class='hint'>涉及主机：{html.escape(', '.join(report.asserted_host_refs))} · 横向可滑动</span>"
                   if report.asserted_host_refs else " <span class='hint'>横向可滑动查看全链路</span>")
                + "</h4>"
                + "<div class='chain-legend'>"
                + f"<span><i style='background:{obs_color}'></i>已证实 / 合法解释 <b>{obs_count}/{len(chain_steps)}</b></span>"
                + (f"<span><i style='background:#d97706'></i>间接推测 <b>{inf_count}</b></span>" if inf_count else "")
                + f"<span><i style='background:#cbd5e1;border:1px dashed #64748b'></i>未证实 / 缺失 <b>{mis_count}</b></span>"
                + "</div>"
                + f"<div class='chain-flow'>{''.join(flow_parts)}</div></div>"
            ) if chain_steps else ""

            key_evidence = _statement_cards(report.key_evidence) or "<p class='muted'>本次报告不含关键证据条目。</p>"

            limit_items = "".join(
                f"<li>{html.escape(pages.display_summary(text))}</li>"
                for text in report.limitations
            )
            unresolved_items = "".join(
                f"<li>{html.escape(text)}</li>"
                for text in (report.unresolved_questions or [])
            )
            counter_items = "".join(
                f"<li>{html.escape(st.text)}</li>" for st in report.counter_evidence
            )
            extra_scope_html = (
                "<div style='margin-top:8px'><b style='font-size:12px'>受影响范围补充</b>"
                f"<div class='ev-list' style='margin-top:4px'>{_statement_cards(report.affected_scope)}</div></div>"
            ) if (report.current_situation and report.affected_scope) else ""

            boundary_summary = (
                f"结论边界与反证（查询边界 {len(report.query_boundary_refs)} · "
                f"反证 {len(report.counter_evidence)} · "
                f"待核实 {len(report.unresolved_questions or [])} · "
                f"限制 {len(report.limitations)}）"
            )
            boundary_html = (
                "<details class='entry' style='margin-top:16px;padding:10px 14px;background:#fff'>"
                f"<summary style='font-weight:600;font-size:13px;color:var(--ink)'>{html.escape(boundary_summary)}</summary>"
                "<div style='margin-top:10px'>"
                + extra_scope_html
                + (f"<div style='margin-top:8px'><b style='font-size:12px'>结论限制</b><ul class='limit-list'>{limit_items}</ul></div>" if limit_items else "")
                + (f"<div style='margin-top:8px'><b style='font-size:12px'>待核实问题</b><ul class='limit-list'>{unresolved_items}</ul></div>" if unresolved_items else "")
                + (f"<div style='margin-top:8px'><b style='font-size:12px'>反证（不支持当前结论的观察）</b><ul class='limit-list'>{counter_items}</ul></div>" if counter_items else "")
                + "</div></details>"
            )

            plan = investigation.response_plan
            plan_html = ""
            if plan is not None and plan.actions:
                needs_approval = [
                    a for a in plan.actions
                    if str(a.approval_class or "") not in ("", "none", "recommended")
                ]

                def _action_extras(a) -> str:
                    rows_extra = []
                    if getattr(a, "target_refs", None):
                        rows_extra.append(
                            "<div class='plan-impact'><span>处置目标</span><b class='mono'>"
                            + html.escape(", ".join(a.target_refs)) + "</b></div>"
                        )
                    rows_extra.append(
                        "<div class='plan-impact'><span>预期影响</span><b>"
                        + html.escape(a.expected_impact or "待评估") + "</b></div>"
                    )
                    if getattr(a, "preconditions", None):
                        rows_extra.append(
                            "<div class='plan-impact'><span>前置条件</span><b>"
                            + html.escape("；".join(a.preconditions)) + "</b></div>"
                        )
                    if getattr(a, "rollback_steps", None):
                        rows_extra.append(
                            "<div class='plan-impact'><span>回滚步骤</span><b>"
                            + html.escape(" → ".join(a.rollback_steps)) + "</b></div>"
                        )
                    if getattr(a, "verification_steps", None):
                        rows_extra.append(
                            "<div class='plan-impact'><span>验证步骤</span><b>"
                            + html.escape(" → ".join(a.verification_steps)) + "</b></div>"
                        )
                    return "".join(rows_extra)

                risk_notes = []
                if getattr(plan, "missing_context", None):
                    risk_notes.append(
                        "<li><b>缺失上下文：</b>" + html.escape("；".join(plan.missing_context)) + "</li>"
                    )
                if getattr(plan, "residual_risk", None):
                    risk_notes.append(
                        "<li><b>残余风险：</b>" + html.escape("；".join(plan.residual_risk)) + "</li>"
                    )

                plan_summary = (
                    f"处置建议（{pages.PLAN_STATUS_ZH.get(plan.status, plan.status)} · "
                    f"共 {len(plan.actions)} 项动作"
                    + (f" · {len(needs_approval)} 项需审批" if needs_approval else "")
                    + "）"
                )
                plan_html = (
                    "<details class='entry' style='margin-top:10px;padding:10px 14px;background:#fff'>"
                    f"<summary style='font-weight:600;font-size:13px;color:var(--ink)'>{html.escape(plan_summary)}</summary>"
                    "<div class='plan-list' style='margin-top:10px'>"
                    + "".join(
                        "<div class='plan-card" + (" lead" if a in needs_approval else "") + "'>"
                        + "<div class='plan-head'><span class='plan-idx'>" + str(index) + "</span>"
                        + "<b>" + html.escape(pages.ACTION_TYPES_ZH.get(a.action_type, a.action_type)) + "</b>"
                        + "<span class='pill info'>"
                        + html.escape(pages.approval_class_zh(a.approval_class)) + "</span></div>"
                        + f"<p class='plan-why'>{html.escape(a.rationale or '')}</p>"
                        + _action_extras(a) + "</div>"
                        for index, a in enumerate(plan.actions, start=1)
                    )
                    + "</div>"
                    + (f"<ul class='limit-list'>{''.join(risk_notes)}</ul>" if risk_notes else "")
                    + "<div class='plan-foot'>本系统不自动执行生产处置动作</div>"
                    + "</details>"
                )

            report_html = (
                "<div class='card'>"
                + "<div class='verdict-hero " + hero_tone + "'>"
                + "<div><span class='vh-label'>研判结论</span>"
                + f"<span class='vh-level {verdict_key}'>{html.escape(verdict_zh)}</span></div>"
                + "<div class='vh-side'>"
                + threat_badge
                + f"<span class='pill {pub_tone}'>{html.escape(pub_label)}</span>"
                + (f"<a class='btn ghost small' href='/api/runs/{html.escape(run_id)}/report.md'>导出报告</a>"
                   if report.key_evidence else "")
                + "</div></div>"
                + fallback
                + "<div class='report-sec'><h4><span class='bar'></span>结论摘要</h4>"
                + f"<p class='lead-text'>{html.escape(report.executive_summary)}</p></div>"
                + attack_chain_html
                + "<div class='report-sec'><h4><span class='bar'></span>关键证据"
                + f" <span class='hint'>{len(report.key_evidence)} 条</span></h4>"
                + f"<div class='ev-list'>{key_evidence}</div></div>"
                + boundary_html
                + plan_html
                + "</div>"
            )
        else:
            report_html = (
                "<div class='card' style='margin-top:14px'><h2>研判报告</h2>"
                "<p class='muted'>尚未发布（运行未完成或失败）</p></div>"
            )

        verdict_chip = "<span class='muted'>调查中</span>"
        if report is not None:
            key = report.verdict.level.value
            verdict_chip = (
                f"<span class='pill {pages.VERDICT_PILL.get(key, 'muted')}'>"
                f"{html.escape(pages.VERDICT_ZH.get(key, key))}</span>"
                f" <span class='pill muted'>{html.escape(pages.PUBLICATION_ZH.get(report.publication_status, report.publication_status))}</span>"
            )
        ds_id = getattr(investigation, "reference_dataset_id", "") or ""
        ds_label = pages.dataset_zh(ds_id) if ds_id else "历史告警"
        ds_href = (
            f"/workbench/events/ref%3A{html.escape(ds_id)}"
            if ds_id else f"/workbench/events/alert%3A{html.escape(run_id)}"
        )
        find_event = getattr(event_service, "event_for_run", None)
        if not ds_id and callable(find_event):
            event_id = find_event(run_id)
            if event_id and event_id.startswith("external:"):
                ds_label, ds_href = "来源告警", "/workbench/events/" + quote(event_id, safe="")
            elif not event_id:
                ds_label, ds_href = "场景数据集", "/workbench/events"
        dur_sec = None
        if run.started_at and run.completed_at:
            dur_sec = max(0.0, (run.completed_at - run.started_at).total_seconds())
        elif trajectory.totals.get("duration_ms"):
            dur_sec = float(trajectory.totals["duration_ms"]) / 1000.0
        dur_text = (
            f"{dur_sec / 60:.1f}m" if dur_sec is not None and dur_sec >= 60
            else (f"{dur_sec:.1f}s" if dur_sec is not None else "—")
        )
        metrics = (
            "<div style='display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px'>"
            "<a class='btn ghost small' href='/workbench'>← 返回调查中心</a>"
            f"<a class='btn ghost small' href='/api/runs/{html.escape(run_id)}/trace'>运行轨迹 JSON</a>"
            f"{verdict_chip}"
            f"<a style='font-weight:600;font-size:13px' href='{ds_href}'>{html.escape(ds_label)}</a>"
            f"<span class='muted' style='font-size:12px'>状态 <b>{html.escape(pages.STATUS_ZH.get(status, status))}</b></span>"
            "<span class='muted mono' style='font-size:12px;margin-left:auto'>"
            f"<b data-metric='rounds'>{len(trajectory.rounds)} 轮</b> · {html.escape(dur_text)} · "
            f"Token <b data-metric='tokens'>{html.escape(fmt_token_pair(trajectory.totals.get('token_usage', {})))}</b>"
            f" · 重试 {trajectory.totals.get('retries', 0)}"
            "</span>"
            f"<span style='display:none' data-metric='events'>{trajectory.totals.get('events', 0)}</span>"
            "</div>"
        )

        error_event = None
        for event in reversed(investigation.events):
            if event.event_type == "error":
                error_event = event
                break
        error_message = str((error_event.details or {}).get("error_message") or "") if error_event else ""
        traceback_text = str((error_event.details or {}).get("exception_traceback") or "") if error_event else ""
        # Awaiting approval renders the decision card inline: the operator must
        # be able to decide without leaving the live investigation view.
        inline_approval = ""
        if status == "awaiting_approval" and approval_service is not None:
            pending = next(
                (item for item in approval_service.list_pending() if item.run_id == run_id),
                None,
            )
            if pending is not None:
                inline_approval = pages.approval_card_html(
                    pending, inline=True
                )

        banner = ""
        if status == "awaiting_approval":
            if inline_approval:
                banner = ("<div class='banner violet'>⏸ 处置方案等待人工审批 · "
                          "下方流程中可直接决策</div>")
            else:
                banner = ("<div class='banner violet'>⏸ 处置方案等待人工审批 · "
                          "当前页面未配置审批功能</div>")
        elif status == "failed":
            banner = (
                "<div class='banner red' style='align-items:flex-start;flex-direction:column;gap:6px'>"
                "<div style='display:flex;gap:10px;align-items:center;width:100%'>"
                "✕ 调查失败 · <span class='mono'>" + html.escape(run.error_type or "")
                + "</span><span class='muted' style='color:inherit;font-weight:400'>"
                + html.escape(error_message[:120]) + "</span>"
                + "<button class='btn small' style='margin-left:auto' onclick=\""
                + "fetch('/api/runs/" + html.escape(run_id) + "/replay',{method:'POST'})"
                + ".then(r=>r.json()).then(b=>{location.href='/workbench/runs/'+b.run_id})\""
                + ">重新调查</button></div>"
                + ("".join(
                    "<details style='margin-top:6px'><summary class='mono' style='cursor:pointer'>"
                    "查看完整堆栈</summary><pre style='white-space:pre-wrap;overflow-wrap:anywhere;"
                    "font:10.5px/1.5 Consolas,monospace;margin-top:6px;max-height:260px;overflow:auto'>"
                    + html.escape(traceback_text[-2000:]) + "</pre></details>"
                  ) if traceback_text else "")
                + "</div>"
            )

        # Pipeline bar carries the stage order + per-stage state so the live
        # stream can advance it (done / current / upcoming).
        stages = [("intake", "接入"), ("plan", "规划"), ("execute", "执行"), ("gate", "证据门"),
                  ("compose", "报告"), ("advise", "处置"), ("done", "完成")]
        reached = stage_reached(run.stage) or current_node(run)
        # The live stream reports run *stages*, the bar is indexed by pipeline
        # *nodes*: publish the mapping so the client can advance it correctly.
        stage_node_map = {
            "queued": "intake", "initializing": "intake", "investigating": "execute",
            "judgment": "gate", "reporting": "compose", "approval": "advise",
            "response_advisory": "advise", "publishing": "done", "published": "done",
            "advised": "done",
        }
        order = [name for name, _ in stages]
        idx = order.index(reached) if reached in order else -1
        pipeline_html = (
            f"<div id='pipeline' data-order='{','.join(order)}' "
            f"data-map='{json.dumps(stage_node_map)}' "
            "style='display:flex;gap:6px;flex-wrap:wrap'>"
            + "".join(
                f"<span class='pill {'ok' if i < idx else ('violet' if i == idx else 'muted')}' "
                f"data-stage='{name}'>{label}</span>"
                for i, (name, label) in enumerate(stages)
            )
            + "</div>"
        )

        # Boundary / budget rejections are the strongest prompt-quality signal:
        # aggregate them so "the model kept hitting a wall" is visible at a glance.
        rejections: dict[tuple[str, str], int] = {}
        for event in investigation.events:
            details = event.details or {}
            if details.get("kind") in ("tool_error",) or details.get("error_type") == "BoundaryDenied":
                key = (str(details.get("tool_name") or "—"), str(details.get("error_code") or "拒绝"))
                rejections[key] = rejections.get(key, 0) + 1
        rejections_html = ""
        if rejections:
            rows = "".join(
                f"<tr><td>{html.escape(pages.tool_zh(tool))}</td>"
                f"<td>{count} 次</td>"
                f"<td class='muted'>{html.escape(pages.DENY_REASON_ZH.get(code, code))}</td></tr>"
                for (tool, code), count in sorted(rejections.items(), key=lambda kv: -kv[1])
            )
            total_denied = sum(rejections.values())
            rejections_html = (
                "<div class='card' style='padding:12px 16px'><h2>被拒的查询 "
                f"<span class='hint'>共 {total_denied} 次被权限或预算挡下，模型据此调整了调查策略</span></h2>"
                "<table><thead><tr><th>能力</th><th>次数</th><th>原因</th></tr></thead>"
                f"<tbody>{rows}</tbody></table></div>"
            )

        snapshot_last_seq = max((e.sequence for e in investigation.events), default=0)
        conversation = project_conversation(investigation.events, run_status=status)
        conversation_note = (
            "<p class='muted' role='note'>当前为调查事件预览；模型与工具记录可在对话回放中查看。</p>"
            if conversation["status"] == "recorded" else
            "<p class='muted' role='note'>当前为调查事件预览，无法还原完整对话。"
            "模型输入可能只保留预览或被截断；部分模型调用未保存输出正文。</p>"
        )
        return pages.render_run(
            run_id=html.escape(run_id),
            last_seq=snapshot_last_seq,
            rounds_count=len(trajectory.rounds),
            events_count=trajectory.totals.get("events", 0),
            token_usage=trajectory.totals.get("token_usage", {}),
            status=html.escape(status),
            case_id=html.escape(trajectory.case_id),
            rounds_html=(
                conversation_note
                + (rounds_html or "<p class='muted'>尚无轮次事件</p>")
            ),
            phases_html=phases_html or "<p class='muted'>无</p>",
            knowledge_html=knowledge_html,
            skills_html=skills_html,
            middleware_html=middleware_html,
            report_html=report_html,
            conversation_html="<div class='card'><p class='muted'>选择此标签后加载对话记录。</p></div>",
            metrics=metrics,
            banner=banner,
            review_html=review_html,
            pipeline_html=pipeline_html,
            inline_approval=inline_approval,
            rejections_html=rejections_html,
        )

    def stage_reached(stage: str) -> str:
        """Map a run stage onto the farthest pipeline node reached."""

        return {
            "queued": "intake", "initializing": "intake", "investigating": "execute",
            "judgment": "gate", "reporting": "compose", "approval": "advise",
            "response_advisory": "advise", "publishing": "done", "published": "done",
            "advised": "done",
        }.get(stage, "")

    def current_node(run) -> str:
        mapping = {"initializing": "intake", "investigating": "plan", "judgment": "gate",
                   "reporting": "compose", "approval": "approve", "response_advisory": "advise",
                   "publishing": "done", "published": "done", "queued": "intake"}
        return mapping.get(run.stage, "")

    return app
