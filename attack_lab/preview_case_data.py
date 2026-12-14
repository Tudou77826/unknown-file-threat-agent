"""Serve a single isolated alert and its investigations on loopback."""
from __future__ import annotations

import argparse
from contextlib import closing
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "attack_lab"))

from generate_backdoor_case import CASE  # noqa: E402
from threat_agent.bootstrap.settings import AppSettings  # noqa: E402
from threat_agent.bootstrap.workbench_bindings import build_run_service  # noqa: E402
from threat_agent.case_management.application.alert_intake import map_alert_to_payload  # noqa: E402
from threat_agent.data_foundation import SQLiteActivityStore  # noqa: E402
from threat_agent.data_foundation.adapters.alert_store import SQLiteAlertStore  # noqa: E402
from threat_agent.data_foundation.adapters.situational_awareness import SituationalAwarenessDataAdapter  # noqa: E402
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter  # noqa: E402
from threat_agent.presentation import InMemoryCaseReadStore  # noqa: E402
from threat_agent.presentation.api import pages  # noqa: E402
from threat_agent.presentation.api.routes import create_app  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from fastapi.responses import HTMLResponse, PlainTextResponse  # noqa: E402


def create_preview_app(store_path: Path, run_service):
    app = create_app(InMemoryCaseReadStore(), demo_run_service=run_service, case_preview=True)
    launch_lock = threading.Lock()

    def case_alert():
        with closing(SQLiteAlertStore(store_path)) as alerts:
            records = alerts.search_alerts(limit=2).records
        if len(records) != 1:
            raise HTTPException(status_code=409, detail="案例必须包含一条未知文件事件")
        return records[0]

    @app.get("/api/case-demo")
    def case_demo():
        alert = case_alert()
        runs = run_service.list_runs()
        active = next((item.run.run_id for item in runs if run_service.is_run_active(item.run.run_id)), None)
        latest = max(runs, key=lambda item: item.run.started_at).run.run_id if runs else None
        return {
            "available": True,
            "active_run_id": active,
            "latest_run_id": latest,
            "alert": alert.model_dump(mode="json", include={"host_ref", "file_path", "file_hash", "detected_at"}),
        }

    @app.post("/api/case-demo/investigate", status_code=202)
    def investigate_case():
        with launch_lock:
            if any(run_service.is_run_active(item.run.run_id) for item in run_service.list_runs()):
                raise HTTPException(status_code=409, detail="已有调查仍在运行或退出中")
            payload, error = map_alert_to_payload(case_alert())
            if error or payload is None:
                raise HTTPException(status_code=422, detail="未知文件事件缺少调查入口信息")
            try:
                run_id = run_service.start_alert(payload)
            except RuntimeError as error:
                raise HTTPException(status_code=409, detail=str(error)) from error
            return {"run_id": run_id, "status": "queued"}

    allowed = {"/health", "/workbench", "/workbench/events", "/api/runs", "/api/case-demo"}
    unavailable = {
        "/workbench/approvals": ("审批台", "approvals"),
        "/workbench/knowledge": ("知识库", "kb"),
        "/workbench/settings": ("设置", "settings"),
        "/workbench/skills": ("调查技能", "skills"),
        "/workbench/eval": ("评测基线", "eval"),
    }

    @app.middleware("http")
    async def case_preview_only(request, call_next):
        path = request.url.path
        if request.method == "GET":
            if path in unavailable:
                return HTMLResponse(pages.render_case_preview_unavailable(*unavailable[path]))
            if path in allowed or path.startswith(("/api/runs/", "/workbench/runs/")):
                return await call_next(request)
        if request.method == "POST" and path == "/api/case-demo/investigate":
            return await call_next(request)
        return PlainTextResponse("此服务仅用于当前案例的告警与调查记录。", status_code=404)

    return app


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--store", type=Path, default=ROOT / "outputs" / "case-data" / CASE / "activities-v8.sqlite")
    cli.add_argument("--port", type=int, default=8001)
    args = cli.parse_args()
    if not args.store.is_file():
        cli.error("case database is missing; generate the case first")
    settings = AppSettings.load(cli_overrides={
        "WORKBENCH_ALERT_ACTIVITY_STORE_PATH": str(args.store),
        "DEMO_RUNTIME_STORE_PATH": str(args.store.parent / ("investigation-runtime-" + args.store.stem + ".sqlite")),
        "THREAT_AGENT_CHECKPOINT_PATH": str(args.store.parent / ("checkpoint-" + args.store.stem + ".sqlite")),
    })
    store = SQLiteActivityStore(args.store, check_same_thread=False)
    run_service = None
    try:
        def read_alerts(query):
            alerts = SQLiteAlertStore(args.store)
            try:
                return alerts.query_alerts(query)
            finally:
                alerts.close()

        data = SituationalAwarenessDataAdapter(SQLiteUnifiedInvestigationDataAdapter(store), alerts=read_alerts)
        run_service = build_run_service(settings, investigation_data=data)
        run_service.recover_orphans()
        app = create_preview_app(args.store, run_service)

        import uvicorn
        uvicorn.run(app, host="127.0.0.1", port=args.port)
    finally:
        if run_service is not None:
            run_service.close()
        store.close()


if __name__ == "__main__":
    main()
