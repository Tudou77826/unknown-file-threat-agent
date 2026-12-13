"""Serve a read-only graph preview of one isolated demonstration dataset."""
from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "attack_lab"))

from generate_backdoor_case import CASE  # noqa: E402
from threat_agent.bootstrap.settings import AppSettings  # noqa: E402
from threat_agent.bootstrap.workbench_bindings import WorkbenchEventService, build_run_service  # noqa: E402
from threat_agent.case_management.application.alert_intake import map_alert_to_payload  # noqa: E402
from threat_agent.data_foundation import SQLiteActivityStore  # noqa: E402
from threat_agent.data_foundation.adapters.alert_store import SQLiteAlertStore  # noqa: E402
from threat_agent.data_foundation.adapters.situational_awareness import SituationalAwarenessDataAdapter  # noqa: E402
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter  # noqa: E402
from threat_agent.presentation import InMemoryCaseReadStore  # noqa: E402
from threat_agent.presentation.api.routes import create_app  # noqa: E402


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
        service = WorkbenchEventService(settings, investigation_data=data)
        run_service = build_run_service(settings, investigation_data=data)
        run_service.recover_orphans()
        app = create_app(InMemoryCaseReadStore(), demo_run_service=run_service, event_service=service,
                         case_preview=True)
        from fastapi import HTTPException
        from fastapi.responses import HTMLResponse, PlainTextResponse
        from threat_agent.presentation.api import pages
        launch_lock = threading.Lock()

        @app.get("/api/case-demo")
        def case_demo():
            runs = run_service.list_runs()
            active = [item.run.run_id for item in runs if run_service.is_run_active(item.run.run_id)]
            latest = max(runs, key=lambda item: item.run.started_at).run.run_id if runs else None
            return {"available": True, "active_run_id": active[0] if active else None, "latest_run_id": latest}

        @app.post("/api/case-demo/investigate", status_code=202)
        def investigate_case():
            with launch_lock:
                if any(run_service.is_run_active(item.run.run_id) for item in run_service.list_runs()):
                    raise HTTPException(status_code=409, detail="已有调查仍在运行或退出中")
                alerts = SQLiteAlertStore(args.store)
                try:
                    records = alerts.search_alerts(limit=2).records
                finally:
                    alerts.close()
                if len(records) != 1:
                    raise HTTPException(status_code=409, detail="案例必须包含一条未知文件事件")
                payload, error = map_alert_to_payload(records[0])
                if error or payload is None:
                    raise HTTPException(status_code=422, detail="未知文件事件缺少调查入口信息")
                try:
                    run_id = run_service.start_alert(payload)
                except RuntimeError as error:
                    raise HTTPException(status_code=409, detail=str(error)) from error
                return {"run_id": run_id, "status": "queued"}

        @app.get("/api/case-demo/run/{run_id}")
        def case_run(run_id: str):
            from threat_agent.presentation.api.case_graph_projection import project_case_run, project_single_conditions
            investigation = run_service.get_investigation(run_id)
            if investigation is None:
                raise HTTPException(status_code=404, detail="调查记录不存在")
            projection = project_case_run(investigation, data)
            if projection["report"] is not None:
                rows = store.connection.execute("SELECT payload_json FROM normalized_activities").fetchall()
                alert_rows = store.connection.execute("SELECT payload_json FROM security_alerts").fetchall()
                projection["single_conditions"] = project_single_conditions(
                    [json.loads(row[0]) for row in rows], [json.loads(row[0]) for row in alert_rows])
            return projection

        allowed = {"/health", "/workbench", "/workbench/events", "/workbench/data", "/workbench/cases", "/workbench/audit",
                   "/api/runs", "/api/cases-view", "/api/audit", "/api/audit/export.csv",
                   "/api/data/graph", "/api/data/graph-alerts", "/api/data/entity", "/api/case-demo",
                   "/api/data/entities", "/assets/vendor/vis-network-10.1.5.min.js"}

        @app.middleware("http")
        async def graph_preview_only(request, call_next):
            run_read = request.method == "GET" and (request.url.path.startswith("/api/runs/") or request.url.path.startswith("/api/case-demo/run/") or request.url.path.startswith("/workbench/runs/"))
            launch = request.method == "POST" and request.url.path == "/api/case-demo/investigate"
            unavailable = {"/workbench/approvals": ("审批台", "approvals"),
                           "/workbench/knowledge": ("知识库", "kb"),
                           "/workbench/settings": ("设置", "settings")}
            if request.method == "GET" and request.url.path in unavailable:
                return HTMLResponse(pages.render_case_preview_unavailable(*unavailable[request.url.path]))
            if not (run_read or launch or (request.method == "GET" and request.url.path in allowed)):
                return PlainTextResponse("此服务仅用于查看当前案例的数据图谱。", status_code=404)
            return await call_next(request)

        import uvicorn
        uvicorn.run(app, host="127.0.0.1", port=args.port)
    finally:
        if run_service is not None:
            run_service.close()
        store.close()


if __name__ == "__main__":
    main()
