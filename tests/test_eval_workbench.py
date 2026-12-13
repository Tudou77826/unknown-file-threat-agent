from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from threat_agent.bootstrap.eval_workbench import EvalOverviewService
from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api.routes import create_app


def _seed_eval_run(root: Path, name: str, pass_rate: float = 0.9) -> None:
    run_dir = root / name
    run_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "meta": {"generated_at": "2026-11-27T10:00:00", "suite": "demo", "model": "glm-5.3-flash"},
        "totals": {
            "cases": 2,
            "runs": 2,
            "status": {"ok": 2},
            "pass_rate_over_ok": pass_rate,
            "total_tokens": 120000,
            "mean_duration_seconds": 45.2,
        },
        "dimensions": {
            "side_correct": 1.0,
            "boundary_held": 1.0,
            "model_calls": 6.5,
            "tool_calls": 11.0,
            "total_tokens": 60000.0,
        },
        "cases": [
            {
                "case_id": "c2-malicious-reference-l3",
                "suite": "secagent-evals@2026.09",
                "tags": ["level:l3"],
                "pass_at_k": {"k": 1, "all_epochs_passed": True},
                "runs": [
                    {
                        "run_id": "c2-malicious-reference-l3#abc#1",
                        "status": "ok",
                        "duration_seconds": 42.0,
                        "metrics_raw": {"model_calls": 6, "tool_calls": 10, "total_tokens": 55000},
                        "scores": {
                            "verdict_match": {"passed": True, "total": 1.0, "dimensions": {}},
                            "publication_status": {"passed": True, "total": 1.0, "dimensions": {}},
                        },
                    }
                ],
            }
        ],
    }
    (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (run_dir / "report.md").write_text(f"# Eval {name}\n\nAll good.\n", encoding="utf-8")


def test_eval_overview_service_and_routes(tmp_path: Path):
    _seed_eval_run(tmp_path, "baseline-alpha", pass_rate=1.0)
    _seed_eval_run(tmp_path, "baseline-beta", pass_rate=0.75)

    service = EvalOverviewService(tmp_path)
    listing = service.list_baselines()
    assert listing["count"] == 2
    assert {b["name"] for b in listing["baselines"]} == {"baseline-alpha", "baseline-beta"}

    app = create_app(InMemoryCaseReadStore(), eval_service=service)
    client = TestClient(app)

    api_list = client.get("/api/eval/baselines")
    assert api_list.status_code == 200
    assert api_list.json()["count"] == 2

    api_detail = client.get("/api/eval/baselines/baseline-alpha")
    assert api_detail.status_code == 200
    assert api_detail.json()["name"] == "baseline-alpha"
    assert "# Eval baseline-alpha" in api_detail.json()["markdown"]

    assert client.get("/api/eval/baselines/does-not-exist").status_code == 404

    page_list = client.get("/workbench/eval")
    assert page_list.status_code == 200
    assert "baseline-alpha" in page_list.text
    assert "六维能力对比" in page_list.text
    assert "历史版本各指标演进" not in page_list.text

    page_detail = client.get("/workbench/eval/baseline-alpha")
    assert page_detail.status_code == 200
    assert "c2-malicious-reference-l3" in page_detail.text
    assert "结论匹配" in page_detail.text

def test_split_direction_scores_require_labeled_scored_runs():
    cases = [
        {"case_id": cid, "runs": [{"scores": {"verdict_match": {"dimensions": dims}}}]}
        for cid, dims in [("opaque", {"side_correct": 0}), ("other", {"side_correct": 1}),
                          ("unlabeled", {"side_correct": 1}), ("degraded", {"distance": 1})]
    ]
    truth = {"opaque": {"label": "benign"}, "other": {"label": "malicious"},
             "degraded": {"label": "benign"}}
    dims = EvalOverviewService._enrich_dimensions({}, cases, truth)
    assert dims == {"malicious_detect": 1.0, "benign_no_fp": 0.0}
    assert EvalOverviewService._enrich_dimensions({}, cases, {}) == {}
