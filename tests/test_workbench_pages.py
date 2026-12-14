"""Feature 17 workbench page regression tests.

These pages are server-rendered strings consumed by a browser; the two bugs
that reached review (a mismatched helper signature and a broken inline JS
handler) were invisible to every existing test. This module pins the page
contracts that matter: the approval card renders both standalone and inline,
the run page includes it when the run is parked, display labels replace raw
enums, and the checkpoint controls use data attributes rather than inlined
string concatenation.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from threat_agent.contracts import (
    ApprovalRequestReadModel,
    InvestigationRun,
    InvestigationRunReadModel,
    OperationalEvent,
)
from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api import pages
from threat_agent.presentation.api.routes import create_app

TENANT = "default"


def _run(status: str = "awaiting_approval", **overrides) -> InvestigationRun:
    payload = dict(
        tenant_id=TENANT, case_id="case-1", run_id="run-1",
        source_identity="test", status=status, stage="approval",
        graph_thread_id=f"{TENANT}/case-1/run-1",
    )
    payload.update(overrides)
    return InvestigationRun(**payload)


def _event(sequence: int, kind: str, message: str, node: str = "approve") -> OperationalEvent:
    return OperationalEvent(
        tenant_id=TENANT, case_id="case-1", source_identity="test", run_id="run-1",
        event_id=f"e-{sequence}", sequence=sequence, event_type="run", stage="approval",
        node=node, details={"kind": kind, "message": message}, correlation_id="c",
    )


class _RunService:
    def __init__(self, status: str = "awaiting_approval"):
        self.status = status

    def start(self, dataset_id, profile_id):  # pragma: no cover - unused
        return "run-1"

    def list_runs(self):
        return []

    def get_investigation(self, run_id):
        if run_id != "run-1":
            return None
        return InvestigationRunReadModel(
            run=_run(self.status),
            reference_dataset_id="ds",
            profile_id="l3-attribution-and-assets",
            events=[_event(1, "round", "第 1 轮：查询了进程与命令。")],
        )

    def knowledge_stats(self):
        return {"total": 1, "by_status": {"available": 1}, "by_category": {}, "recent": []}

    def get_trajectory(self, run_id):
        from threat_agent.contracts import TrajectoryReadModel

        return TrajectoryReadModel(run_id=run_id, case_id="case-1")


class _ApprovalService:
    def list_pending(self):
        return [
            ApprovalRequestReadModel(
                run_id="run-1",
                case_id="case-1",
                plan={
                    "status": "approval_required",
                    "actions": [
                        {
                            "action_type": "isolate_host",
                            "approval_class": "security_lead",
                            "rationale": "确认外联后隔离受影响主机",
                            "expected_impact": "业务中断 5 分钟",
                        }
                    ],
                },
            )
        ]

    def decide(self, run_id, decision):  # pragma: no cover - unused
        return {}


def _client(**kwargs):
    return TestClient(create_app(InMemoryCaseReadStore(), None, **kwargs))


# --------------------------------------------------------------- approval card


def test_approval_card_renders_standalone_and_inline():
    pending = _ApprovalService().list_pending()[0]
    standalone = pages.approval_card_html(pending)
    inline = pages.approval_card_html(pending, inline=True)

    for html in (standalone, inline):
        assert "等待你的审批" in html
        assert "隔离受影响主机" in html  # action type translated
        assert "需安全负责人审批" in html  # approval class translated
        assert "批准＝按方案执行" in html  # four-state semantics documented
        assert "decideApproval('run-1','accept')" in html

    assert "class='card approval-card'" in standalone
    assert "approval-card inline" in inline and "class='card approval-card'" not in inline


def test_run_page_renders_inline_approval_when_parked():
    """Regression: the run page used to 500 here (helper signature mismatch)."""

    client = _client(
        demo_run_service=_RunService("awaiting_approval"),
        approval_service=_ApprovalService(),
    )
    response = client.get("/workbench/runs/run-1")
    assert response.status_code == 200
    assert "approval-card inline" in response.text
    assert "等待你的审批" in response.text
    # The banner must not send the operator away: the decision is inline.
    assert "下方流程中可直接决策" in response.text


def test_run_page_without_approval_service_does_not_offer_decision():
    client = _client(demo_run_service=_RunService("awaiting_approval"))
    response = client.get("/workbench/runs/run-1")
    assert response.status_code == 200
    assert "当前页面未配置审批功能" in response.text
    assert "下方流程中可直接决策" not in response.text
    assert "approval-card inline" not in response.text


def test_case_preview_navigation_uses_isolated_alerts_and_runs():
    client = _client(demo_run_service=_RunService(), event_service=object(), case_preview=True)
    events = client.get("/workbench/events")
    runs = client.get("/workbench")
    assert events.status_code == runs.status_code == 200
    assert "/api/case-demo/investigate" in events.text and "发起调查" in events.text
    assert "/workbench/events" in runs.text
    assert "/workbench/data" not in events.text + runs.text
    assert "/api/runs" in runs.text
    assert "/api/investigations" not in runs.text


def test_run_listing_reports_available_before_approval_completes():
    from types import SimpleNamespace

    class RunsWithReport(_RunService):
        def list_runs(self):
            return [SimpleNamespace(run=_run(), dataset_id="", profile_id="",
                                    model_dump=lambda **_: {"run": {"run_id": "run-1"}})]

        def get_investigation(self, run_id):
            return SimpleNamespace(events=[], investigation_report=object())

    response = _client(demo_run_service=RunsWithReport(), case_preview=True).get("/api/runs")
    assert response.status_code == 200
    assert response.json()["runs"][0]["report_available"] is True


def test_run_page_without_pending_approval_still_renders():
    client = _client(
        demo_run_service=_RunService("completed"),
        approval_service=_ApprovalService(),
    )
    response = client.get("/workbench/runs/run-1")
    assert response.status_code == 200
    assert "approval-card inline" not in response.text


def test_run_page_identifies_investigation_events_as_incomplete_preview():
    client = _client(demo_run_service=_RunService("completed"))
    body = client.get("/workbench/runs/run-1").text
    assert "当前为调查事件预览，无法还原完整对话" in body
    assert "模型输入可能只保留预览或被截断" in body
    assert "部分模型调用未保存输出正文" in body
    assert body.index("调查进展") < body.index("当前为调查事件预览")


def test_run_page_exposes_four_tabs_evidence_drawer_and_sidebar():
    client = _client(demo_run_service=_RunService("completed"))
    body = client.get("/workbench/runs/run-1").text
    assert all(f'data-run-tab="{tab}"' in body for tab in ("progress", "result", "conversation", "runtime"))
    assert all(f'id="run-pane-{tab}"' in body for tab in ("progress", "result", "conversation", "runtime"))
    assert 'id="ev-drawer"' in body
    assert 'id="sidebar-toggle"' in body
    assert 'aria-label="收起导航栏"' in body


def test_embedded_conversation_retains_partial_record_notice():
    client = _client(demo_run_service=_RunService("completed"))
    fragment = client.get("/workbench/runs/run-1/conversation?embedded=true")
    assert fragment.status_code == 200
    assert "部分记录" in fragment.text
    assert '<nav class="sidebar">' not in fragment.text
    page = client.get("/workbench/runs/run-1/conversation")
    assert '<nav class="sidebar">' in page.text


# --------------------------------------------------------------- debug controls


def test_checkpoint_controls_use_data_attributes_not_inline_concatenation():
    """Regression: inlined `onclick="showState(''+c.id+'')"` broke at runtime."""

    client = _client(demo_run_service=_RunService("completed"))
    body = client.get("/workbench/runs/run-1").text
    assert 'data-act="state"' in body or "data-act" in body
    assert "onclick=\"showState(''" not in body
    assert "c.checkpoint_id+'')" not in body


# --------------------------------------------------------------- display gate


def test_pipeline_bar_exposes_stage_order_for_live_updates():
    client = _client(demo_run_service=_RunService("completed"))
    body = client.get("/workbench/runs/run-1").text
    assert "id='pipeline'" in body
    assert "data-stage='intake'" in body
    assert "data-order=" in body


def test_event_kind_labels_are_translated():
    client = _client(demo_run_service=_RunService("completed"))
    body = client.get("/workbench/runs/run-1").text
    # Round events must read as Chinese narrative, never as the raw kind.
    assert "调查轮次" in body
    assert ">round<" not in body


def test_display_dictionaries_cover_contract_enums():
    """The translation gate must know every value the contracts can emit."""

    from typing import get_args

    from threat_agent.contracts import ReportPublicationStatus
    from threat_agent.contracts.response import ResponseAction, ResponsePlan

    for annotation, labels in (
        (ResponseAction.model_fields["approval_class"].annotation, pages.APPROVAL_CLASS_ZH),
        (ResponsePlan.model_fields["status"].annotation, pages.PLAN_STATUS_ZH),
        (ReportPublicationStatus, pages.PUBLICATION_ZH),
    ):
        values = get_args(annotation)
        assert values
        assert all(labels.get(value) for value in values)


def test_knowledge_page_consumes_enriched_stats():
    """Regression: the page read label keys that only the JSON endpoint added."""

    client = _client(
        demo_run_service=_RunService("completed"),
        knowledge_overview={
            "adapter": "reference",
            "profile": "standard",
            "catalog": {
                "supplier_id": "reference-corpus",
                "profile": "standard",
                "categories": [
                    {
                        "category": "attack_technique",
                        "items": [
                            {
                                "knowledge_id": "ke-judgment-poison-001",
                                "version": "1",
                                "title": "注入演练条目",
                                "summary": "s",
                                "restricted_to_tenant": None,
                            }
                        ],
                    }
                ],
            },
        },
    )
    body = client.get("/workbench/knowledge").text
    assert "攻击技术库" in body  # category label, not the raw key
    assert "注入演练样本" in body  # poison badge keyed off the id, not tenant
    assert "SupplierRetrievalPort" not in body
    assert "SecurityKnowledgeService" not in body


# ---------------------------------------------------------------------------
# Feature 18: the run-page knowledge panel must say WHAT was consulted and
# WHICH items came back — not just "已命中". Old events (no items in details)
# fall back to the translated message line.

from types import SimpleNamespace


def _knowledge_entry(detail, summary="知识咨询 lookup_attack_technique 完成：available"):
    return SimpleNamespace(kind="knowledge", summary=summary, detail=detail)


def test_knowledge_card_lists_hit_items():
    card = pages.knowledge_card_html(_knowledge_entry({
        "entry": "lookup_attack_technique",
        "status": "available",
        "items": [
            {"knowledge_id": "T1543.002", "version": "19.2",
             "title": "Systemd 服务（Systemd Service，T1543.002）"},
            {"knowledge_id": "T1095", "version": "19.2", "title": "非应用层协议（T1095）"},
        ],
    }))
    assert "查询攻击技术库" in card
    assert "已命中" in card and "pill ok" in card
    assert "命中 2 条" in card
    assert "T1543.002" in card and "Systemd 服务" in card
    assert "T1095" in card


def test_knowledge_card_baseline_entry_label():
    card = pages.knowledge_card_html(_knowledge_entry({
        "entry": "baseline",
        "status": "available",
        "items": [{"knowledge_id": "T1053.003", "version": "19.2", "title": "计划任务：Cron"}],
    }, summary="基线知识检索完成：available"))
    assert "基线检索（研判指引）" in card
    assert "T1053.003" in card


def test_knowledge_card_falls_back_for_legacy_events():
    card = pages.knowledge_card_html(_knowledge_entry({
        "entry": "consult_judgment_experience",
        "status": "available",
    }))
    # No items in details: the message line is shown, no fabricated entries.
    assert "查询研判经验" in card
    assert "已命中" in card
    assert "know-item" not in card


def test_knowledge_card_shows_failure_status_and_limitations():
    card = pages.knowledge_card_html(_knowledge_entry({
        "entry": "baseline",
        "status": "degraded",
        "limitations": ["[attack_technique] 知识源访问超时，未获得任何条目"],
    }, summary="基线知识检索完成：degraded"))
    assert "pill warn" in card and "降级" in card
    assert "知识源访问超时" in card
    assert "know-item" not in card


def test_knowledge_card_deduplicates_trailing_id_and_middleware_stack_renders_details():
    card = pages.knowledge_card_html(_knowledge_entry({
        "entry": "lookup_attack_technique",
        "status": "available",
        "items": [
            {"knowledge_id": "T1568", "title": "动态解析 (Dynamic Resolution) (Dynamic Resolution, T1568)"},
        ],
    }))
    assert "T1568" in card
    assert "动态解析 (Dynamic Resolution)" in card
    assert "(Dynamic Resolution, T1568)" not in card

    mw = pages.middleware_stack_html(
        ["BudgetMiddleware", "BoundaryMiddleware"],
        {"BoundaryMiddleware": 2},
    )
    assert "预算护栏" in mw and "边界校验" in mw
    assert "正常" in mw and "触发 2 次" in mw
    assert pages.STAGE_ZH["run_judgment"] == "执行调查研判"
    assert pages.STAGE_ZH["__start__"] == "流程起点"
