from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import json
import time
from pathlib import Path
from typing import Any, Callable

from ..case_management import (
    CaseGraph,
    SingleHostBoundaryPolicy,
    build_case_read_model,
    create_configured_checkpointer,
    initialize_state,
)
from ..case_management.application import evaluate_data_readiness
from ..contracts import (
    CaseReadModel,
    DemoComparisonReadModel,
    ProfileComparisonItem,
    ToolRuntimeContext,
)
from ..data_foundation.adapters import (
    SQLiteActivityStore,
    SQLiteReferenceDataStore, SituationalAwarenessDataAdapter,
)
from ..data_foundation.adapters.alert_store import SQLiteAlertStore
from ..data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from ..data_foundation.application import initialize_reference_demo, reference_activity_store_path
from ..data_foundation.ports import InvestigationDataPort
from ..judgment.application.tool_registry import BUILTINS, ToolRegistry
from ..judgment import (
    InvestigationToolGateway,
    ReportGroundingValidator,
    ReportPublisher,
    ReportRepairCoordinator,
    StructuredReportComposer,
)
from ..judgment.application.memory_store import MemoryStore
from ..judgment.application.report_assembly import AssembledReportComposer
from ..presentation import InMemoryCaseReadStore
from ..presentation.api.routes import create_app
from ..knowledge import (
    NullKnowledgeSupplier,
    ReferenceKnowledgeAdapter,
    SecurityKnowledgeService,
)
from ..knowledge.adapters.attack_corpus import AttackCorpusSupplier
from ..knowledge.adapters.routing import RoutingSupplier
from ..response_advisory import ResponseGraph, StructuredResponsePlanner
from ..response_advisory.adapters import EntityResponseContextAdapter, ReferenceResponseContextAdapter
from .settings import (
    AppSettings,
    PROJECT_ROOT,
    build_judgment_model,
    build_report_model,
    build_response_model,
    format_effective_settings,
)
from .middleware_runtime import MiddlewareJudgmentRunner


CASE_STORIES = {
    "c2-malicious-reference": {
        "badge": "预置攻击 · 生产环境",
        "title": "未知程序伪装成系统更新服务，在支付服务器上建立远控通道",
        "lead": "安全设备最初只发现 /tmp/.cache/sysupd 这个未知 ELF。完整事件显示，它通过 SSH 会话以 root 身份执行，随后外联、创建系统服务并执行远程命令。",
        "asset": "payment-api-prod-01",
        "asset_meta": "生产支付接口 · 核心资产",
        "risk": "攻击仍具备远程控制与重启后驻留能力",
        "scope": "当前证据仅覆盖 server-01，相关身份和横向影响尚未排查",
        "steps": [
            ("03:17", "进入主机", "SSH 会话启动 bash，为后续执行提供入口"),
            ("03:20", "恶意执行", "bash 以 root 身份运行 /tmp/.cache/sysupd"),
            ("03:21", "外联与驻留", "连接 203.0.113.50:443，同时写入并启用 sysupd.service"),
            ("03:24", "远程控制", "收到网络输入后拉起 /bin/sh，执行 id 与 uname -a"),
        ],
    },
    "c2-benign-reference": {
        "badge": "预置对照 · 测试环境",
        "title": "监控任务也会启动服务、执行命令并定期外联",
        "lead": "安全设备最初只发现 /opt/vendor/monitor-agent 这个未知 ELF。回放记录了服务启动、运行状态采集和网络连接，需核对这些行为的实际关联。",
        "asset": "monitoring-test-02",
        "asset_meta": "监控验证系统 · 低关键度资产",
        "risk": "需区分健康检查与远程指令执行",
        "scope": "回放范围覆盖主机进程、服务和网络活动",
        "steps": [
            ("03:20", "服务启动", "systemd 启动 vendor-monitor 守护进程"),
            ("03:20", "健康检查", "程序调用 uptime 获取主机运行状态"),
            ("03:21", "监控心跳", "重复连接监控端点"),
        ],
    },
}

def build_knowledge_service(settings: AppSettings) -> SecurityKnowledgeService:
    """按管理面配置（首期为配置项）组装知识能力服务；Agent 运行中不可改。

    adapter=attack（Feature 18）：ATT&CK 真实语料供应方接管 attack_technique
    源，其余四类继续走参考适配器（真实数据到位前的占位与演练夹具）。"""

    knowledge = settings.knowledge
    if knowledge.adapter == "attack":
        adapter = RoutingSupplier(
            routes={
                "attack_technique": AttackCorpusSupplier(
                    corpus_path=knowledge.attack_corpus_path
                )
            },
            default=ReferenceKnowledgeAdapter(profile=knowledge.reference_profile),
        )
    elif knowledge.adapter == "reference":
        adapter = ReferenceKnowledgeAdapter(profile=knowledge.reference_profile)
    else:
        adapter = NullKnowledgeSupplier()
    return SecurityKnowledgeService(adapter, timeout_seconds=knowledge.timeout_seconds)


EventSink = Callable[[str, str, dict[str, Any] | None], None]

VERDICT_LABEL_ZH = {
    "confirmed_malicious": "确认恶意",
    "likely_malicious": "高度疑似恶意",
    "suspicious": "存在可疑行为",
    "insufficient_evidence": "证据不足",
    "likely_benign": "倾向良性",
    "benign": "确认良性",
}

VERDICT_SUMMARY_ZH = {
    "confirmed_malicious": "现有证据已满足恶意行为确认门槛，并形成可追溯的攻击活动链。",
    "likely_malicious": "多项行为支持恶意假设，但仍缺少完成确认或排除反证所需的数据。",
    "suspicious": "已观察到需要继续调查的可疑行为，当前证据不足以完成定性。",
    "insufficient_evidence": "当前数据无法回答关键调查问题，系统保持证据不足结论。",
    "likely_benign": "现有证据更支持合法活动解释，但结论仍受数据覆盖限制。",
    "benign": "软件来源与批准业务行为构成完整反证，支持良性结论。",
}


def localize_verdict(judgment) -> None:
    level = judgment.verdict.level.value
    judgment.verdict.summary = VERDICT_SUMMARY_ZH.get(level, judgment.verdict.summary)


def _check_stopped(stop_event) -> None:
    from .middleware_runtime import check_run_stopped

    check_run_stopped(stop_event)


class ObservableReportComposer:
    """Emit workflow events around draft composition and rejudgment.

    Wraps the delegate so report-phase model calls report token usage and
    latency like the planning loop does — otherwise run-level token totals
    silently omit the heaviest single call."""

    def __init__(self, delegate, emit: EventSink, stop_event=None):
        self.delegate = delegate
        self.emit = emit
        self.stop_event = stop_event
        self.model_name = getattr(delegate, "model_name", "unknown")
        # publish_investigation_report routes on this attribute; the wrapper
        # stays transparent so both pipelines flow through unchanged.
        self.pipeline = getattr(delegate, "pipeline", "legacy")

    @staticmethod
    def _usage(draft) -> dict:
        meta = getattr(draft, "usage_metadata", None) or {}
        return {k: int(v) for k, v in meta.items() if isinstance(v, (int, float))}

    def compose_draft(self, state):
        _check_stopped(self.stop_event)
        self.emit("thinking", "研判模型正在综合证据并形成报告草稿", {
            "node": "compose",
            "query_count": len(state.tool_ledger.query_results),
            "activity_count": len(state.tool_ledger.authorized_activity_refs),
        })
        result = self.delegate.compose_draft(state)
        _check_stopped(self.stop_event)
        return result

    @staticmethod
    def _verdict_level(obj) -> str | None:
        direct = getattr(obj, "verdict_level", None)
        if direct is not None:
            return getattr(direct, "value", direct)
        verdict = getattr(obj, "verdict", None)
        level = getattr(verdict, "level", None)
        return getattr(level, "value", level)

    @staticmethod
    def _issue_summaries(issues) -> list[dict[str, Any]]:
        return [
            {
                "code": getattr(issue, "code", ""),
                "message": str(getattr(issue, "message", ""))[:1000],
                **(
                    {"invalid_refs": list(getattr(issue, "invalid_refs", []))}
                    if getattr(issue, "invalid_refs", None)
                    else {}
                ),
            }
            for issue in (issues or [])
        ]

    def rejudge(self, state, previous_draft, issues, *, attempt):
        _check_stopped(self.stop_event)
        prev_verdict = self._verdict_level(previous_draft)
        self.emit("gate", f"研判模型正在按授权证据白名单重新研判（第 {attempt} 次）", {
            "node": "gate",
            "action": "rejudge",
            "attempt": attempt,
            "previous_verdict": prev_verdict,
            "issue_codes": sorted({issue.code for issue in issues}),
            "issues": self._issue_summaries(issues),
        })
        result = self.delegate.rejudge(state, previous_draft, issues, attempt=attempt)
        _check_stopped(self.stop_event)
        self.emit("gate", f"重新研判完成（第 {attempt} 次）", {
            "node": "gate",
            "action": "rejudge_result",
            "attempt": attempt,
            "previous_verdict": prev_verdict,
            "new_verdict": self._verdict_level(result),
        })
        return result

    def synthesize(self, state, catalog):
        _check_stopped(self.stop_event)
        self.emit("thinking", "结案研判：综合调查结论、依据、反证与存疑（一次判断调用）", {
            "node": "compose",
            "query_count": len(state.tool_ledger.query_results),
            "activity_count": len(state.tool_ledger.authorized_activity_refs),
        })
        result = self.delegate.synthesize(state, catalog)
        _check_stopped(self.stop_event)
        return result

    def rejudge_judgment(self, state, judgment, catalog, issues, *, attempt, verdict_review=None):
        _check_stopped(self.stop_event)
        prev_verdict = self._verdict_level(judgment)
        self.emit("gate", f"结案判断单元级重判（第 {attempt} 次，仅修正问题单元）" if verdict_review is None
                  else "根据全部记录重定结论", {
            "node": "gate",
            "action": "rejudge",
            "attempt": attempt,
            "previous_verdict": prev_verdict,
            "issue_codes": sorted({issue.code for issue in issues}),
            "issues": self._issue_summaries(issues),
        })
        result = self.delegate.rejudge_judgment(
            state, judgment, catalog, issues, attempt=attempt, verdict_review=verdict_review)
        _check_stopped(self.stop_event)
        self.emit("gate", f"结案判断单元级重判完成（第 {attempt} 次）", {
            "node": "gate",
            "action": "rejudge_result",
            "attempt": attempt,
            "previous_verdict": prev_verdict,
            "new_verdict": self._verdict_level(result),
        })
        return result

    def review_verdict(self, state, draft):
        _check_stopped(self.stop_event)
        self.emit("thinking", "复核结论：查到的记录够不够下这个结论", {"node": "gate"})
        result = self.delegate.review_verdict(state, draft)
        _check_stopped(self.stop_event)
        return result

    def review_wording(self, state, draft):
        _check_stopped(self.stop_event)
        self.emit("thinking", "核对报告句子，写错的直接改正", {"node": "gate"})
        result = self.delegate.review_wording(state, draft)
        _check_stopped(self.stop_event)
        return result


class ObservableReportPublisher:
    """Emit publication events; reports become visible to observers only here."""

    def __init__(self, delegate, emit: EventSink):
        self.delegate = delegate
        self.emit = emit
        self._verdict_emitted = False

    @staticmethod
    def _cited_refs(report) -> list[str]:
        refs: set[str] = set()
        verdict = getattr(report, "verdict", None)
        if verdict is not None:
            refs.update(getattr(verdict, "supporting_refs", None) or [])
            refs.update(getattr(verdict, "contradicting_refs", None) or [])
        for field in ("key_evidence", "counter_evidence", "current_situation", "affected_scope"):
            for item in getattr(report, field, None) or []:
                refs.update(getattr(item, "supporting_refs", None) or [])
        return sorted(str(ref) for ref in refs if ref)

    def publish(self, state, draft, *, publication_status):
        report = self.delegate.publish(state, draft, publication_status=publication_status)
        level = report.verdict.level.value
        authorized_refs = sorted(str(ref) for ref in (state.tool_ledger.authorized_activity_refs or []))
        cited_refs = self._cited_refs(report)
        authorized_set = set(authorized_refs)
        uncited_count = len(authorized_set - set(cited_refs))
        self.emit("report", "正式调查报告已发布" if publication_status == "grounded" else "已发布证据不足兜底报告", {
            "node": "compose",
            "report_id": report.report_id,
            "publication_status": publication_status,
            "verdict": level,
            "rejudgments_used": state.budget.report_rejudgments_used,
            "authorized_activity_count": len(authorized_refs),
            "authorized_activity_refs": authorized_refs,
            "cited_refs": cited_refs,
            "uncited_activity_count": uncited_count,
        })
        if not self._verdict_emitted:
            self._verdict_emitted = True
            self.emit("verdict", f"研判结论：{VERDICT_LABEL_ZH.get(level, level)}", {
                "node": "gate",
                "verdict": level,
                "publication_status": publication_status,
                "summary": VERDICT_SUMMARY_ZH.get(level, report.verdict.summary),
                "supporting_refs": report.verdict.supporting_refs,
                "contradicting_refs": report.verdict.contradicting_refs,
            })
        return report


class ObservableResponsePlanner:
    def __init__(self, delegate, emit: EventSink, stop_event=None):
        self.delegate = delegate
        self.emit = emit
        self.stop_event = stop_event
        self._response_emitted = False

    def propose(self, judgment, knowledge, validation_errors, response_context=None):
        _check_stopped(self.stop_event)
        self.emit("thinking", "处置模型正在结合研判结果与资产上下文生成建议", {
            "node": "advise",
            "verdict": judgment.verdict.level.value,
            "validation_errors": validation_errors,
        })
        started = time.perf_counter()
        proposal = self.delegate.propose(
            judgment, knowledge, validation_errors, response_context
        )
        _check_stopped(self.stop_event)
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        if not self._response_emitted:
            self._response_emitted = True
            self.emit("response", f"处置模型生成 {len(proposal.actions)} 项建议", {
                "node": "advise",
                "action_types": [item.action_type for item in proposal.actions],
                "duration_ms": duration_ms,
            })
        return proposal


def _interrupt_value(result: dict[str, Any]) -> dict[str, Any] | None:
    interrupts = result.get("__interrupt__") or []
    if not interrupts:
        return None
    value = getattr(interrupts[0], "value", None)
    return value if isinstance(value, dict) else None


def _attach_trace(model, trace_handler) -> None:
    if trace_handler is not None:
        model.callbacks = [trace_handler]


class ReferenceRunAssembly:
    """Per-run wiring of the middleware runtime.

    Everything is derived from settings plus the reference store, so the debug
    access layer can rebuild an identical graph for checkpoint history and
    resume after the original execution thread is gone.
    """

    def __init__(
        self,
        *,
        graph: CaseGraph,
        state,
        tenant_id: str,
        activity_store: SQLiteActivityStore | None,
        run_id: str,
        dataset_id: str | None = None,
        dataset_version: str | None = None,
        profile=None,
        checkpointer=None,
    ):
        self.graph = graph
        self.state = state
        self.tenant_id = tenant_id
        self.activity_store = activity_store
        self.dataset_id = dataset_id
        self.dataset_version = dataset_version
        self.profile = profile
        self.run_id = run_id
        self.checkpointer = checkpointer

    def close(self) -> None:
        try:
            connection = getattr(self.checkpointer, "conn", None)
            if connection is not None:
                connection.close()
        finally:
            if self.activity_store is not None:
                self.activity_store.close()


def assemble_investigation_run(
    activity_store: SQLiteActivityStore | None = None,
    *,
    state,
    settings: AppSettings,
    emit: EventSink | None = None,
    run_id: str,
    trace_handler=None,
    response_context_port=None,
    visible_sources=None,
    investigation_data: InvestigationDataPort | None = None,
    registry: ToolRegistry = BUILTINS,
    stop_event=None,
    skills_dir: Path | None = None,
) -> ReferenceRunAssembly:
    """Settings-only assembly of the middleware runtime for one investigation
    state — shared by reference-dataset runs and real alert runs."""

    _check_stopped(stop_event)
    emit = emit or (lambda _kind, _message, _details=None: None)
    # Both alert and reference runs enter here; use the same configured limits.
    state.budget.max_iterations = settings.judgment_budget.max_iterations
    state.budget.max_tool_calls = settings.judgment_budget.max_tool_calls
    state.budget.max_report_rejudgments = settings.judgment_budget.max_report_rejudgments
    if investigation_data is None:
        if activity_store is None:
            raise ValueError("An activity store or investigation data adapter is required")
        def query_local_alerts(query):
            alert_store = SQLiteAlertStore(activity_store.path)
            try:
                return alert_store.query_alerts(query)
            finally:
                alert_store.close()

        investigation_data = SituationalAwarenessDataAdapter(
            SQLiteUnifiedInvestigationDataAdapter(activity_store, visible_sources=visible_sources),
            alerts=query_local_alerts,
        )
    elif visible_sources is not None:
        raise ValueError("Data profile visibility must be configured on the injected adapter")
    tenant_id = settings.application.default_tenant
    boundary_policy = SingleHostBoundaryPolicy(
        tenant_id=tenant_id,
        case_id=state.case_id,
        run_id=run_id,
    )
    gateway = InvestigationToolGateway(
        investigation_data,
        boundary_policy,
        event_sink=emit,
        registry=registry,
    )
    judgment_model = build_judgment_model(settings)
    summarizer_model = build_judgment_model(settings)
    report_model = build_report_model(settings)
    response_model = build_response_model(settings)
    from .middleware_runtime import LlmEventBridge

    # Report and advisory calls get their own bridges so their token usage and
    # latency land in the ledger exactly like the planning loop's.
    report_model.callbacks = [LlmEventBridge(emit, phase="judgment_report", node="compose")]
    response_model.callbacks = [LlmEventBridge(emit, phase="response_advisory", node="advise")]
    for model in (judgment_model, summarizer_model):
        _attach_trace(model, trace_handler)
    # One archive memory per run, shared by the archive middleware, the
    # recall entries and the report composer's card-based input (design §4.1).
    memory_store = MemoryStore()
    # 报告管线选择：assembled（一次判断调用+代码装配，默认）或 legacy。
    # 两者发布同一 ReportDraft 形状；REPORT_PIPELINE=legacy 即时回退。
    if settings.application.report_pipeline == "assembled":
        report_delegate: StructuredReportComposer | AssembledReportComposer = AssembledReportComposer(
            report_model, emit, tenant_id=tenant_id, memory_store=memory_store
        )
        report_prompt_version = "investigation-report/2.0-assembled"
    else:
        report_delegate = StructuredReportComposer(
            report_model, emit, tenant_id=tenant_id, memory_store=memory_store
        )
        report_prompt_version = None
    report_composer = ObservableReportComposer(report_delegate, emit, stop_event)
    response_planner = ObservableResponsePlanner(
        StructuredResponsePlanner(response_model, emit), emit, stop_event
    )
    publisher_kwargs = {"prompt_version": report_prompt_version} if report_prompt_version else {}
    report_publisher = ObservableReportPublisher(
        ReportPublisher(
            tenant_id=tenant_id,
            run_id=run_id,
            model_name=report_composer.model_name,
            **publisher_kwargs,
        ),
        emit,
    )
    judgment_stage = MiddlewareJudgmentRunner(
        model=judgment_model,
        summarizer_model=summarizer_model,
        gateway=gateway,
        boundary_policy=boundary_policy,
        context=ToolRuntimeContext(
            tenant_id=tenant_id,
            case_id=state.case_id,
            run_id=run_id,
            scope=state.scope,
        ),
        ledger=state.tool_ledger,
        case_budget=state.budget,
        report_composer=report_composer,
        report_coordinator=ReportRepairCoordinator(
            report_composer, ReportGroundingValidator(), event_sink=emit,
        ),
        report_publisher=report_publisher,
        knowledge_service=build_knowledge_service(settings),
        settings=settings,
        memory_store=memory_store,
        emit=emit,
        context_window_tokens=settings.judgment_model.context_window_tokens,
        recursion_limit=settings.graph.recursion_limit,
        stop_event=stop_event,
        skills_dir=skills_dir,
        read_alert_file=True,
    )
    response_graph = ResponseGraph(
        response_planner,
        knowledge_service=build_knowledge_service(settings),
        response_context_port=response_context_port or EntityResponseContextAdapter(investigation_data),
        max_iterations=settings.response_budget.max_iterations,
        recursion_limit=settings.graph.recursion_limit,
    )
    checkpointer = create_configured_checkpointer(
        settings.checkpoint.backend, settings.checkpoint.path, stop_event=stop_event
    )
    try:
        graph = CaseGraph(
            judgment_stage, checkpointer=checkpointer, response_graph=response_graph,
            recursion_limit=settings.graph.recursion_limit,
        )
    except Exception:
        connection = getattr(checkpointer, "conn", None)
        if connection is not None:
            connection.close()
        raise
    return ReferenceRunAssembly(
        graph=graph,
        state=state,
        tenant_id=tenant_id,
        activity_store=activity_store,
        run_id=run_id,
        checkpointer=checkpointer,
    )


def assemble_reference_run(
    store: SQLiteReferenceDataStore,
    *,
    dataset_id: str,
    dataset_version: str | None = None,
    case_id: str,
    profile_id: str,
    settings: AppSettings,
    emit: EventSink | None = None,
    run_id: str,
    trace_handler=None,
    stop_event=None,
    activity_store_path: Path | None = None,
    investigation_data: InvestigationDataPort | None = None,
    registry: ToolRegistry = BUILTINS,
) -> ReferenceRunAssembly:
    emit = emit or (lambda _kind, _message, _details=None: None)
    dataset_version = dataset_version or settings.demo.dataset_version
    profile = store.get_profile(dataset_id, dataset_version, profile_id)
    raw = store.get_case_input(dataset_id, dataset_version, case_id)
    state = initialize_state(raw)
    state.raw_input["run_id"] = run_id
    settings.require_models()
    # create_agent executes tool calls on worker threads; the activity store
    # must accept sequential cross-thread use (same posture as the test
    # harness and the runtime store).
    activity_store = (
        SQLiteActivityStore(
            activity_store_path or reference_activity_store_path(store.path, dataset_id), check_same_thread=False
        )
        if investigation_data is None else None
    )
    try:
        assembly = assemble_investigation_run(
            activity_store,
            state=state,
            settings=settings,
            emit=emit,
            run_id=run_id,
            trace_handler=trace_handler,
            stop_event=stop_event,
            response_context_port=(ReferenceResponseContextAdapter(
                store, dataset_id=dataset_id, dataset_version=dataset_version, profile=profile,
            ) if activity_store_path is None and investigation_data is None else None),
            visible_sources=None if activity_store_path is not None or investigation_data is not None else set(profile.visible_sources),
            investigation_data=investigation_data, registry=registry,
        )
    except Exception:
        if activity_store is not None:
            activity_store.close()
        raise
    assembly.dataset_id = dataset_id
    assembly.dataset_version = dataset_version
    assembly.profile = profile
    return assembly


def run_demo_profile(
    store: SQLiteReferenceDataStore,
    *,
    dataset_id: str,
    dataset_version: str | None = None,
    case_id: str | None = None,
    profile_id: str,
    settings: AppSettings,
    emit: EventSink | None = None,
    run_id: str | None = None,
    trace_handler=None,
    stop_event=None,
    activity_store_path: Path | None = None,
    investigation_data: InvestigationDataPort | None = None,
    registry: ToolRegistry = BUILTINS,
) -> ProfileComparisonItem:
    emit = emit or (lambda _kind, _message, _details=None: None)
    dataset_version = dataset_version or settings.demo.dataset_version
    if case_id is None:
        row = store.connection.execute(
            "SELECT case_id FROM cases WHERE dataset_id=? AND dataset_version=?",
            (dataset_id, dataset_version),
        ).fetchone()
        if row is None:
            raise KeyError(f"Reference dataset has no case: {dataset_id}/{dataset_version}")
        case_id = str(row["case_id"])
    effective_run_id = run_id or f"demo-{dataset_id}-trace"
    assembly = assemble_reference_run(
        store,
        dataset_id=dataset_id,
        dataset_version=dataset_version,
        case_id=case_id,
        profile_id=profile_id,
        settings=settings,
        emit=emit,
        run_id=effective_run_id,
        trace_handler=trace_handler,
        stop_event=stop_event,
        activity_store_path=activity_store_path,
        investigation_data=investigation_data, registry=registry,
    )
    try:
        state = assembly.state
        tenant_id = assembly.tenant_id
        graph = assembly.graph
        profile = assembly.profile
        emit("graph", "AI 已开始调查：正在建立案件上下文", {
            "node": "intake",
            "profile": profile.profile_id,
            "planner_mode": "llm",
            "orchestration": "framework_middleware",
        })
        result = graph.start(state, tenant_id=tenant_id, run_id=effective_run_id)
        while (request := _interrupt_value(result)) is not None:
            if request.get("kind") == "response_approval":
                emit("approval", "演示策略不批准执行高影响处置", {
                    "node": "approve",
                    "approval_kind": "response", "approved": False,
                    "request_ref": request.get("case_id"),
                })
                result = graph.resume_response(
                    tenant_id=tenant_id, case_id=state.case_id, run_id=effective_run_id,
                    approved=False, approved_by="reference-demo-policy",
                )
            else:
                raise RuntimeError(f"Unsupported graph interrupt: {request!r}")
        completed = type(state).model_validate(result["investigation"])
        read_model = build_case_read_model(
            completed,
            tenant_id=tenant_id,
            lifecycle_status=str(result["lifecycle_status"]),
            judgment=result.get("judgment_result"),
            response_plan=result.get("response_plan"),
            approval_status=result.get("approval_status"),
        )
        if read_model.judgment is not None:
            localize_verdict(read_model.judgment)
        readiness = evaluate_data_readiness(
            profile, case_id=case_id, tenant_id=tenant_id, run_id=effective_run_id
        )
        level = read_model.judgment.verdict.level.value
        emit("result", f"案件处理完成：{VERDICT_LABEL_ZH.get(level, level)}", {
            "node": "done",
            "summary": read_model.judgment.verdict.summary,
            "answerable_questions": len(readiness.answerable_questions),
        })
        return ProfileComparisonItem(
            profile_id=profile.profile_id,
            level=profile.level,
            readiness=readiness,
            case=read_model,
            investigation_report=result.get("investigation_report"),
        )
    finally:
        assembly.close()


def run_demo_comparison(
    *,
    store: SQLiteReferenceDataStore,
    dataset_id: str,
    settings: AppSettings,
) -> DemoComparisonReadModel:
    metadata = store.get_dataset(dataset_id, settings.demo.dataset_version)
    if metadata.random_seed != settings.demo.random_seed:
        raise RuntimeError(
            f"Reference dataset seed mismatch: expected {settings.demo.random_seed}, "
            f"got {metadata.random_seed}"
        )
    row = store.connection.execute(
        "SELECT case_id FROM cases WHERE dataset_id=? AND dataset_version=?",
        (dataset_id, metadata.dataset_version),
    ).fetchone()
    if row is None:
        raise RuntimeError(f"Reference dataset has no case: {dataset_id}")
    data_profiles = store.list_profiles(dataset_id, metadata.dataset_version)
    if [profile.level for profile in data_profiles] != ["l0", "l1", "l2", "l3"]:
        raise RuntimeError(f"Reference dataset must define exactly one L0-L3 profile: {dataset_id}")
    if settings.demo.data_profile not in {profile.profile_id for profile in data_profiles}:
        raise RuntimeError(
            f"Configured demo profile is not present in {dataset_id}: {settings.demo.data_profile}"
        )
    # Readiness is derived purely from each profile's visible sources; no
    # investigation is run here. AI investigation is triggered on demand.
    profiles = [
        ProfileComparisonItem(
            profile_id=profile.profile_id,
            level=profile.level,
            readiness=evaluate_data_readiness(
                profile,
                case_id=row["case_id"],
                tenant_id=settings.application.default_tenant,
                run_id=f"demo-{dataset_id}-{profile.level}",
            ),
            case=CaseReadModel(
                tenant_id=settings.application.default_tenant,
                case_id=row["case_id"],
                source_identity="demo-readiness",
                lifecycle_status="not_investigated",
            ),
        )
        for profile in data_profiles
    ]
    return DemoComparisonReadModel(
        dataset_id=dataset_id,
        dataset_version=metadata.dataset_version,
        reference_data_notice=(
            "本页面使用版本化合成参考数据，仅用于展示数据能力对研判质量的影响，"
            "不代表生产环境检出率或模型效果。"
        ),
        fixed_conditions={
            "case_id": row["case_id"],
            "content_digest": metadata.content_digest,
            "random_seed": metadata.random_seed,
            "default_focus_profile": settings.demo.data_profile,
            "judgment_planner": "framework-middleware",
            "response_planner": "structured",
            "rag_adapter": settings.knowledge.adapter,
        },
        profiles=profiles,
    )


def build_all_comparisons(settings: AppSettings) -> dict[str, DemoComparisonReadModel]:
    store = SQLiteReferenceDataStore(settings.demo.data_store_path)
    try:
        metadata = initialize_reference_demo(
            store,
            project_root=PROJECT_ROOT,
            tenant_id=settings.application.default_tenant,
            import_activities=False,
        )
        return {
            dataset_id: run_demo_comparison(store=store, dataset_id=dataset_id, settings=settings)
            for dataset_id in metadata
        }
    finally:
        store.close()


@contextmanager
def workbench_application(settings: AppSettings):
    """Use one provider for admission, data browsing, execution and checkpoint recovery."""
    with ExitStack() as stack:
        from .eval_workbench import EvalOverviewService
        from .knowledge_advice import build_knowledge_advice_service
        from .skill_tools import build_skills_overview
        from .trajectory_review import build_trajectory_review_service
        from .workbench_bindings import (
            build_alert_intake,
            build_approval_service,
            build_debug_service,
            build_event_service,
            build_settings_overview,
            build_knowledge_overview,
            build_model_service_settings,
            build_run_service,
        )

        from .plugins import installed_plugins

        provider, registry = stack.enter_context(installed_plugins(settings))
        data = provider.data if provider else None
        run_service = build_run_service(
            settings, project_root=PROJECT_ROOT, investigation_data=data, registry=registry,
        )
        stack.callback(run_service.close, wait=provider is not None)
        alert_intake = build_alert_intake(settings, run_service, data)
        if alert_intake is not None:
            stack.callback(alert_intake.close)
        reviews = build_trajectory_review_service(
            settings, run_service, project_root=PROJECT_ROOT, investigation_data=data)
        advice = build_knowledge_advice_service(settings, reviews, project_root=PROJECT_ROOT)

        def after_run(run_id: str) -> None:
            try:
                reviews.compare(run_id)
            finally:
                # 对照失败也能看出知识缺口，只是看不到漏查的记录
                advice.after_run(run_id)

        run_service.on_finished(after_run)
        app = create_app(
            InMemoryCaseReadStore(),
            None,
            run_service,
            build_approval_service(settings, run_service),
            build_debug_service(settings, run_service)
            if settings.workbench.debug_enabled
            else None,
            build_knowledge_overview(settings),
            build_event_service(settings, investigation_data=data,
                                browser=provider.browser if provider else None),
            build_settings_overview(settings),
            build_model_service_settings(settings, project_root=PROJECT_ROOT),
            alert_intake=alert_intake,
            skills_overview=build_skills_overview(PROJECT_ROOT / "investigation_skills"),
            eval_service=EvalOverviewService(PROJECT_ROOT / "outputs" / "eval"),
            review_service=reviews,
            advice_service=advice,
        )
        if alert_intake is not None:
            from ..case_management import AlertIntakePoller

            poller = AlertIntakePoller(alert_intake, settings.intake.interval_seconds)
            poller.start()
            stack.callback(poller.stop, wait=provider is not None)
        yield app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the controlled data-quality comparison demo")
    parser.add_argument("--database", help="Reference SQLite database path")
    parser.add_argument("--output", help="Write all comparison read models to this JSON file")
    parser.add_argument("--serve", action="store_true", help="Serve the investigation workbench")
    parser.add_argument("--check-provider", action="store_true", help="Check external reads without starting a run")
    args = parser.parse_args()
    settings = AppSettings.load(cli_overrides={"DEMO_DATA_STORE_PATH": args.database})
    if args.check_provider:
        from .plugins import check_provider

        if args.serve or args.output:
            parser.error("--check-provider is a standalone read-only check")
        try:
            print(check_provider(settings), flush=True)
        except (TypeError, ValueError, RuntimeError) as error:
            parser.error(str(error))
        return
    print(format_effective_settings(settings), flush=True)
    if settings.workbench.data_provider != "local" and (not args.serve or args.output):
        parser.error("External providers require --serve and do not generate demo comparisons")
    comparisons = build_all_comparisons(settings) if not args.serve or args.output else {}
    output = Path(args.output).resolve() if args.output else None
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(
                {key: value.model_dump(mode="json") for key, value in comparisons.items()},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
    if args.serve:
        import uvicorn

        with workbench_application(settings) as app:
            uvicorn.run(app, host=settings.presentation.host, port=settings.presentation.port)
    else:
        summary = {
            key: [
                {
                    "profile": item.profile_id,
                    "answerable_questions": len(item.readiness.answerable_questions),
                    "verdict": item.case.judgment.verdict.level.value if item.case.judgment else None,
                }
                for item in comparison.profiles
            ]
            for key, comparison in comparisons.items()
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
