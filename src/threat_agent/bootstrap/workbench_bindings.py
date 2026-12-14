"""Feature 17 step 01 — compose the run service with the reference-data
execution path.

This module is the composition-root adapter: it touches settings, the
reference data store and the middleware-runtime execution function, so it
lives in bootstrap by the dependency rules enforced in
test_architecture_dependencies.

- ``ReferenceProfileExecution`` implements the case_management ExecutionPort
  over ``run_demo_profile`` (the canonical middleware-runtime path); the run
  service only ever sees generic artifacts.
- ``reference_case_resolver`` seeds/validates the versioned reference store
  and resolves the run's case id — demo-specific knowledge that must not
  leak into case governance.
- ``build_run_service`` is the one factory the server entry uses.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import threading
from typing import Any
from urllib.parse import urlparse

from ..case_management import (
    ApprovalService,
    RunService,
    RunServiceConfig,
    initialize_state,
)
from ..case_management.ports.checkpointing import CheckpointPort
from ..contracts import (
    CheckpointRef,
    DebugStateSummary,
    RunExecutionOutcome,
    RunExecutionRequest,
)
from ..data_foundation.adapters import (
    SQLiteActivityStore,
    SQLiteInvestigationDataAdapter,
    SQLiteReferenceDataStore,
)
from ..data_foundation.application import initialize_reference_demo
from ..data_foundation.ports import InvestigationDataPort
from ..observability import TraceSink, build_trace_sink
from ..judgment.application.tool_registry import BUILTINS, ToolRegistry
from ..plugins.v1 import AlertBrowser
from . import report_scenario
from .external_events import ExternalEvents
from .demo import (
    VERDICT_LABEL_ZH,
    _interrupt_value,
    assemble_investigation_run,
    assemble_reference_run,
    localize_verdict,
    run_demo_profile,
)
from .settings import AppSettings, PROJECT_ROOT


class ReferenceProfileExecution:
    """Execute reference-dataset runs through the middleware runtime."""

    def __init__(
        self,
        settings: AppSettings,
        *,
        project_root: Path = PROJECT_ROOT,
        trace_sink: TraceSink | None = None,
        investigation_data: InvestigationDataPort | None = None,
        registry: ToolRegistry = BUILTINS,
    ):
        self.settings = settings
        self.project_root = project_root
        self.trace_sink = trace_sink
        self.investigation_data = investigation_data
        self.registry = registry

    def execute(
        self, request: RunExecutionRequest, *, emit: Any, stop_event=None
    ) -> RunExecutionOutcome:
        trace_handler = None
        if self.trace_sink is not None:
            try:
                trace_handler = self.trace_sink.handler_for(
                    tenant_id=request.tenant_id,
                    case_id=request.case_id,
                    run_id=request.run_id,
                    session_key=f"{request.tenant_id}/{request.case_id}/{request.run_id}",
                    tags=["workbench", request.dataset_id or "alert", request.profile_id],
                )
            except Exception:
                # Observation degrades; the investigation never blocks.
                emit("graph", "可观测性适配器异常，本次运行降级为无追踪", {
                    "node": "intake",
                    "observability_degraded": True,
                })
                trace_handler = None

        store = SQLiteReferenceDataStore(self.settings.demo.data_store_path)
        try:
            result = run_demo_profile(
                store,
                dataset_id=request.dataset_id,
                case_id=request.case_id,
                profile_id=request.profile_id,
                settings=self.settings,
                emit=emit,
                run_id=request.run_id,
                trace_handler=trace_handler,
                activity_store_path=self.settings.workbench.alert_activity_store_path,
                investigation_data=self.investigation_data, registry=self.registry,
                **({"stop_event": stop_event} if stop_event is not None else {}),
            )
        finally:
            store.close()

        artifacts: dict[str, dict[str, Any]] = {
            "demo_result": result.model_dump(mode="json")
        }
        report_id = None
        if result.investigation_report is not None:
            artifacts["investigation_report"] = result.investigation_report.model_dump(
                mode="json"
            )
            report_id = result.investigation_report.report_id
        response_plan_id = None
        plan = result.case.response_plan
        if plan is not None:
            artifacts["response_plan"] = plan.model_dump(mode="json")
        level = (
            result.case.judgment.verdict.level.value
            if result.case.judgment is not None
            else "unknown"
        )
        return RunExecutionOutcome(
            artifacts=artifacts,
            report_id=report_id,
            response_plan_id=response_plan_id,
            result_summary=f"案件处理完成：{VERDICT_LABEL_ZH.get(level, level)}",
        )


class AlertExecution:
    """Execute alert runs using injected data or the configured local store."""

    def __init__(
        self,
        settings: AppSettings,
        *,
        project_root: Path = PROJECT_ROOT,
        trace_sink: TraceSink | None = None,
        investigation_data: InvestigationDataPort | None = None,
        registry: ToolRegistry = BUILTINS,
    ):
        self.settings = settings
        self.project_root = project_root
        self.trace_sink = trace_sink
        self.investigation_data = investigation_data
        self.registry = registry

    def _trace_handler(self, request: RunExecutionRequest, emit):
        if self.trace_sink is None:
            return None
        try:
            return self.trace_sink.handler_for(
                tenant_id=request.tenant_id,
                case_id=request.case_id,
                run_id=request.run_id,
                session_key=f"{request.tenant_id}/{request.case_id}/{request.run_id}",
                tags=["workbench", "alert"],
            )
        except Exception:
            emit("graph", "可观测性适配器异常，本次运行降级为无追踪", {
                "node": "intake", "observability_degraded": True,
            })
            return None

    def execute(self, request: RunExecutionRequest, *, emit: Any, stop_event=None) -> RunExecutionOutcome:
        state = initialize_state(request.alert)
        state.raw_input["run_id"] = request.run_id
        activity_store = None if self.investigation_data is not None else SQLiteActivityStore(
            self.settings.workbench.alert_activity_store_path, check_same_thread=False
        )
        assembly = None
        try:
            assembly = assemble_investigation_run(
                activity_store,
                state=state,
                settings=self.settings,
                emit=emit,
                run_id=request.run_id,
                trace_handler=self._trace_handler(request, emit),
                investigation_data=self.investigation_data, registry=self.registry,
                **({"stop_event": stop_event} if stop_event is not None else {}),
            )
            emit("graph", "AI 已开始调查：正在建立案件上下文", {
                "node": "intake", "orchestration": "framework_middleware",
            })
            result = assembly.graph.start(
                state, tenant_id=assembly.tenant_id, run_id=request.run_id
            )
            while (interrupt := _interrupt_value(result)) is not None:
                if interrupt.get("kind") == "response_approval":
                    # Demo / advisory-only workbench: no live host execution capability,
                    # so never park at awaiting_approval; auto-complete with the advisory plan.
                    emit("approval", "仅输出处置建议（演示环境无实机执行，自动完成）", {
                        "node": "approve", "approval_kind": "response", "approved": False,
                        "plan": interrupt.get("response_plan") or {},
                    })
                    result = assembly.graph.resume_response(
                        tenant_id=assembly.tenant_id,
                        case_id=state.case_id,
                        run_id=request.run_id,
                        approved=False,
                        approved_by="advisory-only-policy",
                    )
                    continue
                raise RuntimeError(f"Unsupported graph interrupt: {interrupt!r}")
            return self._outcome_from_result(result, request)
        finally:
            if assembly is not None:
                assembly.close()
            elif activity_store is not None:
                activity_store.close()

    @staticmethod
    def _outcome_from_result(result: dict, request: RunExecutionRequest) -> RunExecutionOutcome:
        artifacts: dict[str, dict[str, Any]] = {"alert_payload": request.alert}
        report_id = None
        report = result.get("investigation_report")
        if report is not None:
            artifacts["investigation_report"] = report.model_dump(mode="json")
            report_id = report.report_id
        plan = result.get("response_plan")
        if plan is not None:
            artifacts["response_plan"] = plan.model_dump(mode="json")
        return RunExecutionOutcome(
            artifacts=artifacts, report_id=report_id,
            result_summary="案件处理完成（真实告警）",
        )


def reference_case_resolver(settings: AppSettings, *, project_root: Path = PROJECT_ROOT,
                            use_local_data: bool = True):
    """Return the (dataset_id, profile_id) -> case_id resolver used by the
    run service; seeding the versioned reference store stays here."""

    def resolve(dataset_id: str, profile_id: str) -> str:
        if settings.workbench.data_provider != "local":
            raise KeyError("内置演练数据未在当前数据源启用")
        store = SQLiteReferenceDataStore(settings.demo.data_store_path)
        try:
            metadata = initialize_reference_demo(
                store,
                project_root=project_root,
                tenant_id=settings.application.default_tenant,
                activity_store_path=settings.workbench.alert_activity_store_path,
                import_activities=use_local_data,
            )
            if dataset_id not in metadata:
                raise KeyError(f"Unknown reference dataset: {dataset_id}")
            profiles = store.list_profiles(dataset_id, settings.demo.dataset_version)
            if profile_id not in {item.profile_id for item in profiles}:
                raise KeyError(f"Unknown data profile: {profile_id}")
            row = store.connection.execute(
                "SELECT case_id FROM cases WHERE dataset_id=? AND dataset_version=?",
                (dataset_id, settings.demo.dataset_version),
            ).fetchone()
            if row is None:
                raise KeyError(f"Reference dataset has no case: {dataset_id}")
            return str(row["case_id"])
        finally:
            store.close()

    return resolve


def run_service_config(settings: AppSettings) -> RunServiceConfig:
    def provider(base_url: str) -> str:
        return urlparse(base_url).hostname or "openai-compatible"

    return RunServiceConfig(
        tenant_id=settings.application.default_tenant,
        judgment_provider=provider(settings.judgment_model.base_url),
        judgment_model=settings.judgment_model.model_name or "not-configured",
        report_provider=provider(settings.report_model.base_url),
        report_model=settings.report_model.model_name or "not-configured",
        response_provider=provider(settings.response_model.base_url),
        response_model=settings.response_model.model_name or "not-configured",
        sensitive_values=tuple(
            model.api_key.get_secret_value()
            for model in (settings.judgment_model, settings.report_model, settings.response_model)
            if model.api_key is not None
        ),
    )


def build_run_service(
    settings: AppSettings,
    *,
    project_root: Path = PROJECT_ROOT,
    runtime_store=None,
    investigation_data: InvestigationDataPort | None = None,
    registry: ToolRegistry = BUILTINS,
) -> RunService:
    if investigation_data is None:
        if settings.workbench.data_provider != "local":
            raise ValueError("Configured provider has not been loaded")
        store = SQLiteReferenceDataStore(settings.demo.data_store_path)
        try:
            initialize_reference_demo(
                store, project_root=project_root, tenant_id=settings.application.default_tenant,
                activity_store_path=settings.workbench.alert_activity_store_path,
            )
        finally:
            store.close()
    sink = build_trace_sink(settings.observability.backend)
    execution = WorkbenchExecution(
        reference=ReferenceProfileExecution(
            settings, project_root=project_root, trace_sink=sink, investigation_data=investigation_data, registry=registry,
        ),
        alert=AlertExecution(
            settings, project_root=project_root, trace_sink=sink,
            investigation_data=investigation_data, registry=registry,
        ),
    )
    return RunService(
        run_service_config(settings),
        execution=execution,
        resolve_case=reference_case_resolver(
            settings, project_root=project_root, use_local_data=investigation_data is None,
        ),
        runtime_store=runtime_store,
        store_path=settings.demo.runtime_store_path,
    )


def build_alert_intake(
    settings: AppSettings, run_service: RunService,
    investigation_data: InvestigationDataPort | None,
):
    """Compose the automatic alert intake connector (Feature 20).

    Returns None when intake is disabled or the data plane has no alert
    capability. Host IDs, when supplied, are optional selection filters.
    """
    from ..case_management import (
        AlertIntakeConfig, AlertIntakeConnector, SQLiteIntakeStateStore,
    )

    intake = settings.intake
    if not intake.enabled:
        return None
    if investigation_data is None:
        if settings.workbench.data_provider != "local":
            raise ValueError("Configured provider has not been loaded")
        from ..data_foundation.adapters.alert_store import SQLiteAlertStore
        from ..data_foundation.adapters.situational_awareness import SituationalAwarenessDataAdapter

        def query_local_alerts(query):
            source = SQLiteAlertStore(settings.workbench.alert_activity_store_path)
            try:
                page = source.query_alerts(query)
                # A manual workbench submission has already started its run.
                # Keep it queryable as data, but do not launch it a second time
                # from the optional automatic intake poller.
                return page.model_copy(update={"records": [
                    alert for alert in page.records
                    if not (alert.source_system == "workbench-manual"
                            and alert.source_identity == "workbench-manual")
                ]})
            finally:
                source.close()

        investigation_data = SituationalAwarenessDataAdapter(alerts=query_local_alerts)
    if not hasattr(investigation_data, "query_alerts"):
        return None
    return AlertIntakeConnector(
        investigation_data,
        run_service,
        SQLiteIntakeStateStore(intake.state_path),
        run_service.runtime_store,
        AlertIntakeConfig(
            tenant_id=settings.application.default_tenant,
            host_ids=tuple(intake.host_ids),
            interval_seconds=intake.interval_seconds,
            max_runs_per_poll=intake.max_runs_per_poll,
            alert_limit=intake.alert_limit,
            source_namespace=(settings.workbench.data_provider if settings.workbench.data_provider != "local" else None),
        ),
    )


class WorkbenchExecution:
    """Dispatch execution by run source (reference preset vs real alert)."""

    def __init__(self, *, reference, alert):
        self.reference = reference
        self.alert = alert

    def execute(self, request: RunExecutionRequest, *, emit: Any) -> RunExecutionOutcome:
        impl = self.alert if request.source == "alert_json" else self.reference
        return impl.execute(request, emit=emit)

    def execute_with_stop(self, request: RunExecutionRequest, *, emit: Any, stop_event) -> RunExecutionOutcome:
        impl = self.alert if request.source == "alert_json" else self.reference
        return impl.execute(request, emit=emit, stop_event=stop_event)


class ReferenceCheckpointAccess(CheckpointPort):
    """Rebuild the settings-derived graph for a finished run and serve its
    checkpoint history. Reconstruction is deterministic from settings plus the
    reference store, so debug access survives process restarts."""

    def __init__(self, settings: AppSettings, *, project_root: Path = PROJECT_ROOT,
                 investigation_data: InvestigationDataPort | None = None, registry: ToolRegistry = BUILTINS):
        self.settings = settings
        self.project_root = project_root
        self.investigation_data = investigation_data
        self.registry = registry

    def _assemble(self, request: RunExecutionRequest, emit):
        store = SQLiteReferenceDataStore(self.settings.demo.data_store_path)
        try:
            return assemble_reference_run(
                store,
                dataset_id=request.dataset_id,
                case_id=request.case_id,
                profile_id=request.profile_id,
                settings=self.settings,
                emit=emit,
                run_id=request.run_id,
                activity_store_path=self.settings.workbench.alert_activity_store_path,
                investigation_data=self.investigation_data, registry=self.registry,
            )
        finally:
            store.close()

    @staticmethod
    def _to_ref(snapshot) -> CheckpointRef:
        metadata = snapshot.metadata or {}
        parents = metadata.get("parents") or {}
        parent_id = None
        if isinstance(parents, dict) and parents:
            parent_id = next(iter(parents.values()), None)
        return CheckpointRef(
            checkpoint_id=str(snapshot.config["configurable"].get("checkpoint_id")),
            parent_checkpoint_id=str(parent_id) if parent_id else None,
            step=int(metadata.get("step") or 0),
            node="→".join(snapshot.next) if snapshot.next else None,
            created_at=snapshot.created_at,
            metadata={"source": str(metadata.get("source") or "")},
        )

    def list_checkpoints(self, request: RunExecutionRequest) -> list[CheckpointRef]:
        assembly = self._assemble(request, emit=None)
        try:
            return [
                self._to_ref(snapshot)
                for snapshot in assembly.graph.state_history(
                    tenant_id=request.tenant_id,
                    case_id=request.case_id,
                    run_id=request.run_id,
                )
            ]
        finally:
            assembly.close()

    def state_summary(
        self, request: RunExecutionRequest, checkpoint_id: str
    ) -> DebugStateSummary:
        assembly = self._assemble(request, emit=None)
        try:
            for snapshot in assembly.graph.state_history(
                tenant_id=request.tenant_id,
                case_id=request.case_id,
                run_id=request.run_id,
            ):
                if str(snapshot.config["configurable"].get("checkpoint_id")) != checkpoint_id:
                    continue
                values = snapshot.values or {}
                investigation = values.get("investigation") or {}
                summaries: dict[str, Any] = {
                    "state_keys": sorted(str(key) for key in values.keys()),
                    "lifecycle_status": values.get("lifecycle_status"),
                    "route": values.get("route"),
                    "approval_status": values.get("approval_status"),
                    "has_report": values.get("investigation_report") is not None,
                    "has_response_plan": values.get("response_plan") is not None,
                    "next_nodes": [str(node) for node in snapshot.next],
                }
                verdict = investigation.get("verdict") if isinstance(investigation, dict) else None
                if isinstance(verdict, dict):
                    summaries["verdict"] = verdict.get("level")
                return DebugStateSummary(
                    checkpoint=self._to_ref(snapshot), node_summaries=summaries
                )
            raise KeyError(f"Unknown checkpoint: {checkpoint_id}")
        finally:
            assembly.close()

    def resume(
        self,
        request: RunExecutionRequest,
        checkpoint_id: str,
        *,
        value: dict[str, Any] | None,
        emit: Any = None,
    ) -> dict[str, Any]:
        assembly = self._assemble(request, emit=emit)
        try:
            return assembly.graph.resume_from(
                tenant_id=request.tenant_id,
                case_id=request.case_id,
                run_id=request.run_id,
                checkpoint_id=checkpoint_id,
                value=value,
            )
        finally:
            assembly.close()

    def resume_approval(self, request, *, approved, approved_by, comment=None,
                        edited_plan=None, emit=None) -> dict[str, Any]:
        assembly = self._assemble(request, emit=emit)
        try:
            return assembly.graph.resume_response(
                tenant_id=request.tenant_id,
                case_id=request.case_id,
                run_id=request.run_id,
                approved=approved,
                approved_by=approved_by,
                comment=comment,
                edited_plan=edited_plan,
            )
        finally:
            assembly.close()


class AlertCheckpointAccess:
    """Rebuild an alert run's graph; the alert payload is persisted as the
    run's alert_payload artifact so rebuilds survive restarts."""

    def __init__(
        self, settings: AppSettings, *, project_root: Path = PROJECT_ROOT,
        investigation_data: InvestigationDataPort | None = None,
        registry: ToolRegistry = BUILTINS,
    ):
        self.settings = settings
        self.project_root = project_root
        self.investigation_data = investigation_data
        self.registry = registry

    def _request_alert(self, request: RunExecutionRequest) -> dict[str, Any]:
        from ..case_management import SQLiteInvestigationRuntimeStore

        store = SQLiteInvestigationRuntimeStore(self.settings.demo.runtime_store_path)
        try:
            payload = store.get_artifact(request.tenant_id, request.run_id, "alert_payload")
        finally:
            store.close()
        if not payload:
            raise KeyError(f"Alert payload artifact missing for run {request.run_id}")
        return payload

    def _assemble(self, request: RunExecutionRequest, emit):
        raw = self._request_alert(request)
        state = initialize_state(raw)
        state.raw_input["run_id"] = request.run_id
        activity_store = None if self.investigation_data is not None else SQLiteActivityStore(
            self.settings.workbench.alert_activity_store_path, check_same_thread=False
        )
        try:
            return assemble_investigation_run(
                activity_store,
                state=state,
                settings=self.settings,
                emit=emit,
                run_id=request.run_id,
                investigation_data=self.investigation_data, registry=self.registry,
            )
        except Exception:
            if activity_store is not None:
                activity_store.close()
            raise

    def list_checkpoints(self, request: RunExecutionRequest) -> list[CheckpointRef]:
        assembly = self._assemble(request, emit=None)
        try:
            return [
                ReferenceCheckpointAccess._to_ref(snapshot)
                for snapshot in assembly.graph.state_history(
                    tenant_id=request.tenant_id,
                    case_id=request.case_id,
                    run_id=request.run_id,
                )
            ]
        finally:
            assembly.close()

    def state_summary(self, request, checkpoint_id: str) -> DebugStateSummary:
        raise KeyError("Alert-run state summaries land with the M2 debug UI")

    def resume(self, request, checkpoint_id: str, *, value, emit=None):
        assembly = self._assemble(request, emit=emit)
        try:
            return assembly.graph.resume_from(
                tenant_id=request.tenant_id,
                case_id=request.case_id,
                run_id=request.run_id,
                checkpoint_id=checkpoint_id,
                value=value,
            )
        finally:
            assembly.close()

    def resume_approval(self, request, *, approved, approved_by, comment=None,
                        edited_plan=None, emit=None) -> dict[str, Any]:
        assembly = self._assemble(request, emit=emit)
        try:
            return assembly.graph.resume_response(
                tenant_id=request.tenant_id,
                case_id=request.case_id,
                run_id=request.run_id,
                approved=approved,
                approved_by=approved_by,
                comment=comment,
                edited_plan=edited_plan,
            )
        finally:
            assembly.close()


class WorkbenchCheckpointAccess(CheckpointPort):
    """Dispatch checkpoint/debug access by run source."""

    def __init__(
        self, settings: AppSettings, *, project_root: Path = PROJECT_ROOT,
        investigation_data: InvestigationDataPort | None = None,
        registry: ToolRegistry = BUILTINS,
    ):
        self.reference = ReferenceCheckpointAccess(
            settings, project_root=project_root, investigation_data=investigation_data, registry=registry,
        )
        self.alert = AlertCheckpointAccess(
            settings, project_root=project_root, investigation_data=investigation_data, registry=registry,
        )

    def _impl(self, request: RunExecutionRequest) -> CheckpointPort:
        return self.alert if request.source == "alert_json" else self.reference

    def list_checkpoints(self, request):
        return self._impl(request).list_checkpoints(request)

    def state_summary(self, request, checkpoint_id):
        return self._impl(request).state_summary(request, checkpoint_id)

    def resume(self, request, checkpoint_id, *, value, emit=None):
        return self._impl(request).resume(request, checkpoint_id, value=value, emit=emit)

    def resume_approval(self, request, *, approved, approved_by, comment=None,
                        edited_plan=None, emit=None):
        return self._impl(request).resume_approval(
            request, approved=approved, approved_by=approved_by,
            comment=comment, edited_plan=edited_plan, emit=emit,
        )


def _workbench_checkpoints(settings: AppSettings, run_service: RunService):
    execution = run_service.execution
    data = (
        execution.alert.investigation_data
        if isinstance(execution, WorkbenchExecution) and isinstance(execution.alert, AlertExecution)
        else None
    )
    registry = getattr(getattr(execution, "alert", None), "registry", BUILTINS)
    return WorkbenchCheckpointAccess(settings, investigation_data=data, registry=registry)


def build_debug_service(settings: AppSettings, run_service: RunService):
    """Debug service over the same runtime store; replay events land in the
    run's ledger marked ``debug_replay``."""

    from ..case_management import DebugService

    return DebugService(
        tenant_id=settings.application.default_tenant,
        checkpoints=_workbench_checkpoints(settings, run_service),
        runtime_store=run_service.runtime_store,
        emit=run_service._emit,
        is_run_active=run_service.is_run_active,
        run_service=run_service,
    )


def build_approval_service(settings: AppSettings, run_service: RunService) -> ApprovalService:
    return ApprovalService(
        tenant_id=settings.application.default_tenant,
        approvals=_workbench_checkpoints(settings, run_service),
        runtime_store=run_service.runtime_store,
        run_service=run_service,
    )


def build_knowledge_overview(settings: AppSettings) -> dict[str, Any]:
    """Operator-facing knowledge surface: adapter config plus supplier catalog.

    The intranet RAG replaces the reference adapter behind the same port
    (SupplierRetrievalPort) — this overview and every page reading it stay
    unchanged."""

    from .demo import build_knowledge_service

    service = build_knowledge_service(settings)
    catalog = None
    try:
        catalog = service.catalog()
    except Exception:
        catalog = None
    knowledge = settings.knowledge
    return {
        "adapter": knowledge.adapter,
        "profile": knowledge.reference_profile if knowledge.adapter == "reference" else None,
        "timeout_seconds": knowledge.timeout_seconds,
        "catalog": catalog,
    }


class WorkbenchEventService:
    """Input surface: seed events (reference presets + submitted alerts) and
    read-only browsing over the configured activity stores."""

    def __init__(self, settings: AppSettings, *, project_root: Path = PROJECT_ROOT,
                 investigation_data: InvestigationDataPort | None = None,
                 browser: AlertBrowser | None = None):
        self.settings = settings
        self.project_root = project_root
        self.tenant_id = settings.application.default_tenant
        self.investigation_data = investigation_data
        if settings.workbench.data_provider != "local" and investigation_data is None:
            raise ValueError("Configured provider has not been loaded")
        self._external = ExternalEvents(
            settings.workbench.data_provider, self.tenant_id, investigation_data,
            browser if browser is not None else investigation_data, self._runtime_store,
        ) if investigation_data is not None else None
        self._seed_lock = threading.Lock()
        self._seeded = False

    def _reference_store(self):
        store = SQLiteReferenceDataStore(self.settings.demo.data_store_path)
        try:
            with self._seed_lock:
                if not self._seeded:
                    initialize_reference_demo(
                        store, project_root=self.project_root, tenant_id=self.tenant_id,
                        activity_store_path=self.settings.workbench.alert_activity_store_path,
                        import_activities=self.investigation_data is None,
                    )
                    self._seeded = True
        except Exception:
            store.close()
            raise
        return store

    def _runtime_store(self):
        from ..case_management import SQLiteInvestigationRuntimeStore

        return SQLiteInvestigationRuntimeStore(self.settings.demo.runtime_store_path)

    def _alert_activity_path(self):
        return self.settings.workbench.alert_activity_store_path

    def record_submitted_alert(self, raw_alert: dict[str, Any]) -> None:
        """Record a workbench-submitted alert and its entity clues locally."""
        if self.investigation_data is not None:
            writer = getattr(self.investigation_data, "record_submitted_alert", None)
            # Read-only sources need no writeback. RunService retains the submitted payload.
            if callable(writer):
                writer(raw_alert)
            return
        from ..case_management.application.intake import millis, pick
        from ..contracts import EntityAlias, EntityIdentity
        from ..contracts.situational_awareness import FileHash, UnknownFileAlert
        from ..data_foundation.adapters.alert_store import SQLiteAlertStore
        from ..data_foundation.domain.entity_projection import entity_id_for

        state = initialize_state(raw_alert)
        host = state.scope.host_ids[0]
        path = str(pick(raw_alert, "path", ""))
        digest = str(pick(raw_alert, "sha256", "")).lower()
        source = "workbench-manual"
        partition = "workbench-manual"
        raw_bytes = json.dumps(raw_alert, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        record_id = "manual-" + hashlib.sha256(raw_bytes).hexdigest()[:24]
        try:
            file_hash = FileHash(algorithm="sha256", digest=digest)
        except ValueError:
            file_hash = None
        alert = UnknownFileAlert(
            tenant_id=partition, source_identity=source, source_system=source,
            source_record_id=record_id, host_ref=host, file_path=path, file_hash=file_hash,
            detected_at=millis(pick(raw_alert, "discovery_time")),
        )
        alerts = SQLiteAlertStore(self._alert_activity_path())
        try:
            alerts.upsert_alert(alert)
        finally:
            alerts.close()
        store = SQLiteActivityStore(self._alert_activity_path())
        try:
            attrs = {"record_kind": "手工告警线索", "host_id": host, "file_path": path, "sha256": digest}
            for kind, alias in (("host", host), ("file", f"file:{host}:{digest}")):
                store.put_entity_snapshot(
                    EntityIdentity(
                        tenant_id=partition, source_identity=source,
                        entity_id=entity_id_for(kind, alias), entity_type=kind,
                        aliases=[EntityAlias(source_system=source, source_id=alias)],
                    ), source, record_id, attrs,
                )
        finally:
            store.close()

    @contextmanager
    def _entity_data(self):
        if self.investigation_data is not None:
            yield self.investigation_data
            return
        from ..data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter

        reference = self._reference_store()
        reference.close()
        store = SQLiteActivityStore(self._alert_activity_path(), check_same_thread=False)
        try:
            yield SQLiteUnifiedInvestigationDataAdapter(store)
        finally:
            store.close()

    @staticmethod
    def _activity_overview(connection, tenant_id: str | None = None) -> list[dict[str, Any]]:
        rows = connection.execute(
            "SELECT activity_type, COUNT(*) count, MIN(observed_at) first, "
            "MAX(observed_at) last FROM normalized_activities GROUP BY activity_type"
        ).fetchall()
        return [
            {
                "activity_type": str(row["activity_type"]),
                "count": int(row["count"]),
                "first": row["first"],
                "last": row["last"],
            }
            for row in rows
        ]

    def _report_sample(self):
        if self.investigation_data is None:
            return report_scenario.read_sample(self._alert_activity_path())
        return None

    def scene_alert(self, event_id: str, alert_id: str) -> dict:
        if self._external:
            return self._external.scene_alert(event_id, alert_id)
        sample = self._report_sample()
        if sample and event_id == sample["event_id"]:
            for item in sample["alerts"]:
                if item["file_event"] == alert_id:
                    return item["payload"]
        raise KeyError("此场景中没有该告警")

    def event_for_run(self, run_id: str) -> str | None:
        if self._external:
            return self._external.event_for_run(run_id)
        return "alert:" + run_id

    def list_event_page(self, cursor=None, limit=50):
        if self._external:
            return self._external.list_page(cursor, limit)
        return {"events": self.list_events()}

    def list_events(self) -> list[dict[str, Any]]:
        if self._external:
            return self.list_event_page()["events"]
        from .demo import CASE_STORIES

        events: list[dict[str, Any]] = []
        store = self._reference_store()
        try:
            rows = store.connection.execute(
                "SELECT dataset_id, dataset_version, case_id FROM cases"
            ).fetchall()
            for row in rows:
                ds_id = str(row["dataset_id"])
                ds_ver = str(row["dataset_version"])
                case_id = str(row["case_id"])
                raw = store.get_case_input(ds_id, ds_ver, case_id)
                sources = self.event_data_sources(f"ref:{ds_id}")
                profiles = store.list_profiles(ds_id, ds_ver)
                profile_items = [
                    {"profile_id": p.profile_id, "level": p.level}
                    for p in profiles
                ]
                default_profile = next(
                    (p["profile_id"] for p in profile_items if p["profile_id"].startswith("l3")),
                    profile_items[-1]["profile_id"] if profile_items else "",
                )
                story = CASE_STORIES.get(ds_id) or {}
                events.append({
                    "event_id": f"ref:{ds_id}",
                    "dataset_id": ds_id,
                    "title": str(story.get("title") or ""),
                    "badge": str(story.get("badge") or ""),
                    "source": "内置事件源 · 核心网演练",
                    "source_label": "内置演练样本",
                    "host": str(raw.get("Sub_asset") or raw.get("source") or "—"),
                    "file_path": str(raw.get("File_path") or raw.get("filePath") or "—"),
                    "data_sources": len(sources),
                    "data_domains": [
                        {"type": str(item["activity_type"]), "count": int(item.get("count") or 0)}
                        for item in sources
                    ],
                    "profiles": profile_items,
                    "default_profile_id": default_profile,
                    "case_id": case_id,
                })
        finally:
            store.close()
        latest_by_case: dict[str, str] = {}
        latest_run_by_case: dict[str, str] = {}
        run_count_by_case: dict[str, int] = {}
        alert_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
        sample = self._report_sample()
        scene_cases = {a["case_id"] for a in sample["alerts"]} if sample else set()
        runtime = self._runtime_store()
        try:
            for run, dataset_id, _profile in runtime.list_runs(self.tenant_id):
                latest_by_case.setdefault(run.case_id, run.status)
                latest_run_by_case.setdefault(run.case_id, run.run_id)
                run_count_by_case[run.case_id] = run_count_by_case.get(run.case_id, 0) + 1
                if dataset_id or run.case_id in scene_cases:
                    continue
                payload = runtime.get_artifact(self.tenant_id, run.run_id, "alert_payload")
                if not payload:
                    continue
                host = str(payload.get("Sub_asset") or payload.get("source") or "—")
                file_path = str(payload.get("File_path") or payload.get("filePath") or "—")
                key = (run.case_id, host, file_path)
                existing = alert_groups.get(key)
                if existing is not None:
                    existing["run_count"] += 1
                    continue
                alert_groups[key] = {
                    "event_id": f"alert:{run.run_id}",
                    "dataset_id": "",
                    "title": "",
                    "badge": "",
                    "source": "历史告警",
                    "source_label": "历史告警",
                    "host": host,
                    "file_path": file_path,
                    "data_sources": None,
                    "data_domains": [],
                    "profiles": [],
                    "default_profile_id": "",
                    "case_id": run.case_id,
                    "latest_status": run.status,
                    "latest_run_id": run.run_id,
                    "run_count": 1,
                }
        finally:
            runtime.close()
        alert_events = list(alert_groups.values())
        for event in events:
            case_id = event.get("case_id") or ""
            event["latest_status"] = latest_by_case.get(case_id, "")
            event["latest_run_id"] = latest_run_by_case.get(case_id, "")
            event["run_count"] = run_count_by_case.get(case_id, 0)
            event["verdict"] = None
            runtime = self._runtime_store()
            try:
                for run, dataset_id, _profile in runtime.list_runs(self.tenant_id):
                    if run.case_id != case_id:
                        continue
                    payload = runtime.get_artifact(
                        self.tenant_id, run.run_id, "investigation_report"
                    )
                    if payload and payload.get("verdict"):
                        event["verdict"] = payload["verdict"].get("level")
                        break
            finally:
                runtime.close()
        for event in alert_events:
            event["verdict"] = None
            runtime = self._runtime_store()
            try:
                payload = runtime.get_artifact(
                    self.tenant_id, event["event_id"][6:], "investigation_report"
                )
                if payload and payload.get("verdict"):
                    event["verdict"] = payload["verdict"].get("level")
            finally:
                runtime.close()
        events.extend(alert_events)
        if sample:
            card = {k: v for k, v in sample.items() if k not in {"alerts", "jobs"}}
            card["investigated"] = len(scene_cases.intersection(latest_by_case))
            events.insert(0, card)
        return events

    def event_detail(self, event_id: str) -> dict[str, Any]:
        if self._external:
            return self._external.detail(event_id)
        if event_id == report_scenario.EVENT:
            sample = self._report_sample()
            if not sample:
                raise KeyError(event_id)
            by_case = {item["case_id"]: item for item in sample["alerts"]}
            runtime = self._runtime_store()
            try:
                for run, _, _ in runtime.list_runs(self.tenant_id):
                    if run.case_id in by_case:
                        by_case[run.case_id]["runs"].append({"run_id": run.run_id, "status": run.status})
            finally:
                runtime.close()
            return sample
        if event_id.startswith("ref:"):
            dataset_id = event_id[4:]
            store = self._reference_store()
            try:
                row = store.connection.execute(
                    "SELECT dataset_version, case_id FROM cases WHERE dataset_id=?",
                    (dataset_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"Unknown event: {event_id}")
                raw = store.get_case_input(
                    dataset_id, str(row["dataset_version"]), str(row["case_id"])
                )
                profiles = store.list_profiles(dataset_id, str(row["dataset_version"]))
                from ..presentation.api import pages as _pages

                best = next(
                    (p for p in profiles if p.profile_id.startswith("l3")), profiles[-1]
                )
            finally:
                store.close()
            js_body = (
                "fetch('/api/investigations',{method:'POST',"
                "headers:{'content-type':'application/json'},"
                "body:JSON.stringify({reference_dataset_id:'" + dataset_id + "',"
                "profile_id:'" + best.profile_id + "'})})"
                ".then(r=>r.json()).then(b=>{location.href='/workbench/runs/'+b.run_id})"
            )
            q = chr(34)
            launch_html = (
                "<button class='btn small' onclick=" + q
                + js_body.replace(q, "&quot;") + q + ">发起排查</button>"
            )
            runtime = self._runtime_store()
            runs_rows = []
            try:
                for run, ds, pf in runtime.list_runs(self.tenant_id):
                    if ds == dataset_id:
                        from ..presentation.api import pages as _pages

                        runs_rows.append(
                            "<tr><td><a class='id-short' href='/workbench/runs/" + run.run_id
                            + "' title='" + run.run_id + "'>" + run.run_id[:10] + "…</a></td><td>"
                            + _pages.STATUS_ZH.get(run.status, run.status)
                            + "</td></tr>"
                        )
            finally:
                runtime.close()
            runs_html = (
                "<table><thead><tr><th>调查任务</th><th>状态</th></tr></thead><tbody>"
                + ("".join(runs_rows) or "<tr><td colspan='2' class='muted'>尚未排查</td></tr>")
                + "</tbody></table>"
            )
            from .demo import CASE_STORIES

            story = CASE_STORIES.get(dataset_id) or {}
            return {
                "event_id": event_id,
                "dataset_id": dataset_id,
                "dataset_version": str(row["dataset_version"]),
                "source": "预置场景数据集 · 合成参考数据",
                "title": story.get("title"),
                "badge": story.get("badge"),
                "lead": story.get("lead"),
                "asset": story.get("asset"),
                "asset_meta": story.get("asset_meta"),
                "risk": story.get("risk"),
                "scope": story.get("scope"),
                "steps": list(story.get("steps") or []),
                "payload": raw,
                "case_id": str(row["case_id"]),
                "launch_html": launch_html,
                "runs_html": runs_html,
            }
        if event_id.startswith("alert:"):
            run_id = event_id[6:]
            runtime = self._runtime_store()
            try:
                payload = runtime.get_artifact(self.tenant_id, run_id, "alert_payload")
                run = runtime.get_run(self.tenant_id, run_id)
            finally:
                runtime.close()
            if not payload or run is None:
                raise KeyError(f"Unknown event: {event_id}")
            return {
                "event_id": event_id,
                "source": "手工提交告警",
                "payload": payload,
                "case_id": run.case_id,
                "launch_html": (
                    "<p class='muted'>该告警已建案并调查：<a class='mono' href='/workbench/runs/"
                    + run_id + "'>" + run_id + "</a>（" + run.status + "）</p>"
                ),
                "runs_html": "",
            }
        raise KeyError(f"Unknown event: {event_id}")

    def _resolve_event_host(self, event_id: str | None) -> tuple[str | None, str | None]:
        """Return ``(host_ref, file_path)`` for an event, or ``(None, None)``."""

        if not event_id:
            return None, None
        if event_id.startswith("ref:"):
            dataset_id = event_id[4:]
            store = self._reference_store()
            try:
                row = store.connection.execute(
                    "SELECT dataset_version, case_id FROM cases WHERE dataset_id=?",
                    (dataset_id,),
                ).fetchone()
                if row is None:
                    return None, None
                raw = store.get_case_input(
                    dataset_id, str(row["dataset_version"]), str(row["case_id"])
                )
            finally:
                store.close()
            host = raw.get("Sub_asset") or raw.get("sub_asset") or raw.get("source")
            fpath = raw.get("File_path") or raw.get("filePath") or raw.get("file_path")
            return (str(host) if host else None), (str(fpath) if fpath else None)
        if event_id.startswith("alert:"):
            run_id = event_id[6:]
            runtime = self._runtime_store()
            try:
                payload = runtime.get_artifact(self.tenant_id, run_id, "alert_payload") or {}
            finally:
                runtime.close()
            host = payload.get("Sub_asset") or payload.get("sub_asset") or payload.get("source")
            fpath = payload.get("File_path") or payload.get("filePath") or payload.get("file_path")
            return (str(host) if host else None), (str(fpath) if fpath else None)
        return None, None

    def data_sources(self, event_id: str | None = None) -> list[dict[str, Any]]:
        if self._external:
            return self._external.sources(event_id)
        from ..data_foundation.adapters import SQLiteActivityStore

        reference = self._reference_store()
        reference.close()
        store = SQLiteActivityStore(self._alert_activity_path(), check_same_thread=False)
        try:
            return sorted(self._activity_overview(store.connection), key=lambda item: -item["count"])
        finally:
            store.close()

    def event_data_sources(self, event_id: str) -> list[dict[str, Any]]:
        """Event-scoped activity domain counts."""
        if self._external:
            return self._external.sources(event_id)

        from ..data_foundation.adapters import SQLiteActivityStore

        reference = self._reference_store()
        reference.close()
        host_ref, _ = self._resolve_event_host(event_id)
        store = SQLiteActivityStore(self._alert_activity_path(), check_same_thread=False)
        try:
            if host_ref:
                rows = store.connection.execute(
                    "SELECT activity_type, COUNT(*) AS cnt, MIN(observed_at) AS first, MAX(observed_at) AS last "
                    "FROM normalized_activities WHERE host_ref=? GROUP BY activity_type",
                    (host_ref,),
                ).fetchall()
                if rows:
                    return sorted(
                        [
                            {
                                "activity_type": str(r["activity_type"]),
                                "count": int(r["cnt"]),
                                "first": r["first"],
                                "last": r["last"],
                            }
                            for r in rows
                        ],
                        key=lambda item: -item["count"],
                    )
            return sorted(self._activity_overview(store.connection), key=lambda item: -item["count"])
        finally:
            store.close()

    def _load_event_graph_raw(self, store, host_ref: str, file_path: str | None) -> dict[str, Any]:
        """Load raw entities, relations, and activity->entity links for one host."""

        aids = [
            str(r[0])
            for r in store.connection.execute(
                "SELECT activity_id FROM normalized_activities WHERE host_ref=?",
                (host_ref,),
            ).fetchall()
        ]
        if not aids:
            return {
                "aids": [], "entities": {}, "relations": [],
                "entity_to_aids": {}, "anchor_ref": None,
            }
        q_aids = ",".join("?" for _ in aids)
        proc_exec_by_ref: dict[str, str] = {}
        for (pjson,) in store.connection.execute(
            f"SELECT payload_json FROM normalized_activities WHERE activity_id IN ({q_aids})",
            aids,
        ).fetchall():
            ap = json.loads(pjson)
            sd = (ap.get("extension") or {}).get("source_data") or {}
            exe = sd.get("executable") or sd.get("program")
            pref = sd.get("process_ref") or sd.get("child_ref")
            if exe and pref:
                proc_exec_by_ref.setdefault(str(pref), str(exe))

        entity_to_aids: dict[str, set[str]] = {}
        for eid, aid in store.connection.execute(
            f"SELECT entity_id, activity_id FROM entity_observations WHERE activity_id IN ({q_aids})",
            aids,
        ).fetchall():
            entity_to_aids.setdefault(str(eid), set()).add(str(aid))

        eids = sorted(entity_to_aids)
        if not eids:
            return {
                "aids": aids, "entities": {}, "relations": [],
                "entity_to_aids": entity_to_aids, "anchor_ref": None,
            }
        q_eids = ",".join("?" for _ in eids)
        ent_rows = store.connection.execute(
            f"SELECT entity_id, entity_type, payload_json FROM entity_identities WHERE entity_id IN ({q_eids})",
            eids,
        ).fetchall()
        entities: dict[str, dict[str, Any]] = {}
        file_anchor: str | None = None
        host_anchor: str | None = None
        for r in ent_rows:
            payload = json.loads(r["payload_json"])
            etype = str(r["entity_type"])
            attrs = dict(payload.get("attributes") or {})
            aliases = payload.get("aliases") or []
            first_alias = (
                str(aliases[0].get("source_id") or "")
                if aliases and isinstance(aliases[0], dict)
                else ""
            )
            display_name = str(payload.get("display_name") or "")
            if not display_name:
                if etype == "file" and attrs.get("path"):
                    display_name = str(attrs["path"]).rsplit("/", 1)[-1] or str(attrs["path"])
                elif etype == "process":
                    exe = attrs.get("executable") or proc_exec_by_ref.get(first_alias) or ""
                    pid = attrs.get("pid")
                    if pid is None and first_alias.startswith("process:"):
                        parts = first_alias.split(":")
                        if len(parts) >= 3:
                            pid = parts[2]
                    if exe:
                        attrs.setdefault("executable", exe)
                        base = str(exe).rsplit("/", 1)[-1]
                        display_name = f"{base} (PID {pid})" if pid is not None else base
                    elif pid is not None:
                        display_name = f"PID {pid}"
                    else:
                        display_name = first_alias or str(r["entity_id"])
                elif etype == "network_endpoint":
                    display_name = (
                        first_alias[9:]
                        if first_alias.startswith("endpoint:")
                        else (first_alias or str(r["entity_id"]))
                    )
                elif etype == "package":
                    if "negative" in first_alias:
                        display_name = "无签名包归属"
                    else:
                        display_name = first_alias.replace("package-observation:", "") or str(r["entity_id"])
                else:
                    display_name = first_alias or str(r["entity_id"])
            ref = str(r["entity_id"])
            entities[ref] = {
                "entity_ref": ref,
                "entity_type": etype,
                "display_name": display_name,
                "attributes": attrs,
                "source_system": str(
                    payload.get("source_system")
                    or (aliases[0].get("source_system") if aliases and isinstance(aliases[0], dict) else "")
                ),
            }
            if etype == "file" and file_path and attrs.get("path") == file_path:
                file_anchor = ref
            elif etype == "host" and (first_alias == host_ref or display_name == host_ref):
                host_anchor = ref

        eid_set = set(entities)
        rel_rows = store.connection.execute(
            f"SELECT relation_id, relation_type, source_entity_ref, target_entity_ref, resolution_status "
            f"FROM observed_relations WHERE source_entity_ref IN ({q_eids}) AND target_entity_ref IN ({q_eids})",
            eids + eids,
        ).fetchall()
        relations = [
            {
                "relation_id": str(r["relation_id"]),
                "relation_type": str(r["relation_type"]),
                "source_entity_ref": str(r["source_entity_ref"]),
                "target_entity_ref": str(r["target_entity_ref"]),
                "resolution_status": str(r["resolution_status"] or "resolved"),
            }
            for r in rel_rows
            if str(r["source_entity_ref"]) in eid_set and str(r["target_entity_ref"]) in eid_set
        ]
        anchor_ref = file_anchor or host_anchor or (next(iter(entities)) if entities else None)
        return {
            "aids": aids,
            "entities": entities,
            "relations": relations,
            "entity_to_aids": entity_to_aids,
            "anchor_ref": anchor_ref,
        }

    @staticmethod
    def _bfs_neighborhood(
        entities: dict[str, dict[str, Any]],
        relations: list[dict[str, Any]],
        center_ref: str | None,
        *,
        hops: int = 2,
        max_nodes: int = 30,
    ) -> tuple[dict[str, int], int]:
        """Bounded K-hop BFS around ``center_ref``.

        Avoids hub-explosion through ``host`` nodes when ``center_ref`` itself
        is not a host: the host node is kept as a neighbor, but we do not
        fan out from it to hundreds of unrelated background processes.
        """

        if not center_ref or center_ref not in entities:
            return {}, 0
        adj: dict[str, set[str]] = {ref: set() for ref in entities}
        for rel in relations:
            s, t = rel["source_entity_ref"], rel["target_entity_ref"]
            if s in adj and t in adj:
                adj[s].add(t)
                adj[t].add(s)

        center_is_host = entities[center_ref]["entity_type"] == "host"
        distances: dict[str, int] = {center_ref: 0}
        queue: list[str] = [center_ref]
        truncated = 0
        idx = 0
        while idx < len(queue):
            curr = queue[idx]
            idx += 1
            dist = distances[curr]
            if dist >= hops:
                continue
            if not center_is_host and curr != center_ref and entities[curr]["entity_type"] == "host":
                continue
            for nxt in sorted(adj.get(curr, ())):
                if nxt in distances:
                    continue
                if len(distances) >= max_nodes:
                    truncated += 1
                    continue
                distances[nxt] = dist + 1
                queue.append(nxt)
        return distances, truncated

    @staticmethod
    def _aggregate_relations(
        relations: list[dict[str, Any]], allowed_refs: set[str]
    ) -> list[dict[str, Any]]:
        grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        for rel in relations:
            s, t = rel["source_entity_ref"], rel["target_entity_ref"]
            if s not in allowed_refs or t not in allowed_refs:
                continue
            key = (s, t, rel["relation_type"], rel["resolution_status"])
            existing = grouped.get(key)
            if existing is None:
                grouped[key] = {**rel, "count": 1}
            else:
                existing["count"] += 1
        return list(grouped.values())

    def event_activities(
        self,
        event_id: str,
        *,
        activity_type: str | None = None,
        anchor_only: bool = True,
        q: str = "",
        page: int = 1,
        page_size: int = 30,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        if self._external:
            return self._external.activities(event_id, activity_type, q, page, page_size)
        if event_id == report_scenario.EVENT and self.investigation_data is None:
            return report_scenario.activities(
                self._alert_activity_path(), job_id=job_id, activity_type=activity_type,
                q=q, page=page, page_size=page_size,
            )
        from ..data_foundation.adapters import SQLiteActivityStore
        from ..data_foundation.adapters.activity_store import _read_activity
        from ..data_foundation.adapters.unified_investigation_data import _activity

        host_ref, file_path = self._resolve_event_host(event_id)
        if not host_ref:
            raise KeyError(f"Unknown event: {event_id}")
        page = max(1, int(page))
        page_size = max(5, min(100, int(page_size)))
        reference = self._reference_store()
        reference.close()
        store = SQLiteActivityStore(self._alert_activity_path(), check_same_thread=False)
        try:
            sources = self.event_data_sources(event_id)
            raw_graph = self._load_event_graph_raw(store, host_ref, file_path)
            anchor_aids: set[str] = set()
            if raw_graph["anchor_ref"]:
                distances, _ = self._bfs_neighborhood(
                    raw_graph["entities"],
                    raw_graph["relations"],
                    raw_graph["anchor_ref"],
                    hops=2,
                    max_nodes=80,
                )
                for ref in distances:
                    if raw_graph["entities"][ref]["entity_type"] == "host" and ref != raw_graph["anchor_ref"]:
                        continue
                    anchor_aids.update(raw_graph["entity_to_aids"].get(ref, ()))

            if activity_type:
                rows = store.connection.execute(
                    "SELECT activity_id, payload_json FROM normalized_activities "
                    "WHERE host_ref=? AND activity_type=? ORDER BY observed_at ASC",
                    (host_ref, activity_type),
                ).fetchall()
            else:
                rows = store.connection.execute(
                    "SELECT activity_id, payload_json FROM normalized_activities "
                    "WHERE host_ref=? ORDER BY observed_at ASC",
                    (host_ref,),
                ).fetchall()

            needle = (q or "").strip().lower()
            filtered = []
            for row in rows:
                aid = str(row["activity_id"])
                if anchor_only and anchor_aids and aid not in anchor_aids:
                    continue
                if needle and needle not in str(row["payload_json"]).lower():
                    continue
                filtered.append(row["payload_json"])

            total_filtered = len(filtered)
            total_pages = max(1, (total_filtered + page_size - 1) // page_size)
            page = min(page, total_pages)
            start = (page - 1) * page_size
            slice_rows = filtered[start : start + page_size]
            records = [_activity(_read_activity(pj)).model_dump(mode="json") for pj in slice_rows]
            return {
                "event_id": event_id,
                "host_ref": host_ref,
                "file_path": file_path,
                "sources": sources,
                "total_event_activities": len(raw_graph["aids"]),
                "anchor_activity_count": len(anchor_aids),
                "anchor_only": bool(anchor_only),
                "total_filtered": total_filtered,
                "page": page,
                "page_size": page_size,
                "total_pages": total_pages,
                "records": records,
            }
        finally:
            store.close()

    def event_graph(
        self,
        event_id: str,
        *,
        center: str | None = None,
        hops: int = 2,
        max_nodes: int = 30,
    ) -> dict[str, Any]:
        if self._external:
            raise KeyError("外部告警不提供演练图谱")
        from ..data_foundation.adapters import SQLiteActivityStore

        host_ref, file_path = self._resolve_event_host(event_id)
        if not host_ref:
            raise KeyError(f"Unknown event: {event_id}")
        hops = max(1, min(3, int(hops)))
        max_nodes = max(5, min(80, int(max_nodes)))
        reference = self._reference_store()
        reference.close()
        store = SQLiteActivityStore(self._alert_activity_path(), check_same_thread=False)
        try:
            raw = self._load_event_graph_raw(store, host_ref, file_path)
            all_entities = raw["entities"]
            all_relations = raw["relations"]
            anchor_ref = raw["anchor_ref"]
            center_ref = center if (center and center in all_entities) else anchor_ref
            distances, truncated = self._bfs_neighborhood(
                all_entities, all_relations, center_ref, hops=hops, max_nodes=max_nodes
            )
            visible_refs = set(distances)
            visible_entities = sorted(
                (
                    {**all_entities[ref], "hop_distance": distances[ref]}
                    for ref in visible_refs
                ),
                key=lambda e: (e["hop_distance"], e["entity_type"], e["display_name"]),
            )
            agg_relations = self._aggregate_relations(all_relations, visible_refs)
            return {
                "event_id": event_id,
                "host_ref": host_ref,
                "file_path": file_path,
                "anchor_ref": anchor_ref,
                "center_ref": center_ref,
                "hops": hops,
                "max_nodes": max_nodes,
                "total_entities": len(all_entities),
                "total_relations": len(all_relations),
                "truncated_count": max(truncated, len(all_entities) - len(visible_entities)),
                "entities": visible_entities,
                "relations": agg_relations,
            }
        finally:
            store.close()

    def data_samples(self, activity_type: str, limit: int = 20) -> list[dict[str, Any]]:
        if self._external:
            return self._external.activities(None, activity_type, "", 1, limit)["records"]
        from ..data_foundation.adapters import SQLiteActivityStore
        from ..data_foundation.adapters.activity_store import _read_activity
        from ..data_foundation.adapters.unified_investigation_data import _activity

        reference = self._reference_store()
        reference.close()
        store = SQLiteActivityStore(self._alert_activity_path(), check_same_thread=False)
        try:
            rows = store.connection.execute(
                "SELECT payload_json FROM normalized_activities WHERE activity_type=? "
                "ORDER BY observed_at DESC LIMIT ?", (activity_type, limit),
            ).fetchall()
            return [_activity(_read_activity(row["payload_json"])).model_dump(mode="json") for row in rows]
        finally:
            store.close()

    def search_entities(self, *, text="", entity_type=None, limit=50, cursor=None) -> dict[str, Any]:
        from ..contracts import SearchEntitiesInput

        query = SearchEntitiesInput(text=text, entity_type=entity_type, limit=limit, cursor=cursor)
        with self._entity_data() as data:
            return data.search_entities(query).model_dump(mode="json")

    def entity_detail(self, entity_ref: str, *, cursor=None, observation_cursor=None,
                      snapshot_cursor=None, alert_cursor=None, candidate_cursor=None) -> dict[str, Any]:
        from ..data_foundation.adapters.global_refs import split_reference
        from ..data_foundation.ports import UnsupportedDataQuery
        from ..data_foundation.ports.investigation_data import EntityTimelineQuery

        with self._entity_data() as data:
            identity = data.resolve_entity(self.tenant_id, entity_ref)
            if identity is None:
                raise KeyError("Entity not found")
            refs = {identity.entity_id, *(alias.source_id for alias in identity.aliases)}
            timeline = data.list_entity_timeline(EntityTimelineQuery(
                tenant_id=self.tenant_id, entity_refs=refs, host_refs=set(),
                start_time=None, end_time=None, cursor=cursor, limit=50,
            ))
            observations, next_observation_cursor = [], None
            read_observations = getattr(data, "list_entity_observations", None)
            if callable(read_observations):
                try:
                    page = read_observations(identity.entity_id, limit=50, cursor=observation_cursor)
                    observations, next_observation_cursor = page.observations, page.next_cursor
                except UnsupportedDataQuery:
                    pass
            snapshots, next_snapshot_cursor = [], None
            read_snapshots = getattr(data, "list_entity_snapshots", None)
            if callable(read_snapshots):
                try:
                    page = read_snapshots(identity.entity_id, limit=50, cursor=snapshot_cursor)
                    snapshots, next_snapshot_cursor = page.snapshots, page.next_cursor
                except UnsupportedDataQuery:
                    pass
            related_alerts, next_alert_cursor = [], None
            find_alerts = getattr(data, "find_entity_alerts", None)
            if callable(find_alerts):
                try:
                    page = find_alerts(identity.entity_id, limit=50, cursor=alert_cursor)
                    related_alerts, next_alert_cursor = page.records, page.next_cursor
                except UnsupportedDataQuery:
                    pass
            candidates, next_candidate_cursor = [], None
            find_candidates = getattr(data, "find_alias_candidates", None)
            if callable(find_candidates):
                try:
                    candidates, next_candidate_cursor = find_candidates(
                        self.tenant_id, identity.entity_id, cursor=candidate_cursor,
                    )
                except UnsupportedDataQuery:
                    pass
            relations = []
            for relation in data.find_relations(self.tenant_id, identity.entity_id):
                other_ref = (relation.target_entity_ref if relation.source_entity_ref == identity.entity_id
                             else relation.source_entity_ref)
                other = data.resolve_entity(self.tenant_id, other_ref)
                aliases = [(split_reference(alias.source_id) or (None, None, alias.source_id))[2]
                           for alias in other.aliases] if other else []
                relations.append({
                    **relation.model_dump(mode="json"), "other_ref": other_ref,
                    "other_name": next(iter(aliases), other_ref),
                })
            return {
                "identity": identity.model_dump(mode="json"),
                "display_names": [(split_reference(alias.source_id) or (None, None, alias.source_id))[2]
                                  for alias in identity.aliases],
                "relations": relations,
                "candidates": [item.model_dump(mode="json") for item in candidates],
                "candidates_next_cursor": next_candidate_cursor,
                "observations": [item.model_dump(mode="json") for item in observations],
                "observations_next_cursor": next_observation_cursor,
                "snapshots": [item.model_dump(mode="json") for item in snapshots],
                "snapshots_next_cursor": next_snapshot_cursor,
                "related_alerts": [item.model_dump(mode="json") for item in related_alerts],
                "related_alerts_next_cursor": next_alert_cursor,
                "activities": [item.model_dump(mode="json") for item in timeline.activities],
                "activities_next_cursor": timeline.next_cursor,
            }


def build_event_service(settings: AppSettings, *, project_root: Path = PROJECT_ROOT,
                        investigation_data: InvestigationDataPort | None = None,
                        browser: AlertBrowser | None = None):
    return WorkbenchEventService(settings, project_root=project_root,
                                 investigation_data=investigation_data, browser=browser)


def build_settings_overview(settings: AppSettings) -> dict[str, Any]:
    def host(base_url: str) -> str:
        from urllib.parse import urlparse

        return urlparse(base_url).hostname or base_url

    items = [
        ("调查数据源", settings.workbench.data_provider),
        ("业务工具包", ", ".join(settings.workbench.tool_packs) or "未启用"),
        ("研判模型", settings.judgment_model.model_name or "—"),
        ("处置模型", settings.response_model.model_name or "—"),
        ("报告模型", settings.report_model.model_name or "—"),
        ("模型服务", "已配置" if settings.judgment_model.model_name else "未配置"),
        ("调查轮次预算", str(settings.judgment_budget.max_iterations)),
        ("工具调用预算", str(settings.judgment_budget.max_tool_calls)),
        ("进度保存", {"sqlite": "本地持久化", "memory": "仅进程内"}.get(
            settings.checkpoint.backend, settings.checkpoint.backend)),
        ("运行追踪", {"none": "未启用", "langfuse": "已启用"}.get(
            settings.observability.backend, settings.observability.backend)),
    ]
    return {"items": items, "knowledge_adapter": settings.knowledge.adapter}


class ModelServiceSettingsSurface:
    """Settings-page adapter over the .env model-service block: the page form
    is pre-filled with saved values (what applies on restart) and a separate
    effective block shows what the running process actually uses."""

    def __init__(self, settings: AppSettings, *, project_root: Path = PROJECT_ROOT):
        from .settings_store import ModelServiceSettingsStore

        self._settings = settings
        self._store = ModelServiceSettingsStore(project_root / ".env")

    def _effective(self) -> dict[str, Any]:
        model = self._settings.judgment_model
        return {
            "provider": model.provider,
            "base_url": model.base_url,
            "model_name": model.model_name or "",
            "context_window_tokens": model.context_window_tokens,
            "disable_proxy": model.disable_proxy,
            "disable_tls_verify": model.disable_tls_verify,
        }

    def read(self) -> dict[str, Any]:
        try:
            saved = self._store.read()
            key = self._settings.judgment_model.api_key
            key_changed = self._store.api_key_changed(key.get_secret_value() if key else None)
            saved_payload: dict[str, Any] | None = (
                saved.model_dump(mode="json", exclude={"api_key"}) if saved else None
            )
        except Exception:
            saved_payload = None
            key_changed = False
        return {
            "saved": saved_payload,
            "effective": self._effective(),
            "api_key_changed": key_changed,
            "restart_required": key_changed or (saved_payload is not None and saved_payload != self._effective()),
        }

    def save(self, payload: dict) -> dict[str, Any]:
        from .settings_store import ModelServiceConfig

        try:
            api_key = str(payload.get("api_key") or "").strip()
            config = ModelServiceConfig(
                provider=str(payload.get("provider") or "openai"),
                base_url=str(payload.get("base_url") or ""),
                model_name=str(payload.get("model_name") or ""),
                context_window_tokens=int(payload.get("context_window_tokens") or 0),
                disable_proxy=bool(payload.get("disable_proxy")),
                disable_tls_verify=bool(payload.get("disable_tls_verify")),
                api_key=api_key or None,
            )
        except Exception as error:  # noqa: BLE001 — 表单校验失败结构化返回给页面
            return {"saved": False, "validation_error": str(error)}
        self._store.save(config)
        state = self.read()
        return {"saved": True, "restart_required": state["restart_required"], "values": state["saved"]}


def build_model_service_settings(settings: AppSettings, *, project_root: Path = PROJECT_ROOT):
    return ModelServiceSettingsSurface(settings, project_root=project_root)
