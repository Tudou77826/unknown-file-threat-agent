"""Feature 17: debug surface over checkpoint history.

Read-only over run rows (architecture rule 5): this service never migrates
run state — it lists checkpoints, summarizes state, and replays/resumes
through the CheckpointPort, recording each debug action in the audit trail.
"""

from __future__ import annotations

import threading
from typing import Any

from ...contracts import CheckpointRef, DebugStateSummary, RunExecutionRequest
from ...contracts.run_operations import RunOperationBusy
from ..adapters.runtime_store import SQLiteInvestigationRuntimeStore
from ..ports.checkpointing import CheckpointPort
from ..ports.execution import EventSink

_DEBUG_OPERATOR = "workbench-debug"


class DebugService:
    def __init__(
        self,
        *,
        tenant_id: str,
        checkpoints: CheckpointPort,
        runtime_store: SQLiteInvestigationRuntimeStore,
        emit: EventSink | None = None,
        is_run_active=None,
        run_service=None,
    ):
        self.tenant_id = tenant_id
        self.checkpoints = checkpoints
        self.runtime_store = runtime_store
        self.emit = emit or (lambda *_args, **_kwargs: None)
        self.is_run_active = is_run_active or (lambda _run_id: False)
        self.run_service = run_service
        self._local_lock = threading.Lock()
        self._local_active: dict[str, object] = {}

    def _request(self, run_id: str) -> RunExecutionRequest:
        run = self.runtime_store.get_run(self.tenant_id, run_id)
        if run is None:
            raise KeyError(f"Unknown investigation run: {run_id}")
        metadata = self.runtime_store.get_run_metadata(self.tenant_id, run_id) or {}
        alert = self.runtime_store.get_artifact(self.tenant_id, run_id, "alert_payload")
        return RunExecutionRequest(
            tenant_id=self.tenant_id,
            case_id=run.case_id,
            run_id=run_id,
            source="alert_json" if alert and not metadata.get("dataset_id") else "reference_dataset",
            dataset_id=str(metadata.get("dataset_id") or ""),
            profile_id=str(metadata.get("profile_id") or ""),
        )

    def list_checkpoints(self, run_id: str) -> list[CheckpointRef]:
        return self.checkpoints.list_checkpoints(self._request(run_id))

    def state_summary(self, run_id: str, checkpoint_id: str) -> DebugStateSummary:
        return self.checkpoints.state_summary(self._request(run_id), checkpoint_id)

    def resume(
        self,
        run_id: str,
        checkpoint_id: str,
        *,
        value: dict[str, Any] | None = None,
        operator: str = _DEBUG_OPERATOR,
    ) -> dict[str, Any]:
        """Replay/resume one run from a checkpoint. The published artifacts and
        run row of record stay untouched; the replay only appends events
        (marked debug) and one audit record."""

        token = self._reserve(run_id)
        return self._execute_reserved(run_id, checkpoint_id, token, value, operator)

    def start_resume(self, run_id: str, checkpoint_id: str, *, value=None) -> None:
        """Reserve synchronously so duplicate HTTP requests receive a conflict."""
        token = self._reserve(run_id)

        def worker() -> None:
            try:
                self._execute_reserved(run_id, checkpoint_id, token, value, _DEBUG_OPERATOR)
            except Exception:
                # Failures release the lease; a client can inspect existing
                # run state and retry. Avoid leaking arbitrary exception text.
                pass

        try:
            threading.Thread(target=worker, name=f"debug-resume-{run_id}", daemon=True).start()
        except BaseException:
            self._release(run_id, token)
            raise

    def _reserve(self, run_id: str) -> object:
        if self.run_service is not None:
            return self.run_service.reserve_run_operation(run_id)
        with self._local_lock:
            if self.is_run_active(run_id) or run_id in self._local_active:
                raise RunOperationBusy("运行线程仍在执行或停止中，暂不能恢复检查点")
            token = object()
            self._local_active[run_id] = token
            return token

    def _release(self, run_id: str, token: object) -> None:
        if self.run_service is not None:
            self.run_service.release_run_operation(run_id, token)
            return
        with self._local_lock:
            if self._local_active.get(run_id) is token:
                del self._local_active[run_id]

    def _execute_reserved(self, run_id, checkpoint_id, token, value, operator):
        try:
            if self.run_service is not None:
                return self.run_service.execute_run_operation(
                    run_id, token,
                    lambda: self._resume_impl(run_id, checkpoint_id, token, value, operator),
                )
            return self._resume_impl(run_id, checkpoint_id, token, value, operator)
        except Exception as error:
            details = {"node": "debug", "debug_replay": True, "error_type": type(error).__name__}
            if self.run_service is not None:
                self.run_service.emit_debug(run_id, token, "error", "调试恢复失败", details)
            else:
                self.emit(run_id, "error", "调试恢复失败", details)
            raise
        finally:
            self._release(run_id, token)

    def _resume_impl(self, run_id, checkpoint_id, token, value, operator):
        request = self._request(run_id)
        def emit_debug(kind, message, details):
            if self.run_service is not None:
                self.run_service.emit_debug(run_id, token, kind, message, details)
            else:
                self.emit(run_id, kind, message, details)

        emit_debug(
            "graph",
            f"调试恢复：从 checkpoint {checkpoint_id[:12]}… 重放",
            {"node": "debug", "debug_replay": True, "checkpoint_id": checkpoint_id},
        )

        def emit(kind: str, message: str, details: dict[str, Any] | None = None) -> None:
            emit_debug(
                kind,
                message,
                {"debug_replay": True, "checkpoint_id": checkpoint_id, **(details or {})},
            )

        result = self.checkpoints.resume(request, checkpoint_id, value=value, emit=emit)
        sequence = self.runtime_store.next_audit_sequence(self.tenant_id, run_id)
        from ...contracts import AuditEvent

        run = self.runtime_store.get_run(self.tenant_id, run_id)
        self.runtime_store.append_audit_event(
            AuditEvent(
                tenant_id=self.tenant_id,
                case_id=request.case_id,
                source_identity="case-debug-service",
                run_id=run_id,
                audit_id=f"audit-{run_id}-{sequence:05d}",
                sequence=sequence,
                action="debug_resumed",
                resource_type="checkpoint",
                resource_ref=checkpoint_id,
                input_refs=[run_id],
                result_summary=(
                    f"调试恢复（{operator}）：从 checkpoint 重放，正式产物不受影响"
                ),
                correlation_id=(run.graph_thread_id if run else None) or run_id,
            )
        )
        return result
