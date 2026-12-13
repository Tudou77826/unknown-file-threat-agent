"""Investigation run identity and evidence-reference validation."""

from __future__ import annotations

from typing import Any, Mapping

from ...contracts import (
    ActivityQueryResult,
    ActivityMetricResult,
    BoundaryDenied,
    InvestigationToolLedger,
    RawRecordResult,
    ToolRuntimeContext,
)
from ...judgment.application.boundary import BoundaryViolationError

_REFERENCE_TOOLS = {
    "get_raw_records": "activity_refs",
    "calculate_activity_metrics": "activity_refs",
}


def _deny(tool_name: str, code: str, message: str, **ids: Any) -> None:
    raise BoundaryViolationError(BoundaryDenied(
        code=code, tool_name=tool_name, message=message, **ids,
    ))


class SingleHostBoundaryPolicy:
    """Validate run identity and the provenance of evidence references."""

    def __init__(self, *, tenant_id: str, case_id: str, run_id: str):
        self.tenant_id = tenant_id
        self.case_id = case_id
        self.run_id = run_id

    # -- pre-call authorization -------------------------------------------

    def authorize_call(
        self,
        context: ToolRuntimeContext,
        ledger: InvestigationToolLedger,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> None:
        self._check_identity(context, tool_name)
        ref_field = _REFERENCE_TOOLS.get(tool_name)
        if ref_field is not None:
            requested_refs = [str(ref) for ref in (arguments.get(ref_field) or [])]
            unauthorized = sorted(set(requested_refs) - set(ledger.authorized_activity_refs))
            if unauthorized:
                _deny(
                    tool_name, "reference_not_authorized",
                    "该引用来自案件上下文，不是本次运行查询返回的活动；请先用活动查询取得活动 ID，再引用这些 ID",
                    reference_ids=unauthorized,
                )

    def _check_identity(self, context: ToolRuntimeContext, tool_name: str) -> None:
        # Identity mismatch is a wiring bug, not a model-facing boundary
        # denial: fail loudly instead of answering with a stable error code.
        if (
            context.tenant_id != self.tenant_id
            or context.case_id != self.case_id
            or context.run_id != self.run_id
        ):
            raise ValueError(
                "Tool runtime context does not match the server-side run identity "
                f"(expected tenant={self.tenant_id} case={self.case_id} run={self.run_id}, "
                f"got tenant={context.tenant_id} case={context.case_id} run={context.run_id} "
                f"for tool {tool_name})"
            )

    # -- post-execution result validation ----------------------------------

    def validate_result(
        self,
        context: ToolRuntimeContext,
        ledger: InvestigationToolLedger,
        tool_name: str,
        result: Any,
    ) -> None:
        if isinstance(result, ActivityQueryResult):
            self._check_result_identity(context, tool_name, result)
        elif isinstance(result, RawRecordResult):
            unauthorized = sorted(
                {item.activity_ref for item in result.records}
                - set(ledger.authorized_activity_refs)
            )
            if unauthorized:
                _deny(
                    tool_name, "reference_not_authorized",
                    "该引用来自案件上下文，不是本次运行查询返回的活动；请先用活动查询取得活动 ID，再引用这些 ID",
                    reference_ids=unauthorized,
                )
        elif isinstance(result, ActivityMetricResult):
            unauthorized = sorted(
                set(result.activity_refs) - set(ledger.authorized_activity_refs)
            )
            if unauthorized:
                _deny(
                    tool_name, "reference_not_authorized",
                    "指标计算引用不属于本次运行已返回的活动",
                    reference_ids=unauthorized,
                )

    @staticmethod
    def _check_result_identity(
        context: ToolRuntimeContext, tool_name: str, result: ActivityQueryResult
    ) -> None:
        if (
            result.tenant_id != context.tenant_id
            or result.case_id != context.case_id
            or result.run_id != context.run_id
        ):
            raise ValueError(
                f"Query result identity does not match the run context for tool {tool_name}"
            )
