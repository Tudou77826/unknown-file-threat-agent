from __future__ import annotations

from .tool_registry import BUILTINS
from ..domain.models import (
    DataToolRequest,
    FinishRequest,
    InvestigationAction,
    InvestigationState,
)


class PolicyError(RuntimeError):
    pass


DATA_TOOL_NAMES = frozenset(BUILTINS.names)


def validate_action(
    action: InvestigationAction,
    state: InvestigationState,
    *,
    data_tool_mode: bool = True,
    tool_names=DATA_TOOL_NAMES,
) -> None:
    if (
        state.budget.iterations_used >= state.budget.max_iterations
        and not isinstance(action, FinishRequest)
    ):
        raise PolicyError("Iteration budget exhausted")

    if isinstance(action, DataToolRequest):
        if action.tool_name not in tool_names:
            raise PolicyError(f"Unknown LLM data tool: {action.tool_name}")
        return

    if isinstance(action, FinishRequest):
        return

    raise PolicyError(f"Unsupported investigation action: {type(action).__name__}")
