"""Data returned by a business tool is context unless it is a typed activity query."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Literal

from pydantic import Field, JsonValue

from ..shared import StrictModel
from .data_boundary import ActivityQueryResult
from .investigation_tools import ToolRuntimeContext


class ToolObservation(StrictModel):
    summary: str = Field(min_length=1)
    values: dict[str, JsonValue] = Field(default_factory=dict)
    next_cursor: str | None = None
    evidence_status: Literal["context_only"] = "context_only"


@dataclass(frozen=True)
class ToolSpec:
    """A synchronous, read-only query. The host validates arguments before invoking it."""

    name: str
    description: str
    input_model: type[StrictModel]
    example: dict
    execute: Callable[[StrictModel, ToolRuntimeContext], ToolObservation | ActivityQueryResult]
    label: str = ""  # 页面上显示的中文名，可不填
