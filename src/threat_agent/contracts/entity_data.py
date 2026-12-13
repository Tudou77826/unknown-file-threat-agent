"""Entity-oriented views over the shared investigation data layer."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from ..shared import StrictModel


EntityType = Literal[
    "host", "file", "process", "user", "network_endpoint", "package", "service", "business_asset", "network_function", "ip_address", "network_interface", "security_control", "resource_pool", "network_zone", "subnet", "workload", "network_device", "storage", "network_element",
]


class SearchEntitiesInput(StrictModel):
    text: str = Field(default="", description="实体名称、来源标识或属性中的关键词；省略时查询全部实体")
    entity_type: EntityType | None = Field(default=None, description="实体类型；省略时查询全部类型")
    limit: int = Field(default=50, ge=1, le=200, description="每页返回的实体数量")
    cursor: str | None = Field(default=None, description="下一页游标，来自上次查询结果")


class EntitySearchHit(StrictModel):
    entity_ref: str
    entity_type: EntityType
    display_name: str
    source_system: str
    source_partition: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    observation_count: int = Field(default=0, ge=0)
    snapshot_count: int = Field(default=0, ge=0)


class EntitySearchResult(StrictModel):
    entities: list[EntitySearchHit] = Field(default_factory=list)
    next_cursor: str | None = None


class EntityObservation(StrictModel):
    activity_ref: str
    observed_at: datetime
    source_system: str
    attributes: dict[str, Any] = Field(default_factory=dict)


class EntityObservationPage(StrictModel):
    observations: list[EntityObservation] = Field(default_factory=list)
    next_cursor: str | None = None


class EntitySnapshot(StrictModel):
    """Source-supplied entity information with no invented observation time."""

    source_system: str
    source_record_id: str
    attributes: dict[str, Any] = Field(default_factory=dict)


class EntitySnapshotPage(StrictModel):
    snapshots: list[EntitySnapshot] = Field(default_factory=list)
    next_cursor: str | None = None
