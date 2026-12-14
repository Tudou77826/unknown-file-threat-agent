"""Stable import surface for provider packages. No server implementation imports."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Protocol, runtime_checkable

from pydantic import Field

from ..contracts import (
    ActivityQueryResult, EntityAlias, EntityIdentity, EntitySearchResult, FileActivity,
    FileActivityQuery, FileHash, NormalizedActivity, ObservedRelation, Scope,
    SearchEntitiesInput, ToolRuntimeContext,
)
from ..contracts.entity_data import (
    EntityObservation, EntityObservationPage, EntitySearchHit, EntitySnapshot, EntitySnapshotPage,
)
from ..contracts.extension_tools import ToolObservation, ToolSpec
from ..contracts.situational_awareness import AlertQuery, QueryPage, UnknownFileAlert
from ..contracts.activity import (
    AssetActivity, AuthenticationActivity, ExtensionActivity, NetworkActivity,
    PackageActivity, ProcessActivity, ServiceActivity, SocketActivity,
)
from ..contracts.activity_query import (
    AssetActivityQuery, AuthenticationActivityQuery, ExtensionActivityQuery, NetworkActivityQuery,
    PackageActivityQuery, ProcessActivityQuery, ServiceActivityQuery, SocketActivityQuery,
)
from ..data_foundation.adapters.activity_result import build_activity_result
from ..data_foundation.adapters.situational_awareness import SituationalAwarenessDataAdapter
from ..data_foundation.ports.evidence_query import DataAccessError, DataQueryFailed, UnsupportedDataQuery
from ..data_foundation.ports.investigation_data import (
    ActivityRawRecord, EntityTimelinePage, EntityTimelineQuery, InvestigationDataPort,
)
from ..shared import StrictModel

API_VERSION = 1


@dataclass(frozen=True)
class PluginContext:
    tenant_id: str
    config_path: Path | None


@dataclass(frozen=True)
class AlertKey:
    """Source partition and record key. The provider still checks caller visibility."""

    tenant_id: str
    source_system: str
    source_record_id: str


class ActivitySummary(StrictModel):
    activity_type: str = Field(min_length=1)
    count: int = Field(ge=0)
    first: datetime | None = None
    last: datetime | None = None


@dataclass(frozen=True)
class ActivityRequest:
    tenant_id: str
    alert: UnknownFileAlert | None
    activity_type: str | None
    text: str
    page: int
    page_size: int


class ActivityPage(StrictModel):
    records: list[NormalizedActivity]
    total: int = Field(ge=0)


@runtime_checkable
class ProviderData(InvestigationDataPort, Protocol):
    def query_alerts(self, query: AlertQuery) -> QueryPage[UnknownFileAlert]: ...


@runtime_checkable
class AlertBrowser(Protocol):
    """All reads must respect the same source visibility as the investigation port."""

    def get_alert(self, key: AlertKey) -> UnknownFileAlert | None: ...
    def summarize(self, tenant_id: str, alert: UnknownFileAlert | None) -> list[ActivitySummary]: ...
    def activities(self, request: ActivityRequest) -> ActivityPage: ...


@dataclass(frozen=True)
class DataProvider:
    """One deployment owns one provider. Its reads can run on concurrent threads."""

    data: ProviderData
    browser: AlertBrowser
    tools: tuple[ToolSpec, ...] = ()
    close: Callable[[], None] | None = None
    api_version: int = API_VERSION


__all__ = [
    "build_activity_result", "AssetActivity", "AuthenticationActivity", "ExtensionActivity",
    "NetworkActivity", "PackageActivity", "ProcessActivity", "ServiceActivity", "SocketActivity",
    "AssetActivityQuery", "AuthenticationActivityQuery", "ExtensionActivityQuery", "NetworkActivityQuery",
    "PackageActivityQuery", "ProcessActivityQuery", "ServiceActivityQuery", "SocketActivityQuery",
    "API_VERSION", "PluginContext", "DataProvider", "InvestigationDataPort",
    "EntityAlias", "EntityIdentity", "EntityObservation", "EntitySearchHit", "EntitySearchResult",
    "EntityObservationPage", "EntitySnapshotPage", "EntitySnapshot", "ObservedRelation", "EntityTimelinePage", "EntityTimelineQuery",
    "ProviderData", "AlertBrowser", "AlertKey", "AlertQuery", "UnknownFileAlert", "QueryPage",
    "ActivityPage", "ActivityRequest", "ActivitySummary", "ActivityQueryResult",
    "NormalizedActivity", "ActivityRawRecord", "FileActivity", "FileActivityQuery",
    "FileHash", "Scope", "SearchEntitiesInput", "SituationalAwarenessDataAdapter",
    "DataAccessError", "DataQueryFailed", "UnsupportedDataQuery", "StrictModel",
    "ToolObservation", "ToolSpec", "ToolRuntimeContext",
]
