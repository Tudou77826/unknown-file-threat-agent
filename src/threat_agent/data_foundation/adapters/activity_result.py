"""Common activity result contract for adapters that applied all requested filters."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from ...contracts import (
    ActivityQueryBase, ActivityQueryResult, EvidenceReference, NormalizedActivity,
    QueryExecutionBoundary, QueryFieldDefinition, QueryInterfaceDefinition, QueryScopeSnapshot,
)


INTERFACE_VERSION = "1.0"


def build_activity_result(
    query: ActivityQueryBase, activities: list[NormalizedActivity], *,
    source_identity: str, next_cursor: str | None = None,
) -> ActivityQueryResult:
    """Package one already-filtered page. The provider owns visibility and filtering."""
    if len(activities) > query.limit or len({a.activity_id for a in activities}) != len(activities):
        raise ValueError("Invalid activity page size or duplicate activity ID")
    if any(a.activity_type != query.activity_type for a in activities):
        raise ValueError("Unexpected activity type")
    start, end = query.start_time, query.end_time
    requested_hosts = list(dict.fromkeys(query.host_refs))
    requested = _scope_snapshot(query, query.start_time, query.end_time)
    applied = _scope_snapshot(query, start, end, requested_hosts)
    definition = _interface_definition(query)
    evidence = [_evidence_reference(query, activity.activity_id, activity.observed_at) for activity in activities]
    boundary = QueryExecutionBoundary(
        interface_id=definition.interface_id,
        interface_version=definition.interface_version,
        requested_scope=requested,
        applied_scope=applied,
        returned_count=len(activities),
        page_limit=query.limit,
        next_cursor=next_cursor,
        source_systems=sorted({item.source_system for item in activities}),
        executed_at=datetime.now(timezone.utc),
    )
    return ActivityQueryResult(
        tenant_id=query.tenant_id,
        case_id=query.case_id,
        run_id=query.run_id,
        query_id=query.query_id,
        source_identity=source_identity,
        interface_definition=definition,
        execution_boundary=boundary,
        activities=activities,
        evidence_references=evidence,
    )


def _scope_snapshot(query, start, end, hosts=None) -> QueryScopeSnapshot:
    filters: dict[str, Any] = {"activity_type": query.activity_type}
    for name in (
        "source_event_types", "process_refs", "endpoint_refs", "socket_refs", "file_refs",
        "service_refs", "package_refs", "asset_refs", "user_refs", "results",
        "operations", "protocols", "extension_schemas", "paths", "mentions",
    ):
        value = getattr(query, name, None)
        if value:
            filters[name] = list(value)
    if getattr(query, "executable", None):
        filters["executable"] = query.executable
    return QueryScopeSnapshot(
        host_refs=list(hosts if hosts is not None else query.host_refs),
        entity_refs=list(query.entity_refs), start_time=start, end_time=end, filters=filters,
    )


def _interface_definition(query) -> QueryInterfaceDefinition:
    common_fields = [
        QueryFieldDefinition(name="activity_id", value_type="string", semantic="规范化活动唯一标识", nullable=False),
        QueryFieldDefinition(name="observed_at", value_type="datetime", semantic="来源系统记录的活动发生时间", nullable=False),
        QueryFieldDefinition(name="source_system", value_type="string", semantic="产生原始记录的来源系统", nullable=False),
        QueryFieldDefinition(name="subject_refs", value_type="array", semantic="活动涉及的来源实体引用", nullable=False),
        QueryFieldDefinition(name="raw_record_ref", value_type="string", semantic="受管原始记录引用", nullable=False),
    ]
    interface_id = f"activity-query/{query.activity_type}"
    specific_filters = {
        "process": ["process_refs", "operations", "executable"],
        "network": ["process_refs", "endpoint_refs", "protocols"],
        "socket": ["process_refs", "socket_refs"],
        "file": ["file_refs", "paths", "process_refs", "operations"],
        "service": ["service_refs", "operations"],
        "package": ["package_refs", "file_refs"],
        "asset": ["asset_refs"],
        "authentication": ["user_refs", "results"],
        "extension": ["extension_schemas", "mentions"],
    }[query.activity_type]
    return QueryInterfaceDefinition(
        tenant_id=query.tenant_id,
        source_identity="activity-query-contract",
        interface_id=interface_id,
        interface_version=INTERFACE_VERSION,
        activity_types=[query.activity_type],
        fields=common_fields,
        supported_filters=[
            "host_refs", "entity_refs", "start_time", "end_time", "source_event_types",
            "cursor", "limit",
            *specific_filters,
        ],
        correlation_keys=["subject_refs", "actor_refs", "target_refs", "source_record_id"],
        max_page_size=1000,
        sort_order=["observed_at", "activity_id"],
    )


def _evidence_reference(query, activity_id: str, observed_at: datetime) -> EvidenceReference:
    digest = hashlib.sha256(
        f"{query.tenant_id}:{query.case_id}:{query.run_id}:{query.query_id}:{activity_id}".encode()
    ).hexdigest()[:24]
    return EvidenceReference(
        tenant_id=query.tenant_id,
        case_id=query.case_id,
        run_id=query.run_id,
        query_id=query.query_id,
        evidence_id=f"evidence-ref-{digest}",
        activity_ref=activity_id,
        evidence_role_refs=[query.activity_type],
        observed_at=observed_at,
        source_identity="activity-query-adapter",
    )
