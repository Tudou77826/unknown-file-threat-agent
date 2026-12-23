from __future__ import annotations

import hashlib
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import mean, pstdev
from typing import Any, Callable

from ...contracts import (
    ActivityMetricResult,
    ActivityQueryResult,
    AssetActivitiesInput,
    AuthenticationActivitiesInput,
    AssetActivityQuery,
    AuthenticationActivityQuery,
    BoundaryDenied,
    CalculateActivityMetricsInput,
    EntityExplorationResult,
    ExploreEntityInput,
    ExtensionActivitiesInput,
    ExtensionActivityQuery,
    FileActivitiesInput,
    FileActivityQuery,
    FileContentsInput,
    GetRawRecordsInput,
    InvestigationToolLedger,
    InvestigationToolTrace,
    NetworkActivitiesInput,
    NetworkActivityQuery,
    PackageActivitiesInput,
    PackageActivityQuery,
    ProcessActivitiesInput,
    ProcessActivityQuery,
    RawRecordResult,
    RawRecordView,
    ServiceActivitiesInput,
    ServiceActivityQuery,
    SocketActivitiesInput,
    SocketActivityQuery,
    Scope,
    SearchEntitiesInput,
    ToolRuntimeContext,
)
from ...contracts.situational_awareness import AlertClueQueryResult, AlertQuery, SearchAlertsInput
from ...contracts.activity_query import matches_text_filters
from ...contracts.extension_tools import ToolObservation
from ...data_foundation import (
    DataAccessError, DataQueryFailed, EntityTimelineQuery, InvestigationDataPort, UnsupportedDataQuery,
)
from ..application.tool_registry import BUILTINS, ToolRegistry
from ..application.report_validation import is_external_assessment
from ..application.boundary import BoundaryViolationError, InvestigationBoundaryPort


_QUERY_CLASSES = {
    "process": ProcessActivityQuery,
    "network": NetworkActivityQuery,
    "socket": SocketActivityQuery,
    "file": FileActivityQuery,
    "service": ServiceActivityQuery,
    "package": PackageActivityQuery,
    "asset": AssetActivityQuery,
    "authentication": AuthenticationActivityQuery,
    "extension": ExtensionActivityQuery,
}

# Each domain tool has a fixed input schema whose fields are exactly the ones
# the domain query accepts. The domain is encoded in the tool name, so there is
# no "cross-domain rejection": fields of another domain simply do not exist.
_DOMAIN_TOOLS = {
    "query_process_activities": ("process", ProcessActivitiesInput),
    "query_network_activities": ("network", NetworkActivitiesInput),
    "query_socket_activities": ("socket", SocketActivitiesInput),
    "query_file_activities": ("file", FileActivitiesInput),
    "query_service_activities": ("service", ServiceActivitiesInput),
    "query_package_activities": ("package", PackageActivitiesInput),
    "query_asset_activities": ("asset", AssetActivitiesInput),
    "query_authentication_activities": ("authentication", AuthenticationActivitiesInput),
    "query_extension_activities": ("extension", ExtensionActivitiesInput),
}

# 数据层约定的来源事件类型：文件内容快照与属性快照。
FILE_CONTENT_EVENTS = ("file_content", "file_stat_snapshot")

# The model occasionally emits the literal string "null" (or "none"/"") for an
# optional filter it does not want to use. Downstream strong-typed filtering
# treats a non-empty string as a real value, so "null" would silently filter
# every row out. Normalize those tokens to None before validation.
_NULL_LIKE = {"", "null", "none", "undefined", "nan"}


def _normalize_null_values(value: Any) -> Any:
    if isinstance(value, str):
        return None if value.strip().lower() in _NULL_LIKE else value
    if isinstance(value, list):
        return [item for item in (_normalize_null_values(v) for v in value) if item is not None]
    if isinstance(value, dict):
        return {
            key: item
            for key, val in value.items()
            if (item := _normalize_null_values(val)) is not None
        }
    return value


def _normalize_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    return _normalize_null_values(arguments) or {}


def _aware(value: datetime | None) -> datetime | None:
    """Interpret naive datetimes as UTC so they compare with aware scope bounds."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


class InvestigationToolGateway:
    """Stable LLM tools over typed data-foundation capabilities.

    Every invocation passes the injected ``InvestigationBoundaryPort`` twice:
    before execution (authorization) and after execution (result validation).
    Ledger mutations happen only after both checks pass, so an out-of-boundary
    result can never reach the ledger, events or the model context.
    """

    tool_names = BUILTINS.names

    def __init__(
        self,
        data: InvestigationDataPort,
        boundary: InvestigationBoundaryPort,
        event_sink: Callable[[str, str, dict[str, Any] | None], None] | None = None,
        *,
        registry: ToolRegistry = BUILTINS,
    ):
        self.registry = registry
        self.tool_names = registry.names
        self.data = data
        self.boundary = boundary
        self.event_sink = event_sink or (lambda _kind, _message, _details=None: None)
        self._ledger_lock = threading.RLock()
        self._query_counter = 0

    def invoke(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: ToolRuntimeContext,
        ledger: InvestigationToolLedger,
        *,
        tool_call_id: str | None = None,
        model_message: dict[str, Any] | None = None,
    ) -> Any:
        if tool_name not in self.tool_names:
            raise KeyError(f"Unknown investigation data tool: {tool_name}")
        extension = self.registry.extensions.get(tool_name)
        arguments = dict(arguments or {})
        if extension is None:
            arguments = _normalize_arguments(arguments)
        started = time.perf_counter()
        try:
            with self._ledger_lock:
                self.boundary.authorize_call(context, ledger, tool_name, arguments)
            if extension is None:
                result = getattr(self, tool_name)(arguments, context, ledger)
            else:
                parsed = extension.input_model.model_validate(arguments)
                arguments = parsed.model_dump(mode="json")
                try:
                    result = extension.execute(parsed, context.model_copy(deep=True))
                except UnsupportedDataQuery:
                    raise UnsupportedDataQuery(f"Unsupported tool: {tool_name}") from None
                except Exception:
                    raise DataQueryFailed(f"Business query failed: {tool_name}") from None
                if isinstance(result, ActivityQueryResult):
                    # The source partition on a record can differ from the run tenant.
                    # The query and every evidence reference must belong to this run.
                    identity = (context.tenant_id, context.case_id, context.run_id, result.query_id)
                    if any((ref.tenant_id, ref.case_id, ref.run_id, ref.query_id) != identity
                           for ref in result.evidence_references):
                        raise DataQueryFailed(f"Invalid business evidence identity: {tool_name}")
                    result = self._exclude_assessments(result)
                elif not isinstance(result, ToolObservation):
                    raise DataQueryFailed(f"Unexpected result type: {tool_name}")
            with self._ledger_lock:
                self.boundary.validate_result(context, ledger, tool_name, result)
                self._record_result(context, ledger, tool_name, result)
                ledger.traces.append(InvestigationToolTrace(
                    sequence=len(ledger.traces) + 1,
                    tool_name=tool_name,
                    arguments=arguments,
                    result_type=type(result).__name__,
                    result=result.model_dump(mode="json"),
                    tool_call_id=tool_call_id,
                    model_message=model_message or {},
                ))
        except BoundaryViolationError as violation:
            self._emit_denial(violation.denial, context)
            raise
        event_details = self._event_details(tool_name, arguments, result)
        event_details["node"] = "execute"
        event_details["arguments"] = arguments
        event_details["result"] = result.model_dump(mode="json")
        event_details["tool_call_id"] = tool_call_id
        event_details["duration_ms"] = round(
            (time.perf_counter() - started) * 1000, 3
        )
        self.event_sink(
            "tool",
            f"数据工具 {tool_name} 调用完成",
            event_details,
        )
        return result

    def _emit_denial(self, denial: BoundaryDenied, context: ToolRuntimeContext) -> None:
        # Identifiers and scope summary only; unauthorized object content must
        # not leak into events or audit.
        self.event_sink("tool_error", f"调查边界拒绝工具调用：{denial.tool_name}", {
            "tool_name": denial.tool_name,
            "error_code": denial.code,
            "boundary_denied": denial.model_dump(mode="json"),
            "tenant_id": context.tenant_id,
            "case_id": context.case_id,
            "run_id": context.run_id,
            "scope": context.scope.model_dump(mode="json"),
            "node": "execute",
        })

    def _record_result(
        self, context: ToolRuntimeContext, ledger: InvestigationToolLedger,
        tool_name: str, result: Any,
    ) -> None:
        """Commit a validated result and extend the run's authorized ref sets."""

        def extend_activities(activities) -> None:
            for activity in activities:
                refs = set(activity.subject_refs) | set(activity.actor_refs) | set(activity.target_refs)
                ledger.authorized_entity_refs = sorted(
                    set(ledger.authorized_entity_refs) | refs
                )
            ledger.authorized_activity_refs = sorted(
                set(ledger.authorized_activity_refs)
                | {item.activity_id for item in activities}
            )

        def endpoint_refs_of(relation) -> set[str]:
            refs: set[str] = set()
            for endpoint in (relation.source_entity_ref, relation.target_entity_ref):
                identity = self._resolve_identity_of_ref(context.tenant_id, endpoint)
                if identity is None:
                    refs.add(endpoint)
                else:
                    refs.add(identity.entity_id)
                    refs.update(alias.source_id for alias in identity.aliases)
            return refs

        if isinstance(result, ActivityQueryResult):
            ledger.query_results.append(result)
            extend_activities(result.activities)
        elif tool_name == "explore_entity":
            observation_refs = list(dict.fromkeys(
                item.activity_ref for item in (result.observations or [])
            ))
            observation_activities = self.data.get_activities(context.tenant_id, observation_refs) if observation_refs else []
            if len(observation_activities) != len(observation_refs) or any(
                activity is None or activity.activity_id != ref
                for ref, activity in zip(observation_refs, observation_activities)
            ):
                raise DataAccessError("Entity observation refers to an unavailable activity")
            ledger.entity_results.append(result)
            extend_activities(result.timeline)
            extend_activities(observation_activities)
            entity_refs = set()
            if result.identity is not None:
                entity_refs.add(result.identity.entity_id)
                entity_refs.update(alias.source_id for alias in result.identity.aliases)
            for relation in [*result.resolved_relations, *result.candidate_relations]:
                entity_refs |= endpoint_refs_of(relation)
            ledger.authorized_entity_refs = sorted(
                set(ledger.authorized_entity_refs) | entity_refs
            )
        elif tool_name == "get_raw_records":
            ledger.raw_record_results.append(result)
        elif tool_name == "calculate_activity_metrics":
            ledger.metric_results.append(result)

    @staticmethod
    def _event_details(tool_name: str, arguments: dict[str, Any], result: Any) -> dict[str, Any]:
        # The domain is fixed by the tool name; arguments no longer carry an
        # activity_type field after the feature-09 split.
        domain = _DOMAIN_TOOLS.get(tool_name, (None, None))[0]
        details: dict[str, Any] = {
            "tool_name": tool_name,
            "activity_type": domain,
            "operation": arguments.get("operation"),
        }
        if hasattr(result, "query_id"):
            details["query_id"] = result.query_id
        if hasattr(result, "returned_count"):
            details["returned_count"] = result.returned_count
        elif hasattr(result, "execution_boundary"):
            details["returned_count"] = result.execution_boundary.returned_count
        if hasattr(result, "activities"):
            details["evidence_ids"] = [
                item.activity_id for item in result.activities[:20]
            ]
        elif hasattr(result, "timeline"):
            details["evidence_ids"] = [
                item.activity_id for item in result.timeline[:20]
            ]
        elif hasattr(result, "activity_refs"):
            details["evidence_ids"] = list(result.activity_refs[:20])
        elif isinstance(result, AlertClueQueryResult):
            # Alert records are unverified clues, not citable activity evidence.
            details["returned_count"] = len(result.records)
        elif hasattr(result, "records"):
            details["evidence_ids"] = [
                item.activity_ref for item in result.records[:20]
            ]
            details["returned_count"] = len(result.records)
        return {key: value for key, value in details.items() if value is not None}

    def _query_domain(self, activity_type: str, request, context, ledger):
        with self._ledger_lock:
            # Reserve before entering the data adapter: parallel requests see
            # the same ledger snapshot but must not share a query identity.
            sequence = max(self._query_counter, len(ledger.query_results))
            self._query_counter = sequence + 1
        fingerprint = hashlib.sha256(
            f"{context.run_id}:{sequence}:{request.model_dump_json()}".encode()
        ).hexdigest()[:16]
        query = _QUERY_CLASSES[activity_type](
            tenant_id=context.tenant_id,
            case_id=context.case_id,
            source_identity="investigation-tool-gateway",
            run_id=context.run_id,
            query_id=f"activity-query-{fingerprint}",
            scope=context.scope,
            host_refs=request.host_refs,
            entity_refs=request.entity_refs,
            start_time=request.start_time,
            end_time=request.end_time,
            cursor=request.cursor,
            limit=request.limit,
            source_event_types=request.source_event_types,
            **{
                key: value
                for key, value in request.model_dump().items()
                if key
                not in {
                    "host_refs",
                    "entity_refs",
                    "start_time",
                    "end_time",
                    "cursor",
                    "limit",
                    "source_event_types",
                }
            },
        )
        result = getattr(self.data, f"query_{activity_type}")(query)
        return self._exclude_assessments(self._keep_requested(result, query))

    @staticmethod
    def _keep_requested(result, query):
        """按路径和关键词再筛一遍：早先写好的数据适配包不认识这两个条件，会把没筛过的记录交回来。"""

        kept = [item for item in result.activities if matches_text_filters(item, query)]
        if len(kept) == len(result.activities):
            return result
        ids = {item.activity_id for item in kept}
        return result.model_copy(update={
            "activities": kept,
            "evidence_references": [item for item in result.evidence_references if item.activity_ref in ids],
            "execution_boundary": result.execution_boundary.model_copy(update={"returned_count": len(kept)}),
        })

    @staticmethod
    def _exclude_assessments(result):
        activities = [item for item in result.activities if not is_external_assessment(item)]
        removed = len(result.activities) - len(activities)
        if not removed:
            return result
        retained = {item.activity_id for item in activities}
        boundary = result.execution_boundary.model_copy(update={
            "returned_count": len(activities),
            "excluded_assessment_count": result.execution_boundary.excluded_assessment_count + removed,
        })
        return result.model_copy(update={
            "execution_boundary": boundary, "activities": activities,
            "evidence_references": [item for item in result.evidence_references if item.activity_ref in retained],
        })

    def query_related_alerts(self, raw, context, ledger):
        request = SearchAlertsInput.model_validate(raw)
        reader = getattr(self.data, "query_alerts", None)
        if not callable(reader):
            raise UnsupportedDataQuery("Source does not support query_alerts")
        query = AlertQuery(
            tenant_id=context.tenant_id,
            scope=Scope(
                host_ids=request.host_refs,
                start_time=_aware(request.start_time),
                end_time=_aware(request.end_time),
            ),
            limit=request.limit,
            cursor=request.cursor,
        )
        page = reader(query)
        observation = (
            "查询成功，当前页无告警；这本身不能证明相关行为未发生。"
            if not page.records else "查询成功；告警为待验证线索，不能直接作为已证实证据。"
        )
        return AlertClueQueryResult(
            query_conditions=request, records=page.records,
            returned_count=len(page.records), next_cursor=page.next_cursor,
            observation=observation,
        )

    def query_process_activities(self, raw, context, ledger):
        request = ProcessActivitiesInput.model_validate(raw)
        return self._query_domain("process", request, context, ledger)

    def query_network_activities(self, raw, context, ledger):
        request = NetworkActivitiesInput.model_validate(raw)
        return self._query_domain("network", request, context, ledger)

    def query_socket_activities(self, raw, context, ledger):
        request = SocketActivitiesInput.model_validate(raw)
        return self._query_domain("socket", request, context, ledger)

    def query_file_activities(self, raw, context, ledger):
        request = FileActivitiesInput.model_validate(raw)
        return self._query_domain("file", request, context, ledger)

    def query_file_contents(self, raw, context, ledger):
        """文件内容和属性由数据层以固定的来源事件类型提供，单独成工具，免得埋在扩展活动里没人查。"""

        request = FileContentsInput.model_validate(raw)
        wanted = set(request.paths)
        result = self._query_domain("extension", ExtensionActivitiesInput(
            host_refs=request.host_refs, limit=1000, source_event_types=list(FILE_CONTENT_EVENTS),
        ), context, ledger)
        kept = [item for item in result.activities
                if not wanted or (item.extension.get("source_data") or {}).get("path") in wanted][:request.limit]
        ids = {item.activity_id for item in kept}
        boundary = result.execution_boundary
        scope = boundary.applied_scope
        return result.model_copy(update={
            "activities": kept,
            "evidence_references": [item for item in result.evidence_references if item.activity_ref in ids],
            "execution_boundary": boundary.model_copy(update={
                "returned_count": len(kept),
                "applied_scope": scope.model_copy(update={
                    "filters": {**scope.filters, **({"paths": sorted(wanted)} if wanted else {})}}),
            }),
        })

    def query_service_activities(self, raw, context, ledger):
        request = ServiceActivitiesInput.model_validate(raw)
        return self._query_domain("service", request, context, ledger)

    def query_package_activities(self, raw, context, ledger):
        request = PackageActivitiesInput.model_validate(raw)
        return self._query_domain("package", request, context, ledger)

    def query_asset_activities(self, raw, context, ledger):
        request = AssetActivitiesInput.model_validate(raw)
        return self._query_domain("asset", request, context, ledger)

    def query_authentication_activities(self, raw, context, ledger):
        request = AuthenticationActivitiesInput.model_validate(raw)
        return self._query_domain("authentication", request, context, ledger)

    def query_extension_activities(self, raw, context, ledger):
        request = ExtensionActivitiesInput.model_validate(raw)
        return self._query_domain("extension", request, context, ledger)

    def search_entities(self, raw, context, ledger):
        query = SearchEntitiesInput.model_validate(raw)
        search = getattr(self.data, "search_entities", None)
        if not callable(search):
            raise UnsupportedDataQuery("Source does not support entity search")
        return search(query)

    def explore_entity(self, raw, context, ledger):
        request = ExploreEntityInput.model_validate(raw)
        identity = self._resolve_identity(context.tenant_id, request.entity_ref)
        if identity is None:
            raise DataAccessError("Unknown entity reference")
        entity_id = identity.entity_id
        relations = self.data.find_relations(
            context.tenant_id, entity_id, request.relation_direction
        ) if "relations" in request.include else []
        relations = [relation for relation in relations if relation.relation_type != "owns"]
        resolved = [relation for relation in relations if relation.resolution_status == "resolved"]
        candidate = [relation for relation in relations if relation.resolution_status != "resolved"]
        alias_candidates = None
        alias_candidates_next_cursor = None
        find_aliases = getattr(self.data, "find_alias_candidates", None)
        if callable(find_aliases):
            try:
                alias_candidates, alias_candidates_next_cursor = find_aliases(
                    context.tenant_id, identity.entity_id,
                    limit=request.candidate_limit, cursor=request.candidate_cursor,
                )
            except UnsupportedDataQuery:
                pass
        alias_refs = {item.source_id for item in identity.aliases} | {entity_id}
        timeline = []
        if "timeline" in request.include:
            timeline_page = self.data.list_entity_timeline(EntityTimelineQuery(
                tenant_id=context.tenant_id,
                entity_refs=alias_refs,
                host_refs=set(),
                start_time=_aware(request.start_time),
                end_time=_aware(request.end_time),
                cursor=request.cursor,
                limit=request.limit,
            ))
            timeline = [item for item in timeline_page.activities if not is_external_assessment(item)]
            next_cursor = timeline_page.next_cursor
        else:
            next_cursor = None
        observations = None
        observations_next_cursor = None
        read_observations = getattr(self.data, "list_entity_observations", None)
        if callable(read_observations):
            try:
                page = read_observations(
                    identity.entity_id, limit=request.observation_limit, cursor=request.observation_cursor,
                )
                observations = page.observations
                observations_next_cursor = page.next_cursor
            except UnsupportedDataQuery:
                pass
        snapshots = None
        snapshots_next_cursor = None
        read_snapshots = getattr(self.data, "list_entity_snapshots", None)
        if callable(read_snapshots):
            try:
                page = read_snapshots(
                    identity.entity_id, limit=request.snapshot_limit, cursor=request.snapshot_cursor,
                )
                snapshots = page.snapshots
                snapshots_next_cursor = page.next_cursor
            except UnsupportedDataQuery:
                pass
        related_alerts = None
        related_alerts_next_cursor = None
        find_alerts = getattr(self.data, "find_entity_alerts", None)
        if callable(find_alerts):
            try:
                page = find_alerts(identity.entity_id, limit=request.alert_limit, cursor=request.alert_cursor)
                related_alerts, related_alerts_next_cursor = page.records, page.next_cursor
            except UnsupportedDataQuery:
                pass
        result = EntityExplorationResult(
            identity=identity if "identity" in request.include else None,
            resolved_relations=resolved,
            candidate_relations=candidate,
            out_of_scope_relations=[],
            source_alias_candidates=alias_candidates,
            source_alias_candidates_truncated=alias_candidates_next_cursor is not None,
            source_alias_candidates_next_cursor=alias_candidates_next_cursor,
            observations=observations,
            observations_next_cursor=observations_next_cursor,
            snapshots=snapshots,
            snapshots_next_cursor=snapshots_next_cursor,
            related_alerts=related_alerts,
            related_alerts_next_cursor=related_alerts_next_cursor,
            timeline=timeline,
            returned_count=len(timeline),
            next_cursor=next_cursor,
        )
        return result

    def _resolve_identity(self, tenant_id: str, ref: str):
        """Resolve an entity by entity_id first, then by alias source_id.

        Activity results expose aliases (e.g. ``process:host:pid:start``) while
        relations and identities are keyed by platform entity_id. Accept either.
        Host refs may appear as ``host:server-01`` (subject_ref) or ``server-01``
        (host_ref alias), so also retry with the ``host:`` prefix stripped.
        """
        for candidate in {ref, ref[5:] if ref.startswith("host:") else ref}:
            identity = self._resolve_identity_of_ref(tenant_id, candidate)
            if identity is not None:
                return identity
        return None

    def _resolve_identity_of_ref(self, tenant_id: str, ref: str):
        return self.data.resolve_entity(tenant_id, ref)

    def get_raw_records(self, raw, context, ledger):
        request = GetRawRecordsInput.model_validate(raw)
        records = []
        for activity_ref in request.activity_refs[:request.max_records]:
            raw_record = self.data.get_raw_record(context.tenant_id, activity_ref)
            if raw_record is None:
                raise DataAccessError(f"Unknown activity reference: {activity_ref}")
            activity = raw_record.activity
            payload = raw_record.payload
            missing_field_paths = []
            available_field_paths = []
            if request.field_paths:
                available_field_paths = sorted(str(key) for key in payload)
                if isinstance(payload.get("data"), dict):
                    available_field_paths.extend(sorted(f"data.{key}" for key in payload["data"]))
                missing = object()
                selected = {}
                for path in request.field_paths:
                    value = self._field_path(payload, path, missing=missing)
                    if value is missing:
                        missing_field_paths.append(path)
                    else:
                        selected[path] = value
                payload = selected
            records.append(RawRecordView(
                activity_ref=activity_ref,
                raw_record_ref=activity.raw_record_ref,
                source_system=activity.source_system,
                source_record_id=activity.source_record_id,
                observed_at=activity.observed_at,
                payload=payload,
                field_selection_applied=bool(request.field_paths),
                missing_field_paths=missing_field_paths,
                available_field_paths=available_field_paths,
            ))
        result = RawRecordResult(
            records=records,
            truncated=len(request.activity_refs) > request.max_records,
        )
        return result

    def calculate_activity_metrics(self, raw, context, ledger):
        request = CalculateActivityMetricsInput.model_validate(raw)
        activities = self.data.get_activities(context.tenant_id, request.activity_refs)
        if any(item is None for item in activities):
            raise DataAccessError("Metric input contains an unknown activity reference")
        actual = [item for item in activities if item is not None]
        calculators = {
            "process_tree": self._process_tree,
            "connection_pattern": self._connection_pattern,
            "transfer_summary": self._transfer_summary,
            "file_change_summary": self._file_change_summary,
        }
        metrics, limitations = calculators[request.operation](actual)
        result = ActivityMetricResult(
            operation=request.operation,
            activity_refs=request.activity_refs,
            metrics=metrics,
            limitations=limitations,
        )
        return result

    @staticmethod
    def _process_tree(activities):
        edges = [
            {"parent_process_ref": item.parent_process_ref, "process_ref": item.process_ref}
            for item in activities
            if item.activity_type == "process" and item.parent_process_ref
        ]
        return {"edge_count": len(edges), "edges": edges}, []

    @staticmethod
    def _connection_pattern(activities):
        grouped = defaultdict(list)
        for item in activities:
            if item.activity_type == "network":
                grouped[item.destination_endpoint_ref or "unknown"].append(item.observed_at)
        result = {}
        for endpoint, times in grouped.items():
            ordered = sorted(times)
            intervals = [(b - a).total_seconds() for a, b in zip(ordered, ordered[1:])]
            result[endpoint] = {
                "connection_count": len(ordered),
                "average_interval_seconds": mean(intervals) if intervals else None,
                "interval_standard_deviation": pstdev(intervals) if len(intervals) > 1 else None,
            }
        return {"endpoints": result}, []

    @staticmethod
    def _transfer_summary(activities):
        sends = [item.byte_count for item in activities if item.activity_type == "socket" and item.direction == "send" and item.byte_count is not None]
        receives = [item.byte_count for item in activities if item.activity_type == "socket" and item.direction == "receive" and item.byte_count is not None]
        return {
            "sent_bytes": sum(sends), "received_bytes": sum(receives),
            "send_events": len(sends), "receive_events": len(receives),
        }, []

    @staticmethod
    def _file_change_summary(activities):
        files = [item for item in activities if item.activity_type == "file"]
        operations = Counter(item.operation for item in files)
        directories = Counter(
            item.path.rsplit("/", 1)[0] if item.path and "/" in item.path else item.path or "unknown"
            for item in files
        )
        return {
            "activity_count": len(files), "operation_counts": dict(operations),
            "directory_counts": dict(directories),
        }, []

    @staticmethod
    def _field_path(payload: dict[str, Any], path: str, *, missing=None):
        # Raw records are event envelopes whose business fields live under
        # ``data``. Models ask for bare field names ("remote_ip"), so retry a
        # missed top-level path under the ``data.`` prefix instead of silently
        # returning an empty payload.
        def walk(candidate: str):
            current: Any = payload
            for part in candidate.strip(".").split("."):
                if not isinstance(current, dict) or part not in current:
                    return missing
                current = current[part]
            return current

        value = walk(path)
        if value is missing and not path.startswith("data."):
            value = walk(f"data.{path}")
        return value
