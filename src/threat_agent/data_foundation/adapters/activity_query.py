from __future__ import annotations

import base64
import json
from typing import Any

from ...contracts import (
    ActivityQueryBase,
    ActivityQueryResult,
    AssetActivityQuery,
    AuthenticationActivityQuery,
    ExtensionActivityQuery,
    FileActivityQuery,
    NetworkActivityQuery,
    PackageActivityQuery,
    ProcessActivityQuery,
    ServiceActivityQuery,
    SocketActivityQuery,
)
from ...contracts.activity_query import matches_text_filters
from ..ports.evidence_query import DataAccessError
from .activity_result import _evidence_reference, _interface_definition, _scope_snapshot, build_activity_result
from .activity_store import SQLiteActivityStore, _read_activity


_SCOPE_DOMAIN_BY_ACTIVITY = {
    "process": "process", "network": "network", "socket": "network",
    "file": "file", "service": "persistence", "package": "reputation",
    "asset": "reputation", "extension": "extension",
    "authentication": "authentication",
}


def _cursor(observed_at: str, activity_id: str) -> str:
    raw = json.dumps([observed_at, activity_id], separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_cursor(value: str) -> tuple[str, str]:
    try:
        padded = value + "=" * (-len(value) % 4)
        result = json.loads(base64.urlsafe_b64decode(padded).decode())
        if not isinstance(result, list) or len(result) != 2:
            raise ValueError
        return str(result[0]), str(result[1])
    except Exception as error:
        raise DataAccessError("Invalid activity query cursor") from error


def _source_event_type(activity) -> str | None:
    return activity.extension.get("source_event_type") or activity.extension.get("event_type")


def _all_refs(activity) -> set[str]:
    refs = set(activity.subject_refs) | set(activity.actor_refs) | set(activity.target_refs)
    for name in (
        "host_ref", "process_ref", "peer_process_ref", "parent_process_ref", "source_endpoint_ref",
        "destination_endpoint_ref", "socket_ref", "file_ref", "acting_process_ref",
        "service_ref", "executable_ref", "package_ref", "asset_ref",
    ):
        value = getattr(activity, name, None)
        if value:
            refs.add(str(value))
    return refs


class SQLiteActivityQueryAdapter:
    """Translate typed activity queries to SQLite without exposing storage details upstream."""

    def __init__(self, store: SQLiteActivityStore, *, visible_sources: set[str] | None = None):
        self.store = store
        self.visible_sources = visible_sources

    def query_process(self, query: ProcessActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def query_network(self, query: NetworkActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def query_socket(self, query: SocketActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def query_file(self, query: FileActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def query_service(self, query: ServiceActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def query_package(self, query: PackageActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def query_asset(self, query: AssetActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def query_extension(self, query: ExtensionActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def query_authentication(self, query: AuthenticationActivityQuery) -> ActivityQueryResult:
        return self._query(query)

    def _query(self, query: ActivityQueryBase) -> ActivityQueryResult:
        # Scope describes the initial case context; explicit query fields are
        # optional search filters, not inherited authorization constraints.
        requested_hosts = list(dict.fromkeys(query.host_refs))
        start = query.start_time
        end = query.end_time

        sql = (
            "SELECT observed_at, activity_id, source_system, payload_json "
            "FROM normalized_activities WHERE tenant_id=? AND activity_type=?"
        )
        args: list[Any] = [query.tenant_id, query.activity_type]
        if requested_hosts and query.activity_type != "asset":
            host_filter = f"host_ref IN ({','.join('?' for _ in requested_hosts)})"
            if query.activity_type == "extension":
                host_filter = f"({host_filter} OR host_ref IS NULL)"
            sql += " AND " + host_filter
            args.extend(requested_hosts)
        if start:
            sql += " AND observed_at>=?"
            args.append(start.isoformat())
        if end:
            sql += " AND observed_at<=?"
            args.append(end.isoformat())
        if self.visible_sources is not None:
            if not self.visible_sources:
                sql += " AND 1=0"
            else:
                sql += f" AND source_system IN ({','.join('?' for _ in self.visible_sources)})"
                args.extend(sorted(self.visible_sources))
        if query.cursor:
            cursor_time, cursor_id = _decode_cursor(query.cursor)
            sql += " AND (observed_at>? OR (observed_at=? AND activity_id>?))"
            args.extend([cursor_time, cursor_time, cursor_id])
        sql += " ORDER BY observed_at, activity_id"

        # Fetch extra rows because strong typed filters are applied after coarse indexed filters.
        resolved_entity_refs = self._resolve_entity_refs(query.tenant_id, query.entity_refs)
        rows = self.store.connection.execute(sql, args).fetchall()
        matched = []
        for row in rows:
            activity = _read_activity(row["payload_json"])
            if self._matches(activity, query, resolved_entity_refs):
                matched.append(activity)
            if len(matched) > query.limit:
                break
        has_more = len(matched) > query.limit
        activities = matched[: query.limit]
        next_cursor = None
        if has_more and activities:
            last = activities[-1]
            next_cursor = _cursor(last.observed_at.isoformat(), last.activity_id)

        return build_activity_result(
            query, activities, source_identity="sqlite-activity-query-adapter", next_cursor=next_cursor,
        )

    @staticmethod
    def _matches(activity, query: ActivityQueryBase, resolved_entity_refs: set[str]) -> bool:
        refs = _all_refs(activity)
        if query.host_refs and query.activity_type != "asset" and getattr(activity, "host_ref", None) not in query.host_refs:
            return False
        if query.entity_refs and not refs.intersection(resolved_entity_refs):
            return False
        if query.activity_type == "asset" and query.host_refs and not refs.intersection(query.host_refs):
            return False
        if query.source_event_types and _source_event_type(activity) not in query.source_event_types:
            return False
        mappings = {
            "process_refs": refs, "endpoint_refs": refs, "socket_refs": refs,
            "file_refs": refs, "service_refs": refs, "package_refs": refs,
            "asset_refs": refs, "user_refs": refs,
        }
        for field, actual in mappings.items():
            requested = getattr(query, field, [])
            if requested and not actual.intersection(requested):
                return False
        if not matches_text_filters(activity, query):
            return False
        operations = getattr(query, "operations", [])
        if operations and getattr(activity, "operation", None) not in operations:
            return False
        protocols = getattr(query, "protocols", [])
        if protocols and getattr(activity, "protocol", None) not in protocols:
            return False
        results = getattr(query, "results", [])
        if results and getattr(activity, "result", None) not in results:
            return False
        executable = getattr(query, "executable", None)
        if executable and getattr(activity, "executable", None) != executable:
            return False
        schemas = getattr(query, "extension_schemas", [])
        if schemas and getattr(activity, "extension_schema", None) not in schemas:
            return False
        return True

    def _resolve_entity_refs(self, tenant_id: str, entity_refs: list[str]) -> set[str]:
        if not entity_refs:
            return set()
        placeholders = ",".join("?" for _ in entity_refs)
        rows = self.store.connection.execute(
            f"SELECT payload_json FROM entity_identities WHERE tenant_id=? AND entity_id IN ({placeholders})",
            [tenant_id, *entity_refs],
        ).fetchall()
        resolved = set(entity_refs)
        for row in rows:
            payload = json.loads(row["payload_json"])
            resolved.update(str(alias["source_id"]) for alias in payload.get("aliases", []))
        return resolved

    _scope_snapshot = staticmethod(_scope_snapshot)
    _interface_definition = staticmethod(_interface_definition)
    _evidence_reference = staticmethod(_evidence_reference)
