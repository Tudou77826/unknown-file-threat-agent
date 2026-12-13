"""Unified read adapter for source-qualified legacy activity records.

This adapter never rewrites legacy data. Tenant IDs are treated as source
partitions, not as a filter from the investigation's run identity.
"""
from __future__ import annotations

import base64
import heapq
import json
from datetime import datetime, timezone

from ...contracts import (
    ActivityQueryResult, EntityObservation, EntityObservationPage, EntitySearchHit,
    EntitySearchResult, EntitySnapshot, EntitySnapshotPage, QueryExecutionBoundary, SearchEntitiesInput,
)
from ...contracts.investigation_tools import SourceAliasCandidate
from ..ports.evidence_query import AmbiguousEntityReference, DataAccessError
from ..ports.investigation_data import ActivityRawRecord, EntityTimelinePage
from .activity_query import SQLiteActivityQueryAdapter
from .activity_store import _read_activity
from .global_refs import qualify, split_reference
from .investigation_data import SQLiteInvestigationDataAdapter


_REF_FIELDS = (
    "host_ref", "process_ref", "peer_process_ref", "parent_process_ref", "source_endpoint_ref",
    "destination_endpoint_ref", "socket_ref", "file_ref", "acting_process_ref",
    "service_ref", "executable_ref", "package_ref", "asset_ref", "user_ref",
)
_REF_LISTS = ("subject_refs", "actor_refs", "target_refs")
_QUERY_REF_LISTS = (
    "host_refs", "entity_refs", "process_refs", "endpoint_refs", "socket_refs",
    "file_refs", "service_refs", "package_refs", "asset_refs", "user_refs",
)


def _activity(activity):
    partition, source = activity.tenant_id, activity.source_system
    source_refs = {
        key: value for key in _REF_FIELDS
        if isinstance((value := getattr(activity, key, None)), str) and value
    }
    update = {
        "activity_id": qualify(partition, source, activity.activity_id),
        "raw_record_ref": qualify(partition, source, activity.raw_record_ref),
        "extension": {
            **activity.extension,
            "source_reference_values": source_refs,
        },
    }
    for key in _REF_FIELDS:
        value = getattr(activity, key, None)
        if value:
            update[key] = qualify(partition, source, value)
    for key in _REF_LISTS:
        update[key] = [qualify(partition, source, value) for value in getattr(activity, key)]
    return activity.model_copy(update=update)


def _encode_cursor(key):
    raw = json.dumps(key, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor):
    try:
        raw = base64.b64decode(cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True)
        parts = json.loads(raw.decode("utf-8"))
        if not isinstance(parts, list) or len(parts) != 4 or not all(isinstance(p, str) for p in parts):
            raise ValueError("invalid cursor")
        return tuple(parts)
    except (ValueError, UnicodeError) as error:
        raise DataAccessError("Invalid unified activity cursor") from error


def _key(activity):
    partition, source, raw_id = split_reference(activity.activity_id)
    observed = activity.observed_at
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)
    return observed.astimezone(timezone.utc).isoformat(), partition, source, raw_id


def _utc(value):
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


class SQLiteUnifiedInvestigationDataAdapter(SQLiteInvestigationDataAdapter):
    """Cross-partition activity queries and exact source-qualified raw reads.

    Legacy source partitions remain provenance; they do not select which
    records the caller may query.
    """

    def _local_query(self, query, partition, source):
        # Legacy rows may retain different timezone offsets as text, so SQL
        # lexical comparisons cannot implement a global chronological filter.
        update = {"tenant_id": partition, "cursor": None, "limit": 1000,
                  "start_time": None, "end_time": None}
        for name in _QUERY_REF_LISTS:
            original = getattr(query, name, None)
            if not original:
                continue
            values = []
            for value in original:
                parts = split_reference(value)
                if parts is None:
                    values.append(value)
                elif parts[:2] == (partition, source):
                    values.append(parts[2])
            if not values:
                return None
            # All domain filters may receive an entity returned by search,
            # not only the generic entity_refs filter.
            source_values = []
            for value in values:
                identity = self._store.get_entity(partition, value)
                if identity is None:
                    source_values.append(value)
                else:
                    source_values.extend(alias.source_id for alias in identity.aliases
                                         if alias.source_system == source)
            if not source_values:
                return None
            values = source_values
            update[name] = values
        return query.model_copy(update=update)

    def _query_global(self, query):
        original_query = query
        # A bare entity identifier can refer to distinct identities in several
        # sources. Require a source choice instead of silently joining them.
        if query.entity_refs:
            entity_refs = []
            for ref in query.entity_refs:
                if split_reference(ref) is not None:
                    entity_refs.append(ref)
                    continue
                identity = self.resolve_entity(query.tenant_id, ref)
                entity_refs.append(identity.entity_id if identity is not None else ref)
            query = query.model_copy(update={"entity_refs": entity_refs})
        after = _decode_cursor(query.cursor) if query.cursor else None

        def matching_rows():
            # Time offsets in legacy rows cannot be sorted or filtered as SQL
            # text. Scan once, compare UTC instants, and keep only one page in
            # memory. The store lock also protects cursor iteration across the
            # worker threads that share this SQLite connection.
            local_queries = {}
            with self._store.connection._lock:
                rows = self._store.connection.execute(
                    "SELECT tenant_id, source_system, host_ref, payload_json "
                    "FROM normalized_activities WHERE activity_type=?",
                    (query.activity_type,),
                )
                for row in rows:
                    partition, source = row["tenant_id"], row["source_system"]
                    if self._visible_sources is not None and source not in self._visible_sources:
                        continue
                    namespace = (partition, source)
                    if namespace not in local_queries:
                        local_queries[namespace] = self._local_query(query, partition, source)
                    local = local_queries[namespace]
                    if local is None:
                        continue
                    if local.host_refs and query.activity_type != "asset":
                        stored_host = row["host_ref"]
                        if stored_host is not None and stored_host not in local.host_refs:
                            continue
                        if stored_host is None and query.activity_type != "extension":
                            continue
                    item = _read_activity(row["payload_json"])
                    if local.host_refs and query.activity_type != "asset" and getattr(item, "host_ref", None) not in local.host_refs:
                        continue
                    if not SQLiteActivityQueryAdapter._matches(item, local, set(local.entity_refs)):
                        continue
                    observed = _utc(item.observed_at)
                    if query.start_time and observed < _utc(query.start_time):
                        continue
                    if query.end_time and observed > _utc(query.end_time):
                        continue
                    key = (observed.isoformat(), partition, source, item.activity_id)
                    if after is None or key > after:
                        yield key, item

        selected = heapq.nsmallest(query.limit + 1, matching_rows(), key=lambda entry: entry[0])
        has_more = len(selected) > query.limit
        selected = selected[:query.limit]
        values = [_activity(item) for _, item in selected]
        next_cursor = _encode_cursor(selected[-1][0]) if has_more and selected else None
        definition = SQLiteActivityQueryAdapter._interface_definition(query).model_copy(update={
            "sort_order": ["observed_at", "source_partition", "source_system", "source_activity_id"],
        })
        requested = SQLiteActivityQueryAdapter._scope_snapshot(original_query, original_query.start_time, original_query.end_time)
        applied = SQLiteActivityQueryAdapter._scope_snapshot(query, query.start_time, query.end_time)
        boundary = QueryExecutionBoundary(
            interface_id=definition.interface_id, interface_version=definition.interface_version,
            requested_scope=requested, applied_scope=applied, returned_count=len(values),
            page_limit=query.limit, next_cursor=next_cursor,
            source_systems=sorted({item.source_system for item in values}),
            executed_at=datetime.now(timezone.utc),
        )
        evidence = [SQLiteActivityQueryAdapter._evidence_reference(query, item.activity_id, item.observed_at)
                    for item in values]
        return ActivityQueryResult(
            tenant_id=query.tenant_id, case_id=query.case_id, run_id=query.run_id,
            query_id=query.query_id, source_identity="sqlite-unified-activity-query-adapter",
            interface_definition=definition, execution_boundary=boundary,
            activities=values, evidence_references=evidence,
        )

    query_process = _query_global
    query_authentication = _query_global
    query_network = _query_global
    query_socket = _query_global
    query_file = _query_global
    query_service = _query_global
    query_package = _query_global
    query_asset = _query_global
    query_extension = _query_global

    def get_activities(self, tenant_id, activity_refs):
        records = []
        for reference in activity_refs:
            parts = split_reference(reference)
            if parts is None:
                raise DataAccessError("Activity reference must identify its source")
            partition, source, raw_id = parts
            value = self._store.get_activity(partition, raw_id)
            records.append(_activity(value) if value is not None and value.source_system == source
                           and self._is_visible(value) else None)
        return records

    def get_raw_record(self, tenant_id, activity_ref):
        activity = self.get_activities(tenant_id, [activity_ref])[0]
        if activity is None:
            return None
        partition, source, raw_record = split_reference(activity.raw_record_ref)
        payload = self._store.get_raw_payload(partition, raw_record)
        return ActivityRawRecord(activity=activity, payload=payload) if payload is not None else None

    def search_entities(self, query: SearchEntitiesInput) -> EntitySearchResult:
        """Discover source-qualified entities without applying run or case filters."""
        from ...contracts import EntityIdentity

        query = SearchEntitiesInput.model_validate(query)
        after = _decode_cursor(query.cursor) if query.cursor else None
        term = query.text.strip()
        parts = split_reference(term)
        needle = (parts[2] if parts else term).casefold()
        hits = {}
        rows = self._store.connection.execute(
            "SELECT tenant_id, payload_json FROM entity_identities ORDER BY tenant_id, entity_id"
        ).fetchall()
        for row in rows:
            partition = row["tenant_id"]
            identity = EntityIdentity.model_validate_json(row["payload_json"])
            if query.entity_type and identity.entity_type != query.entity_type:
                continue
            sources = sorted({alias.source_system for alias in identity.aliases})
            for source in sources:
                if self._visible_sources is not None and source not in self._visible_sources:
                    continue
                aliases = sorted(alias.source_id for alias in identity.aliases if alias.source_system == source)
                key = (partition, source, identity.entity_id, "")
                if after is not None and key <= after:
                    continue
                observations = self._source_observations(partition, source, identity.entity_id)
                snapshots = self._source_snapshots(partition, source, identity.entity_id)
                attrs = self._consistent_attributes([*observations, *snapshots])
                haystack = json.dumps(
                    [identity.entity_id, aliases, [item.attributes for item in [*observations, *snapshots]]],
                    ensure_ascii=False, default=str,
                ).casefold()
                if needle and needle not in haystack:
                    continue
                hits[key] = EntitySearchHit(
                    entity_ref=qualify(partition, source, identity.entity_id),
                    entity_type=identity.entity_type, display_name=aliases[0] if aliases else identity.entity_id,
                    source_system=source, source_partition=partition, attributes=attrs,
                    observation_count=len(observations), snapshot_count=len(snapshots),
                )
        keys = sorted(hits)
        page = keys[:query.limit]
        return EntitySearchResult(
            entities=[hits[key] for key in page],
            next_cursor=_encode_cursor(page[-1]) if len(keys) > query.limit and page else None,
        )

    def _source_observations(self, partition, source, entity_id):
        from ...contracts import EntityIdentity

        rows = self._store.connection.execute(
            "SELECT activity_id, observed_at, payload_json FROM entity_observations "
            "WHERE tenant_id=? AND source_system=? AND entity_id=?",
            (partition, source, entity_id),
        ).fetchall()
        observations = []
        for row in rows:
            projected = EntityIdentity.model_validate_json(row["payload_json"])
            observed = datetime.fromisoformat(row["observed_at"].replace("Z", "+00:00"))
            observations.append(EntityObservation(
                activity_ref=qualify(partition, source, row["activity_id"]),
                observed_at=observed, source_system=source, attributes=dict(projected.attributes),
            ))
        return sorted(observations, key=lambda item: (_utc(item.observed_at), split_reference(item.activity_ref)[2]))

    def _source_snapshots(self, partition, source, entity_id):
        rows = self._store.connection.execute(
            "SELECT source_record_id, payload_json FROM entity_snapshots "
            "WHERE tenant_id=? AND source_system=? AND entity_id=? ORDER BY source_record_id",
            (partition, source, entity_id),
        ).fetchall()
        return [EntitySnapshot(source_system=source, source_record_id=row["source_record_id"],
                               attributes=json.loads(row["payload_json"])) for row in rows]

    def list_entity_snapshots(self, entity_ref, *, limit=20, cursor=None):
        identity = self.resolve_entity("", entity_ref)
        if identity is None:
            raise DataAccessError("Unknown entity reference")
        partition, source, entity_id = split_reference(identity.entity_id)
        snapshots = self._source_snapshots(partition, source, entity_id)
        if cursor:
            after = _decode_cursor(cursor)
            snapshots = [item for item in snapshots
                         if (partition, source, entity_id, item.source_record_id) > after]
        page = snapshots[:limit]
        next_cursor = _encode_cursor((partition, source, entity_id, page[-1].source_record_id)) \
            if len(snapshots) > limit and page else None
        return EntitySnapshotPage(snapshots=page, next_cursor=next_cursor)

    def find_entity_alerts(self, entity_ref, *, limit=20, cursor=None):
        """Find host-name matches as clues; this does not assert identity."""
        from ...contracts.situational_awareness import QueryPage, UnknownFileAlert
        from .alert_store import SQLiteAlertStore

        identity = self.resolve_entity("", entity_ref)
        if identity is None:
            raise DataAccessError("Unknown entity reference")
        if identity.entity_type != "host":
            return QueryPage[UnknownFileAlert](records=[], next_cursor=None)
        hosts = [parts[2] if (parts := split_reference(alias.source_id)) else alias.source_id
                 for alias in identity.aliases]
        if not hosts:
            return QueryPage[UnknownFileAlert](records=[], next_cursor=None)
        store = SQLiteAlertStore(self._store.path)
        try:
            return store.search_alerts(host_refs=hosts, limit=limit, cursor=cursor)
        finally:
            store.close()

    @staticmethod
    def _consistent_attributes(observations):
        values = {}
        for item in observations:
            for key, value in item.attributes.items():
                marker = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
                values.setdefault(key, {})[marker] = value
        return {key: next(iter(items.values())) for key, items in values.items() if len(items) == 1}

    def list_entity_observations(self, entity_ref, *, limit=20, cursor=None):
        identity = self.resolve_entity("", entity_ref)
        if identity is None:
            raise DataAccessError("Unknown entity reference")
        partition, source, entity_id = split_reference(identity.entity_id)
        observations = self._source_observations(partition, source, entity_id)
        if cursor:
            after = _decode_cursor(cursor)
            observations = [item for item in observations if (
                _utc(item.observed_at).isoformat(), partition, source, split_reference(item.activity_ref)[2]
            ) > after]
        page = observations[:limit]
        next_cursor = None
        if len(observations) > limit and page:
            last = page[-1]
            next_cursor = _encode_cursor((
                _utc(last.observed_at).isoformat(), partition, source, split_reference(last.activity_ref)[2],
            ))
        return EntityObservationPage(observations=page, next_cursor=next_cursor)

    def resolve_entity(self, tenant_id, entity_ref):
        requested = split_reference(entity_ref)
        rows = self._store.connection.execute(
            "SELECT tenant_id, payload_json FROM entity_identities ORDER BY tenant_id, entity_id"
        ).fetchall()
        matches = {}
        from ...contracts import EntityIdentity
        for row in rows:
            partition = row["tenant_id"]
            identity = EntityIdentity.model_validate_json(row["payload_json"])
            if requested and requested[0] != partition:
                continue
            raw = requested[2] if requested else entity_ref
            for alias in identity.aliases:
                source = alias.source_system
                if self._visible_sources is not None and source not in self._visible_sources:
                    continue
                if requested and requested[1] != source:
                    continue
                if identity.entity_id != raw and alias.source_id != raw:
                    continue
                matches[(partition, source, identity.entity_id)] = identity
        if not matches:
            return None
        if len(matches) > 1:
            choices = [qualify(partition, source, ident) for partition, source, ident in matches]
            raise AmbiguousEntityReference("Ambiguous entity reference; select a source-qualified reference: "
                                  + ", ".join(choices))
        (partition, source, _), identity = next(iter(matches.items()))
        # Legacy storage merged attributes for equal entity IDs across source
        # systems. Their provenance is no longer recoverable; do not attach
        # another source's values to this source-specific identity.
        mixed_sources = len({alias.source_system for alias in identity.aliases}) > 1
        observations = self._source_observations(partition, source, identity.entity_id)
        snapshots = self._source_snapshots(partition, source, identity.entity_id)
        attributes = (self._consistent_attributes([*observations, *snapshots]) if snapshots
                      else {} if mixed_sources else self._consistent_attributes(observations)
                      if observations else dict(identity.attributes))
        if attributes.get("host_ref"):
            attributes["host_ref"] = qualify(partition, source, str(attributes["host_ref"]))
        return identity.model_copy(update={
            "entity_id": qualify(partition, source, identity.entity_id),
            "aliases": [alias.model_copy(update={"source_id": qualify(partition, source, alias.source_id)})
                        for alias in identity.aliases if alias.source_system == source],
            "attributes": attributes,
            "resolution_confidence": min(identity.resolution_confidence, 0.6) if mixed_sources else identity.resolution_confidence,
            "valid_from": None if mixed_sources else identity.valid_from,
            "valid_to": None if mixed_sources else identity.valid_to,
        })

    def find_alias_candidates(self, tenant_id, entity_ref, *, limit=50, cursor=None):
        """Find equal source aliases without declaring cross-source identity."""
        identity = self.resolve_entity(tenant_id, entity_ref)
        if identity is None:
            return [], None
        selected = split_reference(identity.entity_id)
        aliases = {
            parts[2]
            for alias in identity.aliases
            if (parts := split_reference(alias.source_id)) is not None
        }
        if not aliases:
            return [], None
        from ...contracts import EntityIdentity

        rows = self._store.connection.execute(
            "SELECT tenant_id, payload_json FROM entity_identities ORDER BY tenant_id, entity_id"
        ).fetchall()
        candidates = {}
        for row in rows:
            partition = row["tenant_id"]
            other = EntityIdentity.model_validate_json(row["payload_json"])
            if other.entity_type != identity.entity_type:
                continue
            for alias in other.aliases:
                source = alias.source_system
                if self._visible_sources is not None and source not in self._visible_sources:
                    continue
                if alias.source_id not in aliases:
                    continue
                if selected == (partition, source, other.entity_id):
                    continue
                key = (partition, source, other.entity_id, alias.source_id)
                candidates[key] = SourceAliasCandidate(
                    entity_ref=qualify(partition, source, other.entity_id),
                    alias_ref=qualify(partition, source, alias.source_id),
                    source_system=source,
                    source_partition=partition,
                    matched_alias=alias.source_id,
                )
        keys = sorted(candidates)
        if cursor:
            after = _decode_cursor(cursor)
            keys = [key for key in keys if key > after]
        page = keys[:limit]
        next_cursor = _encode_cursor(page[-1]) if len(keys) > limit and page else None
        return [candidates[key] for key in page], next_cursor

    def find_relations(self, tenant_id, entity_id, direction="both"):
        parts = split_reference(entity_id)
        if parts is None:
            identity = self.resolve_entity(tenant_id, entity_id)
            if identity is None:
                return []
            parts = split_reference(identity.entity_id)
        partition, source, raw_id = parts
        if self._visible_sources is not None and source not in self._visible_sources:
            return []
        results = []
        for relation in self._store.find_relations(partition, raw_id, direction):
            if not relation.supporting_activity_refs:
                raise DataAccessError("Cannot attribute legacy relation without supporting activity")
            matching = []
            for ref in relation.supporting_activity_refs:
                activity = self._store.get_activity(partition, ref)
                if activity is None:
                    raise DataAccessError("Cannot attribute legacy relation with missing supporting activity")
                if activity.source_system == source:
                    matching.append(qualify(partition, source, ref))
            if not matching:
                continue
            results.append(relation.model_copy(update={
                "relation_id": qualify(partition, source, relation.relation_id),
                "source_entity_ref": qualify(partition, source, relation.source_entity_ref),
                "target_entity_ref": qualify(partition, source, relation.target_entity_ref),
                "supporting_activity_refs": matching,
            }))
        return results

    def list_entity_timeline(self, query):
        refs = set()
        for ref in query.entity_refs:
            if split_reference(ref) is not None:
                refs.add(ref)
            identity = self.resolve_entity(query.tenant_id, ref)
            if identity is not None:
                refs.add(identity.entity_id)
                refs.update(alias.source_id for alias in identity.aliases)
        rows = self._store.connection.execute(
            "SELECT payload_json FROM normalized_activities ORDER BY observed_at, tenant_id, source_system, activity_id"
        ).fetchall()
        values = []
        for row in rows:
            original = _read_activity(row["payload_json"])
            if not self._is_visible(original):
                continue
            activity = _activity(original)
            activity_refs = set(activity.subject_refs) | set(activity.actor_refs) | set(activity.target_refs)
            activity_refs.update(
                value for field in _REF_FIELDS
                if isinstance((value := getattr(activity, field, None)), str) and value
            )
            if not refs.intersection(activity_refs):
                continue
            if query.host_refs and getattr(activity, "host_ref", None) not in query.host_refs and getattr(original, "host_ref", None) not in query.host_refs:
                continue
            if query.start_time and _utc(activity.observed_at) < _utc(query.start_time):
                continue
            if query.end_time and _utc(activity.observed_at) > _utc(query.end_time):
                continue
            values.append(activity)
        values.sort(key=_key)
        if query.cursor:
            cursor = _decode_cursor(query.cursor)
            values = [item for item in values if _key(item) > cursor]
        has_more = len(values) > query.limit
        values = values[:query.limit]
        next_cursor = _encode_cursor(_key(values[-1])) if has_more and values else None
        return EntityTimelinePage(activities=values, next_cursor=next_cursor)
