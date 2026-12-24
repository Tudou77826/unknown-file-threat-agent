"""Synthetic, read-only provider. This package can live outside the host checkout."""
from datetime import datetime, timedelta, timezone

from threat_agent.plugins.v1 import (
    ActivityPage, ActivityRawRecord, ActivityRequest, ActivitySummary, AlertKey, AlertQuery,
    DataAccessError, DataProvider, FileActivity, FileActivityQuery, FileHash, PluginContext,
    QueryPage, SituationalAwarenessDataAdapter, UnknownFileAlert, build_activity_result,
)


def _page(rows, limit, cursor):
    offset = int(cursor or 0)
    if not 0 <= offset <= len(rows):
        raise DataAccessError("Invalid cursor")
    end = offset + limit
    return rows[offset:end], str(end) if end < len(rows) else None


def _within(when, start, end):
    return (not start or start <= when) and (not end or when <= end)


class Reader:
    def __init__(self, tenant):
        self.tenant = tenant
        self.alerts, self.rows = [], []
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for i, label in enumerate(("报表/甲", "报表/乙")):
            when = base + timedelta(hours=i)
            path = f"/srv/reports/part-{i}.csv"
            self.alerts.append(UnknownFileAlert(
                tenant_id=tenant, source_system="training", source_record_id=label,
                host_ref="report-host", file_path=path, detected_at=when,
                file_hash=FileHash(algorithm="sha256", digest="a" * 64),
            ))
            for j, op in enumerate(("create", "write")):
                key = f"file-{i}-{j}"
                at = when + timedelta(seconds=j)
                self.rows.append(FileActivity(
                    tenant_id=tenant, activity_id=key, source_system="training",
                    source_record_id=key, source_identity="training", raw_record_ref=f"raw/{key}",
                    normalizer_version="1", observed_at=at, ingested_at=at,
                    subject_refs=["report-host", f"file-{i}"], host_ref="report-host",
                    file_ref=f"file-{i}", path=path, content_digest="a" * 64, operation=op,
                    extension={"source_event_type": "file_change"},
                ))

    def _check(self, tenant):
        if tenant != self.tenant:
            raise DataAccessError("Unexpected tenant")

    def query_alerts(self, query: AlertQuery):
        self._check(query.tenant_id)
        scope = query.scope
        rows = [a for a in self.alerts if (not scope.host_ids or a.host_ref in scope.host_ids)
                and _within(a.detected_at, scope.start_time, scope.end_time)]
        items, cursor = _page(rows, query.limit, query.cursor)
        return QueryPage[UnknownFileAlert](records=items, next_cursor=cursor)

    def get_alert(self, key: AlertKey):
        self._check(key.tenant_id)
        return next((a for a in self.alerts if a.source_system == key.source_system
                     and a.source_record_id == key.source_record_id), None)

    def _related(self, tenant, alert):
        self._check(tenant)
        return [row for row in self.rows if not alert or (
            row.host_ref == alert.host_ref and row.path == alert.file_path
        )]

    def summarize(self, tenant_id, alert):
        rows = self._related(tenant_id, alert)
        return [ActivitySummary(activity_type="file", count=len(rows),
                                first=rows[0].observed_at, last=rows[-1].observed_at)] if rows else []

    def activities(self, request: ActivityRequest):
        rows = [row for row in self._related(request.tenant_id, request.alert)
                if request.activity_type in (None, "file")
                and request.text.casefold() in " ".join((
                    row.operation, row.path, row.host_ref, row.activity_id,
                )).casefold()]
        start = (request.page - 1) * request.page_size
        return ActivityPage(records=rows[start:start + request.page_size], total=len(rows))

    def query_file(self, query: FileActivityQuery):
        self._check(query.tenant_id)
        rows = [row for row in self.rows
                if _within(row.observed_at, query.start_time, query.end_time)
                and (not query.host_refs or row.host_ref in query.host_refs)
                and (not query.entity_refs or set(row.subject_refs).intersection(query.entity_refs))
                and (not query.file_refs or row.file_ref in query.file_refs)
                and (not query.process_refs or row.acting_process_ref in query.process_refs)
                and (not query.paths or row.path in query.paths)
                and (not query.operations or row.operation in query.operations)
                and (not query.source_event_types or "file_change" in query.source_event_types)]
        items, cursor = _page(rows, query.limit, query.cursor)
        return build_activity_result(query, items, source_identity="training", next_cursor=cursor)

    def get_activities(self, tenant_id, activity_refs):
        self._check(tenant_id)
        index = {row.activity_id: row for row in self.rows}
        return [index.get(key) for key in activity_refs]

    def get_raw_record(self, tenant_id, activity_ref):
        row, = self.get_activities(tenant_id, [activity_ref])
        if row:
            return ActivityRawRecord(activity=row, payload={
                "id": row.source_record_id, "action": row.operation, "path": row.path,
            })


def connect(context: PluginContext) -> DataProvider:
    reader = Reader(context.tenant_id)
    data = SituationalAwarenessDataAdapter(activities=reader, alerts=reader.query_alerts)
    return DataProvider(data=data, browser=reader)
