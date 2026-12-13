"""Local normalized alert storage behind the situational-awareness port.

This adapter stores caller-supplied records only; it does not fabricate alerts
or query an upstream system. It can be injected into the composite data port
as ``alerts=store.query_alerts``.
"""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from ...contracts.situational_awareness import AlertQuery, QueryPage, UnknownFileAlert
from ..ports.evidence_query import DataAccessError

_MISSING_TIME = "9999-12-31T23:59:59.999999+00:00"


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _time_key(value: datetime) -> str:
    return _utc(value).isoformat(timespec="microseconds")


def _encode_cursor(key: tuple[str, str, str, str]) -> str:
    raw = json.dumps(key, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(value: str) -> tuple[str, str, str, str]:
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, list) or len(data) != 4 or not all(isinstance(x, str) for x in data):
            raise ValueError("invalid cursor")
        return data[0], data[1], data[2], data[3]
    except (ValueError, TypeError, UnicodeError) as error:
        raise DataAccessError("Invalid alert query cursor") from error


class SQLiteAlertStore:
    """Persist normalized alerts with optional filters and keyset queries.

    Unknown detection times remain queryable without a time filter, but are
    excluded when a time filter is supplied because their inclusion cannot be
    established. Queries without a time filter have no artificial lookback.
    """

    def __init__(self, path: Path | str, *, check_same_thread: bool = True):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(str(self.path), check_same_thread=check_same_thread)
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.executescript("""
                CREATE TABLE IF NOT EXISTS security_alerts (
                    tenant_id TEXT NOT NULL,
                    source_system TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    host_ref TEXT NOT NULL,
                    detected_at TEXT,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, source_system, source_record_id)
                );
                CREATE INDEX IF NOT EXISTS idx_security_alerts_tenant_host_time
                    ON security_alerts(tenant_id, host_ref, detected_at);
            """)
            self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def upsert_alert(self, alert: UnknownFileAlert) -> None:
        """Store one validated source record, updating the same source identity."""
        detected_at = _utc(alert.detected_at) if alert.detected_at else None
        normalized = alert.model_copy(update={"detected_at": detected_at})
        with self._lock, self._connection:
            self._connection.execute(
                """INSERT INTO security_alerts
                   (tenant_id, source_system, source_record_id, host_ref, detected_at, payload_json)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT (tenant_id, source_system, source_record_id) DO UPDATE SET
                     host_ref=excluded.host_ref, detected_at=excluded.detected_at,
                     payload_json=excluded.payload_json""",
                (normalized.tenant_id, normalized.source_system, normalized.source_record_id,
                 normalized.host_ref, _time_key(detected_at) if detected_at else None,
                 normalized.model_dump_json()),
            )

    def query_alerts(self, query: AlertQuery) -> QueryPage[UnknownFileAlert]:
        """Implement the existing port, treating its scope as search filters."""
        return self.search_alerts(
            host_refs=query.scope.host_ids,
            start_time=query.scope.start_time, end_time=query.scope.end_time,
            limit=query.limit, cursor=query.cursor,
        )

    def search_alerts(
        self, *, tenant_id: str | None = None, host_refs: list[str] | None = None,
        start_time: datetime | None = None, end_time: datetime | None = None,
        limit: int = 200, cursor: str | None = None,
    ) -> QueryPage[UnknownFileAlert]:
        """Search stored alerts without mandatory tenant, host or time filters.

        Filters select records; this storage API is not an authorization layer.
        The composite port passes its scope fields as optional search filters.
        """
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        if start_time and end_time and _utc(start_time) > _utc(end_time):
            raise ValueError("start_time cannot be after end_time")
        hosts = list(dict.fromkeys(host_refs or []))
        predicates: list[str] = []
        params: list[object] = []
        if tenant_id is not None:
            predicates.append("tenant_id = ?")
            params.append(tenant_id)
        if hosts:
            predicates.append(f"host_ref IN ({','.join('?' for _ in hosts)})")
            params.extend(hosts)
        if start_time is not None:
            predicates.append("detected_at >= ?")
            params.append(_time_key(start_time))
        if end_time is not None:
            predicates.append("detected_at <= ?")
            params.append(_time_key(end_time))
        order_time = f"COALESCE(detected_at, '{_MISSING_TIME}')"
        if cursor:
            cursor_time, cursor_source, cursor_id, cursor_tenant = _decode_cursor(cursor)
            predicates.append(f"({order_time}, source_system, source_record_id, tenant_id) > (?, ?, ?, ?)")
            params.extend((cursor_time, cursor_source, cursor_id, cursor_tenant))
        where = f"WHERE {' AND '.join(predicates)} " if predicates else ""
        sql = ("SELECT payload_json, detected_at, source_system, source_record_id "
               f", tenant_id FROM security_alerts {where}"
               f"ORDER BY {order_time}, source_system, source_record_id, tenant_id LIMIT ?")
        params.append(limit + 1)
        with self._lock:
            rows = self._connection.execute(sql, params).fetchall()
        page = rows[:limit]
        next_cursor = None
        if len(rows) > limit:
            last = page[-1]
            next_cursor = _encode_cursor((last["detected_at"] or _MISSING_TIME,
                                          last["source_system"], last["source_record_id"],
                                          last["tenant_id"]))
        return QueryPage[UnknownFileAlert](
            records=[UnknownFileAlert.model_validate_json(row["payload_json"]) for row in page],
            next_cursor=next_cursor,
        )
