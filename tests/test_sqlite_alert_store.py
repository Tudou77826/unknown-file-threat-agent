from datetime import datetime, timedelta, timezone

import pytest

from threat_agent.contracts import AlertQuery, Scope, UnknownFileAlert
from threat_agent.data_foundation import (
    DataAccessError, SQLiteAlertStore, SituationalAwarenessDataAdapter,
)


NOW = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)


def alert(record_id, *, tenant="tenant-a", host="host-a", detected_at=NOW, source="edr"):
    return UnknownFileAlert(
        tenant_id=tenant, source_system=source, source_record_id=record_id,
        host_ref=host, detected_at=detected_at, file_path="/tmp/file",
    )


def query(*, tenant="tenant-a", hosts=None, start=None, end=None, limit=10, cursor=None):
    return AlertQuery(
        tenant_id=tenant, scope=Scope(host_ids=hosts or ["host-a"], start_time=start, end_time=end),
        limit=limit, cursor=cursor,
    )


def test_local_store_roundtrip_unbounded_history_and_composition(tmp_path):
    store = SQLiteAlertStore(tmp_path / "data.sqlite")
    try:
        store.upsert_alert(alert("old", detected_at=NOW - timedelta(days=90)))
        store.upsert_alert(alert("new"))
        store.upsert_alert(alert("unknown", detected_at=None))
        adapter = SituationalAwarenessDataAdapter(alerts=store.query_alerts)
        page = adapter.query_alerts(query())
        assert [a.source_record_id for a in page.records] == ["old", "new", "unknown"]
        limited = adapter.query_alerts(query(start=NOW - timedelta(hours=1), end=NOW))
        assert [a.source_record_id for a in limited.records] == ["new"]
    finally:
        store.close()


def test_host_filter_and_cross_partition_query_are_persistent(tmp_path):
    path = tmp_path / "data.sqlite"
    store = SQLiteAlertStore(path)
    try:
        store.upsert_alert(alert("one"))
        store.upsert_alert(alert("one", host="host-b"))
        store.upsert_alert(alert("one", tenant="tenant-b"))
        assert [item.tenant_id for item in store.query_alerts(query()).records] == ["tenant-b"]
        assert len(store.query_alerts(query(hosts=["host-b"])).records) == 1
        assert len(store.query_alerts(query(tenant="tenant-b")).records) == 1
    finally:
        store.close()
    reopened = SQLiteAlertStore(path)
    try:
        assert reopened.query_alerts(query(hosts=["host-b"])).records[0].source_record_id == "one"
    finally:
        reopened.close()


def test_keyset_pagination_preserves_equal_timestamps_and_unknown_time(tmp_path):
    store = SQLiteAlertStore(tmp_path / "data.sqlite")
    try:
        for item in (alert("c"), alert("a"), alert("b"), alert("unknown", detected_at=None)):
            store.upsert_alert(item)
        cursor = None
        result = []
        while True:
            page = store.query_alerts(query(limit=2, cursor=cursor))
            result.extend(item.source_record_id for item in page.records)
            cursor = page.next_cursor
            if cursor is None:
                break
        assert result == ["a", "b", "c", "unknown"]
        with pytest.raises(DataAccessError, match="cursor"):
            store.query_alerts(query(cursor="not valid!"))
    finally:
        store.close()


def test_time_offsets_are_normalized_before_comparison(tmp_path):
    store = SQLiteAlertStore(tmp_path / "data.sqlite")
    try:
        local = NOW.astimezone(timezone(timedelta(hours=8)))
        store.upsert_alert(alert("offset", detected_at=local))
        assert len(store.query_alerts(query(start=NOW, end=NOW)).records) == 1
    finally:
        store.close()


def test_unfiltered_local_search_spans_tenants_hosts_and_history_with_stable_pages(tmp_path):
    store = SQLiteAlertStore(tmp_path / "data.sqlite")
    try:
        store.upsert_alert(alert("old", detected_at=NOW - timedelta(days=100)))
        store.upsert_alert(alert("same", tenant="tenant-a", host="host-a"))
        store.upsert_alert(alert("same", tenant="tenant-b", host="host-b"))
        cursor = None
        seen = []
        while True:
            page = store.search_alerts(limit=1, cursor=cursor)
            seen.extend((a.tenant_id, a.host_ref, a.source_record_id) for a in page.records)
            cursor = page.next_cursor
            if cursor is None:
                break
        assert seen == [("tenant-a", "host-a", "old"),
                        ("tenant-a", "host-a", "same"),
                        ("tenant-b", "host-b", "same")]
        assert len(store.search_alerts(host_refs=["host-b"]).records) == 1
    finally:
        store.close()
