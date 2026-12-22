"""调查结束后，按同一台主机、同一时间段、不加其他条件再查一遍，留作对照。

用的是调查当时的同一个数据接口，所以换成外部数据源也能看出漏查。
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone
import time
from typing import Any

from ..contracts import (
    AssetActivityQuery, AuthenticationActivityQuery, ExtensionActivityQuery, FileActivityQuery,
    NetworkActivityQuery, PackageActivityQuery, ProcessActivityQuery, Scope, ServiceActivityQuery,
    SocketActivityQuery,
)
from ..data_foundation.ports import InvestigationDataPort
from ..data_foundation.ports.evidence_query import UnsupportedDataQuery
from ..trajectory_review import StoredRecord
from ..trajectory_review.facts import plain_ref

ARTIFACT_TYPE = "comparison_records"
MAX_HOSTS = 5
MAX_PER_TYPE = 1000
TIME_LIMIT_SECONDS = 60.0
_MARGIN = timedelta(hours=1)
_QUERIES = {
    "process": ProcessActivityQuery, "network": NetworkActivityQuery, "socket": SocketActivityQuery,
    "file": FileActivityQuery, "service": ServiceActivityQuery, "package": PackageActivityQuery,
    "asset": AssetActivityQuery, "authentication": AuthenticationActivityQuery,
    "extension": ExtensionActivityQuery,
}
TYPE_LABELS = {
    "process": "进程", "network": "网络连接", "socket": "网络收发", "file": "文件变更", "service": "系统服务",
    "package": "软件包", "asset": "资产信息", "authentication": "登录", "extension": "其他记录",
}


def _when(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _looked_at(events: Iterable[dict[str, Any]]) -> tuple[list[str], datetime | None, datetime | None]:
    """这次调查看过哪些主机、哪段时间。"""

    asked: list[str] = []
    answered: list[str] = []
    starts: list[datetime] = []
    ends: list[datetime] = []
    for details in events:
        if details.get("kind") != "tool":
            continue
        arguments = details.get("arguments") or {}
        asked.extend(str(host) for host in arguments.get("host_refs") or [])
        if start := _when(arguments.get("start_time")):
            starts.append(start)
        if end := _when(arguments.get("end_time")):
            ends.append(end)
        result = details.get("result")
        rows = (result.get("activities") or []) if isinstance(result, dict) else []
        for row in rows:
            if observed := _when(row.get("observed_at")):
                starts.append(observed - _MARGIN)
                ends.append(observed + _MARGIN)
            if row.get("host_ref"):
                answered.append(str(row["host_ref"]))
    hosts = list(dict.fromkeys(asked or answered))[:MAX_HOSTS]
    start, end = min(starts, default=None), max(ends, default=None)
    if start and end and start > end:
        start, end = end, start
    return hosts, start, end


def _plain(value: Any) -> Any:
    if isinstance(value, str):
        return plain_ref(value)
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    return value


def collect_comparison(
    data: InvestigationDataPort,
    events: Iterable[dict[str, Any]],
    *,
    tenant_id: str,
    case_id: str,
    run_id: str,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any] | None:
    """events 为事件详情。没有查过任何主机时返回 None，不去整库扫描。"""

    hosts, start, end = _looked_at(events)
    if not hosts:
        return None
    deadline = clock() + TIME_LIMIT_SECONDS
    records: dict[str, dict[str, Any]] = {}
    failed: list[str] = []
    partial: list[str] = []
    for kind, query_type in _QUERIES.items():
        cursor, count = None, 0
        while True:
            if clock() > deadline:
                (partial if count else failed).append(kind)
                break
            try:
                page = getattr(data, f"query_{kind}")(query_type(
                    tenant_id=tenant_id, case_id=case_id, source_identity="trajectory-review", run_id=run_id,
                    query_id=f"comparison-{kind}-{count}", scope=Scope(host_ids=hosts), host_refs=hosts,
                    start_time=start, end_time=end, limit=MAX_PER_TYPE - count, cursor=cursor))
            except UnsupportedDataQuery:
                break  # 数据源没有这类数据，调查时同样查不到，不算漏查
            except Exception:  # 对照只是旁证：一类查不出来不影响其他类
                (partial if count else failed).append(kind)
                break
            for activity in page.activities:
                payload = _plain(activity.model_dump(mode="json"))
                observed = _when(payload["observed_at"])
                records.setdefault(payload["activity_id"], {
                    "activity_id": payload["activity_id"], "activity_type": kind,
                    "observed_at": observed.astimezone(timezone.utc).isoformat() if observed else "",
                    "source_system": payload.get("source_system") or "",
                    "source_record_id": payload.get("source_record_id") or payload["activity_id"],
                    "host_ref": payload.get("host_ref") or "", "payload": payload,
                })
            count += len(page.activities)
            following = page.execution_boundary.next_cursor
            if not following:
                break
            if count >= MAX_PER_TYPE or following == cursor:
                partial.append(kind)
                break
            cursor = following
    return {
        "hosts": hosts, "start_time": start.isoformat() if start else None,
        "end_time": end.isoformat() if end else None,
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "failed": failed, "partial": partial,
        "records": sorted(records.values(), key=lambda item: item["observed_at"]),
    }


def stored_records(comparison: dict[str, Any]) -> list[StoredRecord]:
    return [StoredRecord(**item) for item in comparison["records"]]


def comparison_notes(comparison: dict[str, Any]) -> list[str]:
    notes = []
    for key, tail in (("failed", "没能对照成功，这几类有没有漏查看不出来。"),
                      ("partial", "的记录太多，只对照了一部分，可能还有没列出来的漏查。")):
        if comparison[key]:
            notes.append(f"“{'、'.join(TYPE_LABELS[kind] for kind in comparison[key])}”{tail}")
    return notes
