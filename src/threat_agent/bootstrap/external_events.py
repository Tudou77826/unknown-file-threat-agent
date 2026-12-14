"""Read-only workbench projection for one installed data provider."""
from __future__ import annotations

import base64
from contextlib import closing, contextmanager
import json

from ..case_management.application.alert_intake import map_alert_to_payload
from ..case_management.application.intake import derive_case_id
from ..plugins.v1 import (
    ActivityPage, ActivityRequest, ActivitySummary, AlertKey, AlertQuery,
    QueryPage, Scope, UnknownFileAlert,
)
from ..shared.errors import SourceUnavailable


@contextmanager
def _reading():
    try:
        yield
    except Exception:
        # Adapter errors may contain SQL, connection strings or raw records.
        raise SourceUnavailable("外部数据源读取失败，请检查适配包与连接状态") from None


class ExternalEvents:
    def __init__(self, name, tenant, data, browser, runtime_store):
        self.name = name
        self.tenant = tenant
        self.data = data
        self.browser = browser
        self.runtime_store = runtime_store

    def _token(self, partition, source, record):
        key = [self.name, self.tenant, partition, source, record]
        return base64.urlsafe_b64encode(json.dumps(key, separators=(",", ":")).encode()).decode().rstrip("=")

    def _resolve(self, event_id):
        try:
            prefix, token = event_id.split(":", 1)
            provider, tenant, partition, source, record = json.loads(
                base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
            )
            if (prefix != "external" or provider != self.name or tenant != self.tenant
                    or not all(isinstance(x, str) and x for x in (partition, source, record))):
                raise ValueError
        except (ValueError, TypeError, RecursionError):
            raise KeyError("无效的外部告警") from None
        with _reading():
            alert = self.browser.get_alert(AlertKey(partition, source, record))
            if alert is not None:
                alert = UnknownFileAlert.model_validate(alert)
        if alert is None or self._token(
            alert.tenant_id, alert.source_system, alert.source_record_id
        ) != token:
            raise KeyError("找不到外部告警")
        return alert

    def scene_alert(self, event_id, alert_id):
        if event_id != "external:" + alert_id:
            raise KeyError("告警与场景不匹配")
        payload, reason = map_alert_to_payload(self._resolve(event_id), source_namespace=self.name)
        if payload is None:
            raise ValueError(reason)
        return payload

    def event_for_run(self, run_id):
        with closing(self.runtime_store()) as runtime:
            payload = runtime.get_artifact(self.tenant, run_id, "alert_payload") or {}
        context = payload.get("alert_context")
        if isinstance(context, dict) and context.get("provider") == self.name:
            key = context.get("source_partition"), payload.get("source"), context.get("source_record_id")
            if all(isinstance(item, str) and item for item in key):
                return "external:" + self._token(*key)
        return None

    def _history(self, cards):
        ids = [card["case_id"] for card in cards if card["case_id"]]
        with closing(self.runtime_store()) as runtime:
            history = runtime.case_history(self.tenant, ids)
        for card in cards:
            runs = history.get(card["case_id"], [])
            card.update(run_count=len(runs), latest_run_id=runs[0]["run_id"] if runs else "",
                        latest_status=runs[0]["status"] if runs else "")
        return history

    def _card(self, alert):
        token = self._token(alert.tenant_id, alert.source_system, alert.source_record_id)
        payload, reason = map_alert_to_payload(alert, source_namespace=self.name)
        case_id = derive_case_id(payload) if payload else ""
        reason = {
            "skipped_unsupported_hash": "缺少有效的 SHA-256，暂不能调查",
            "skipped_missing_field": "缺少文件路径，暂不能调查",
        }.get(reason, reason)
        return {
            "event_id": "external:" + token, "alert_id": token, "kind": "external_alert",
            "title": alert.source_record_id, "source_label": alert.source_system,
            "host": alert.host_ref, "file_path": alert.file_path or "未提供文件路径",
            "detected_at": alert.detected_at.isoformat() if alert.detected_at else None,
            "case_id": case_id, "blocked_reason": reason,
        }

    def read_cards(self, cursor, limit):
        query = AlertQuery(tenant_id=self.tenant, scope=Scope(host_ids=[]), limit=limit, cursor=cursor)
        with _reading():
            page = QueryPage[UnknownFileAlert].model_validate(self.data.query_alerts(query))
            if len(page.records) > limit or (page.next_cursor is not None and page.next_cursor in ("", cursor)):
                raise ValueError
            cards = [self._card(a) for a in page.records]
            if len({card["event_id"] for card in cards}) != len(cards):
                raise ValueError
        return cards, page.next_cursor

    def list_page(self, cursor, limit):
        cards, next_cursor = self.read_cards(cursor, limit)
        self._history(cards)
        return {"events": cards, "next_cursor": next_cursor}

    def detail(self, event_id):
        alert = self._resolve(event_id)
        card = self._card(alert)
        history = self._history([card])
        return {**card, "alert": alert.model_dump(mode="json"), "runs": history.get(card["case_id"], [])}

    def sources(self, event_id=None):
        alert = self._resolve(event_id) if event_id is not None else None
        with _reading():
            return [ActivitySummary.model_validate(row).model_dump(mode="json")
                    for row in self.browser.summarize(self.tenant, alert)]

    def activities(self, event_id, activity_type, q, page, page_size):
        alert = self._resolve(event_id) if event_id is not None else None
        page, page_size = max(1, page), max(1, min(100, page_size))
        request = ActivityRequest(self.tenant, alert, activity_type, q.strip(), page, page_size)
        with _reading():
            result = ActivityPage.model_validate(self.browser.activities(request))
            if len(result.records) > min(page_size, result.total) or any(
                activity_type and row.activity_type != activity_type
                for row in result.records
            ):
                raise ValueError
            return {
                "event_id": event_id, "page": page, "page_size": page_size,
                "total_filtered": result.total, "total_pages": (result.total + page_size - 1) // page_size,
                "records": [row.model_dump(mode="json") for row in result.records],
            }
