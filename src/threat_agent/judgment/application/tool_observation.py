"""Deterministic tool-result downsizing for prompt context.

``brief_result`` keeps only the fields that carry investigation signal
(executable, command line, endpoints, relations, …) and drops raw large blobs
before tool history re-enters the model context. Round-level narrative is
emitted by the runtime's LLM bridge, not here.
"""

from __future__ import annotations

import json
from typing import Any

_SYSTEM_PROMPT = (
    "你是安全调查的观察记录助手。基于一轮调查中多次数据查询返回的结果，用一句简洁的中文"
    "描述这一轮调查实际查到了什么。只陈述事实（谁、对什么、做了什么），不推断恶意，"
    "不评价，不给出结论。不要罗列 ID。"
)

# Fields worth surfacing per activity type when briefing the model.
# ``activity_id`` is deliberately first: downstream tools (get_raw_records,
# calculate_activity_metrics) require the planner to quote activity IDs
# verbatim, so downsizing must never strip the identifiers it needs. Dropping
# them made the model invent IDs by pattern and get rejected every round.
# 2026-10-10 r11/r11c 实测：决定性证据（提权 uid/euid、时间戳快照、部署
# 台账状态）只存在于活动的 extension 附件里，摘要投影整体丢弃 extension
# 后模型永远看不到——setuid 案的"非特权用户执行 root 程序"半事实丢失。
# 摘要按白名单透出这些键；文件内容类给截断预览，全文走 get_raw_records。
_EXTENSION_DATA_KEYS = (
    "uid", "euid",
    "modify_time", "change_time", "birth_time", "access_time",
    "registered", "registry_available", "owns_file", "package",
    "approved", "remote_ip",
    "receipt_id", "upload_sha256", "upload_size", "received_at", "evidence_note",
    "remote_port", "session_id", "request_id", "task_id", "service_ref",
    "service_exec_path", "remote_endpoint_ref", "child_process_ref", "evidence_origin",
    "status", "account", "source", "target", "program", "valid_from", "valid_until", "endpoint",
)
_CONTENT_PREVIEW_CHARS = 200
_MAX_ACTIVITY_REFS = 20
_MAX_BRIEF_ACTIVITIES = 50


def _extension_hint(activity):
    extension = activity.get("extension")
    if not isinstance(extension, dict):
        return {}
    hint = {}
    if extension.get("source_event_type"):
        hint["source_event_type"] = extension["source_event_type"]
    source_refs = extension.get("source_reference_values")
    if isinstance(source_refs, dict) and source_refs:
        hint["source_reference_values"] = source_refs
    source_data = extension.get("source_data")
    if isinstance(source_data, dict):
        for key in _EXTENSION_DATA_KEYS:
            value = source_data.get(key)
            if value is not None:
                hint[key] = value
        content = source_data.get("content")
        if isinstance(content, (str, dict)) and content:
            preview = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, default=str)
            hint["content_preview"] = preview[:_CONTENT_PREVIEW_CHARS]
    if activity.get("activity_type") == "extension":
        payload = source_data if isinstance(source_data, dict) else {
            key: value for key, value in extension.items()
            if key not in {"source_event_type", "source_domain", "source_reference_values"}
        }
        encoded = json.dumps(payload, ensure_ascii=False, default=str)
        if len(encoded) <= 4000:
            hint["extension_data"] = payload
        else:
            hint["extension_data_preview"] = encoded[:4000]
            hint["extension_data_truncated"] = True
    return hint


_ACTIVITY_FIELDS = (
    "activity_id",
    "activity_type",
    "extension_schema",
    "observed_at",
    "source_system",
    "source_record_id",
    "operation",
    "outcome",
    "host_ref",
    "process_ref",
    "pid",
    "executable",
    "command_line",
    "parent_process_ref",
    "acting_process_ref",
    "executable_ref",
    "path",
    "content_digest",
    "protocol",
    "direction",
    "destination_endpoint_ref",
    "source_endpoint_ref",
    "socket_ref",
    "file_ref",
    "service_ref",
    "package_ref",
    "asset_ref",
    "repository",
    "signature_valid",
    "user_ref",
    "source_ip",
    "result",
)


def _reference_ids(references: Any) -> list[str]:
    """Extract citable reference IDs from a query result's evidence list."""

    if not isinstance(references, list):
        return []
    ids: list[str] = []
    for reference in references:
        if isinstance(reference, dict):
            value = reference.get("evidence_id") or reference.get("id")
            if value:
                ids.append(str(value))
        elif reference:
            ids.append(str(reference))
    return ids


def _activity_brief(activity: dict[str, Any]) -> dict[str, Any]:
    item = {key: activity[key] for key in _ACTIVITY_FIELDS if activity.get(key) is not None}
    for key in ("subject_refs", "actor_refs", "target_refs"):
        refs = activity.get(key)
        if isinstance(refs, list) and refs:
            item[key] = refs[:_MAX_ACTIVITY_REFS]
            if len(refs) > _MAX_ACTIVITY_REFS:
                item[f"{key}_truncated"] = True
    item.update(_extension_hint(activity))
    return item


def brief_result(result: Any) -> Any:
    """Downsize a tool result to its salient fields for context embedding.

    This is the deterministic "summary degradation" used by the planner when
    replaying tool history: it keeps only the fields that carry investigation
    signal (executable, command line, endpoints, relations, …) and drops raw
    large blobs. Returns the original value unchanged when the shape is not a
    known query result.
    """
    data = result.model_dump(mode="json") if hasattr(result, "model_dump") else result
    if not isinstance(data, dict):
        return data
    # Activity query result: surface only the salient fields per activity.
    activities = data.get("activities")
    if isinstance(activities, list):
        brief = []
        visible_ids = set()
        for activity in activities[:_MAX_BRIEF_ACTIVITIES]:
            if isinstance(activity, dict):
                brief.append(_activity_brief(activity))
                visible_ids.add(activity.get("activity_id"))
        references = [ref for ref in data.get("evidence_references") or []
                      if isinstance(ref, dict) and ref.get("evidence_id") and ref.get("activity_ref") in visible_ids]
        refs_by_activity = {}
        for ref in references:
            refs_by_activity.setdefault(ref["activity_ref"], []).append(ref["evidence_id"])
        for activity in brief:
            if activity.get("activity_id") in refs_by_activity:
                activity["evidence_ids"] = refs_by_activity[activity["activity_id"]]
        boundary = data.get("execution_boundary") or {}
        summary = {
            "returned_count": boundary.get("returned_count"),
            # The authoritative list of refs this run may cite downstream.
            "evidence_references": _reference_ids(references),
            "activities": brief,
        }
        if boundary.get("excluded_assessment_count"):
            summary["excluded_assessment_count"] = boundary["excluded_assessment_count"]
        if boundary:
            summary["applied_scope"] = boundary.get("applied_scope")
            summary["page_limit"] = boundary.get("page_limit")
            summary["next_cursor"] = boundary.get("next_cursor")
        if len(activities) > len(brief):
            summary["display_note"] = f"仅展示本页前{_MAX_BRIEF_ACTIVITIES}条活动及其证据引用；可使用较小 limit 重新查询并通过 next_cursor 翻页。"
        if not activities:
            summary["observation"] = "本次查询成功，当前页无记录；这本身不能证明相关行为未发生。"
            if boundary.get("excluded_assessment_count"):
                summary["observation"] = "本页仅含已排除的外部判断记录，没有可用于研判的行为活动。"
            scope = boundary.get("applied_scope") or {}
            filters = scope.get("filters") if isinstance(scope, dict) else {}
            if isinstance(filters, dict) and filters.get("extension_schemas"):
                summary["observation"] += "扩展类型按完整标识精确匹配；如果类型是猜测，可省略该条件后查询。"
        return summary
    # Entity identity and relations are investigation results too; dropping
    # them here makes the model unable to follow the discovered graph.
    timeline = data.get("timeline")
    if isinstance(timeline, list):
        brief = []
        for activity in timeline[:10]:
            if isinstance(activity, dict):
                brief.append(_activity_brief(activity))
        result = {
            "returned_count": data.get("returned_count"),
            "evidence_references": _reference_ids(data.get("evidence_references")),
            "timeline": brief,
            "next_cursor": data.get("next_cursor"),
            "identity": data.get("identity"),
            "source_alias_candidates": data.get("source_alias_candidates"),
            "source_alias_candidates_truncated": data.get("source_alias_candidates_truncated", False),
            "source_alias_candidates_next_cursor": data.get("source_alias_candidates_next_cursor"),
            "observations": data.get("observations"),
            "observations_next_cursor": data.get("observations_next_cursor"),
            "snapshots": data.get("snapshots"),
            "snapshots_next_cursor": data.get("snapshots_next_cursor"),
            "related_alerts": data.get("related_alerts"),
            "related_alerts_next_cursor": data.get("related_alerts_next_cursor"),
        }
        for key in ("resolved_relations", "candidate_relations", "out_of_scope_relations"):
            items = data.get(key)
            if isinstance(items, list):
                result[key] = items[:20]
                if len(items) > 20:
                    result[f"{key}_truncated"] = True
        if len(timeline) > len(brief):
            result["display_note"] = "仅展示本页前10条活动，其余活动未在此处展示。"
        return result
    return data
