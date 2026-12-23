"""把一次调查的事件还原成一步一步的事实。这里只计算，不评价。"""

from __future__ import annotations

import base64
import binascii
from datetime import datetime, timezone
from difflib import SequenceMatcher
import json
import re
from typing import Any, Iterable

from .models import (
    CallFact, KnowledgeGiven, KnowledgeUse, PeerRun, RecordFact, ReviewFinding, SharedIdentity, StepFact, TrajectoryFacts,
)
from .records import StoredRecord, describe, process_names

MAX_MISSED_PER_CALL = 20
MAX_UNRELATED_RECORDS = 40
# 工具返回很多记录时，只有前面这些会给模型看（与 judgment 的 tool_observation 一致）
SHOWN_ACTIVITIES = 50
SHOWN_TIMELINE = 10
# 牵连进程太多的标识（如 systemd、/etc/passwd）不能说明两条记录有关系
MAX_LINKED_PROCESSES = 30
_SAME_SENTENCE = 0.8

TOOL_LABELS = {
    "query_process_activities": "查进程", "query_network_activities": "查网络连接",
    "query_socket_activities": "查网络收发", "query_file_activities": "查文件变更",
    "query_service_activities": "查系统服务", "query_package_activities": "查软件包",
    "query_asset_activities": "查资产信息", "query_authentication_activities": "查登录",
    "query_file_contents": "读文件内容", "query_extension_activities": "查其他记录", "query_related_alerts": "查相关告警",
    "search_entities": "搜索实体", "explore_entity": "展开实体",
    "get_raw_records": "读原始记录", "calculate_activity_metrics": "做统计",
    "lookup_attack_technique": "查攻击技术库", "consult_judgment_experience": "查研判经验",
    "interpret_telemetry_field": "查字段说明", "load_skill": "读调查技能",
}
# 只读资料，本来就不返回活动记录
READING_TOOLS = {"load_skill", "lookup_attack_technique", "consult_judgment_experience",
                 "interpret_telemetry_field"}
TYPE_TOOLS = {
    "process": "query_process_activities", "network": "query_network_activities",
    "socket": "query_socket_activities", "file": "query_file_activities",
    "service": "query_service_activities", "package": "query_package_activities",
    "asset": "query_asset_activities", "authentication": "query_authentication_activities",
    "extension": "query_extension_activities",
}
_IGNORED_ARGUMENTS = {"host_refs", "limit", "cursor", "include", "relation_direction",
                      "relation_cursor", "timeline_cursor", "candidate_cursor", "field_paths", "max_records",
                      "candidate_limit", "observation_limit", "snapshot_limit", "alert_limit"}
_ARGUMENT_LABELS = {
    "executable": "程序路径等于", "operations": "动作只要", "protocols": "协议只要",
    "process_refs": "只看", "file_refs": "只看文件", "entity_refs": "只看实体",
    "service_refs": "只看服务", "endpoint_refs": "只看地址", "socket_refs": "只看会话",
    "user_refs": "只看账号", "start_time": "时间从", "end_time": "时间到",
    "source_event_types": "来源类型只要", "extension_schemas": "扩展类型只要",
    "text": "关键词", "entity_type": "实体类型", "entity_ref": "实体", "alias_ref": "候选实体",
    "activity_refs": "指定记录", "operation": "统计方式", "skill_name": "技能", "query": "检索词",
    "results": "结果只要", "paths": "路径等于", "mentions": "提到",
}

_LEVEL_CLAIMS = {
    "confirmed_malicious": "结论写的是“确认恶意”", "likely_malicious": "结论写的是“很可能恶意”",
    "suspicious": "结论写的是“可疑”", "insufficient_evidence": "结论写的是“证据不足”",
    "likely_benign": "结论写的是“很可能正常”", "benign": "结论写的是“确认正常”",
}
_VALUE_LABELS = {
    "process_tree": "谁启动了谁", "connection_pattern": "连接规律", "transfer_summary": "收发数据量",
    "file_change_summary": "文件变更汇总",
    "create": "创建", "write": "写入", "rename": "重命名", "delete": "删除", "execute": "执行", "observe": "涉及",
    "terminate": "退出", "define": "写入定义", "enable": "开机自启", "disable": "取消自启", "start": "启动",
    "stop": "停止", "success": "成功", "failure": "失败",
}


def plain_ref(value: Any) -> str:
    """还原带来源前缀的编码标识，便于与数据库原值比较。"""

    text = str(value)
    if not text.startswith("source-ref:"):
        return text
    encoded = text.removeprefix("source-ref:")
    try:
        parts = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    except (ValueError, binascii.Error):
        return text
    return str(parts[-1]) if isinstance(parts, list) and parts else text


def _short_ref(value: Any) -> str:
    text = plain_ref(value)
    parts = text.split(":")
    if text.startswith("process:") and len(parts) > 2:
        return f"进程 {parts[2]}"
    if text.startswith("file:"):
        tail = text.split(":", 2)[-1]
        return tail if tail.startswith("/") else f"{tail[:12]}…"
    return text if len(text) <= 60 else text[:57] + "…"


def _conditions(arguments: dict[str, Any]) -> list[str]:
    result = []
    for key, value in arguments.items():
        if key in _IGNORED_ARGUMENTS or value in (None, "", [], {}):
            continue
        if key == "activity_refs":
            result.append(f"指定 {len(value)} 条记录")
            continue
        items = value if isinstance(value, list) else [value]
        if key in {"start_time", "end_time"}:
            items = [str(value)[:19].replace("T", " ")]
        elif key in {"operation", "operations", "results"}:
            items = [_VALUE_LABELS.get(str(item), item) for item in items]
        shown = "、".join(_short_ref(item) for item in items[:4])
        more = f" 等 {len(items)} 项" if len(items) > 4 else ""
        result.append(f"{_ARGUMENT_LABELS.get(key, key)} {shown}{more}")
    return result


def _when(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _blocked_by(arguments: dict[str, Any], record: StoredRecord) -> list[str]:
    """找出能确认把这条记录挡在外面的条件。"""

    payload, blocked = record.payload, []

    def add(key: str) -> None:
        blocked.append(_conditions({key: arguments[key]})[0])

    executable = arguments.get("executable")
    if executable and payload.get("executable") != executable:
        add("executable")
    for key, actual in (("operations", payload.get("operation")), ("paths", payload.get("path")), ("protocols", payload.get("protocol")),
                        ("results", payload.get("result")),
                        ("extension_schemas", payload.get("extension_schema"))):
        if arguments.get(key) and actual not in arguments[key]:
            add(key)
    words = [str(word).casefold() for word in arguments.get("mentions") or [] if str(word).strip()]
    written = json.dumps(payload.get("extension") or {}, ensure_ascii=False, default=str).casefold()
    if words and not any(word in written for word in words):
        add("mentions")
    known = record.link_refs | {str(payload.get(key)) for key in (
        "service_ref", "user_ref", "socket_ref", "destination_endpoint_ref", "asset_ref", "host_ref")}
    known |= {str(ref) for ref in payload.get("subject_refs") or []}
    for key in ("process_refs", "file_refs", "entity_refs", "service_refs", "endpoint_refs",
                "socket_refs", "user_refs"):
        wanted = {plain_ref(ref) for ref in arguments.get(key) or []}
        if wanted and not wanted & known:
            add(key)
    observed = _when(record.observed_at)
    for key, outside in (("start_time", lambda a, b: a < b), ("end_time", lambda a, b: a > b)):
        limit = _when(arguments[key]) if arguments.get(key) else None
        if limit and observed and outside(observed, limit):
            add(key)
    return blocked


def _asked(arguments: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in arguments.items()
            if key not in _IGNORED_ARGUMENTS and value not in (None, "", [], {})}


_ENTITY_TYPES = {"file": "文件", "process": "进程", "host": "主机", "user": "账号", "service": "服务",
                 "endpoint": "网络地址", "network_endpoint": "网络地址", "socket": "网络会话", "package": "软件包"}


def _explored(result: Any) -> str:
    """展开的是哪个实体。原始编号看不懂，换成类型、名称和来源。"""

    identity = result.get("identity") if isinstance(result, dict) else None
    if not isinstance(identity, dict):
        return ""
    aliases = [item for item in identity.get("aliases") or [] if isinstance(item, dict)]
    name = next((_short_ref(item["source_id"]).removeprefix("endpoint:") for item in aliases if item.get("source_id")), "")
    source = "、".join(dict.fromkeys(str(item["source_system"]) for item in aliases if item.get("source_system")))
    kind = str(identity.get("entity_type") or "")
    return f"{_ENTITY_TYPES.get(kind, kind)} {name}" + (f"（来源 {source}）" if source else "")


def _entities(result: Any) -> list[str]:
    items = result.get("entities") if isinstance(result, dict) else None
    names = []
    for item in items if isinstance(items, list) else []:
        attributes = item.get("attributes") or {}
        name = attributes.get("path") or attributes.get("executable") or _short_ref(item.get("display_name") or "")
        names.append(f"{name}（{item.get('source_system') or '来源未知'}）")
    return list(dict.fromkeys(names))[:20]


def _squash(text: str) -> str:
    return re.sub(r"[\W_]+", "", text)


def _report_texts(output: dict[str, Any]) -> list[str]:
    texts = [str(output.get("verdict_summary") or "")]
    for key in ("units", "attack_chain"):
        for item in output.get(key) or []:
            texts.append(str(item.get("text") or item.get("summary") or ""))
    texts.extend(str(item) for key in ("limitations", "unresolved_questions", "threat_scenarios")
                 for item in output.get(key) or [])
    return [text for text in texts if text]


def _first_version(claim: str, versions: list[list[str]]) -> int | None:
    target = _squash(claim)
    if not target:
        return None
    for index, texts in enumerate(versions, start=1):
        for text in texts:
            candidate = _squash(text)
            if target in candidate or SequenceMatcher(None, target, candidate).ratio() >= _SAME_SENTENCE:
                return index
    return None


def _model_words(details: dict[str, Any]) -> list[str]:
    words = []
    for batch in details.get("message_batches") or []:
        for message in batch if isinstance(batch, list) else []:
            content = message.get("content")
            if isinstance(content, list):
                content = "\n".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
            if content and str(content).strip():
                words.append(str(content).strip())
            for call in message.get("tool_calls") or []:
                summary = (call.get("args") or {}).get("summary")
                if call.get("name") == "archive_context" and summary:
                    words.append(str(summary).strip())
    return words


def _returned_ids(details: dict[str, Any]) -> tuple[set[str], set[str]]:
    """返回（给模型看过的，查回来但排在后面没给模型看的）。"""

    result = details.get("result") if isinstance(details.get("result"), dict) else {}
    for key, limit in (("activities", SHOWN_ACTIVITIES), ("timeline", SHOWN_TIMELINE)):
        rows = result.get(key)
        if isinstance(rows, list) and rows:
            ids = [plain_ref(row["activity_id"]) for row in rows
                   if isinstance(row, dict) and row.get("activity_id")]
            return set(ids[:limit]), set(ids[limit:]) - set(ids[:limit])
    return {plain_ref(ref) for ref in details.get("evidence_ids") or []}, set()


def _split_issue(message: str) -> tuple[str, str]:
    matched = re.match(r"报告原文：(.*?)；核对意见：(.*)", message, re.S)
    return (matched[1], matched[2]) if matched else ("", message)


class _Builder:
    def __init__(self, records: list[StoredRecord], target_path: str, times: dict[int, datetime]) -> None:
        self.records = records
        self.times = times
        self.last_event = 0
        self.last_time: datetime | None = min(times.values()) if times else None
        self.names = process_names(records)
        # 查询条件里的文件多是一串哈希，库里有路径就换成路径
        self.paths = {_short_ref(ref): str(path) for record in records
                      if (ref := record.payload.get("file_ref"))
                      and (path := record.payload.get("path") or record.source_data.get("path"))}
        self.by_id = {record.activity_id: record for record in records}
        self.refs = {record.activity_id: f"R{index}" for index, record in enumerate(records, start=1)}
        self.target_path = target_path
        self.steps: list[StepFact] = []
        self.seen: dict[str, str] = {}
        self.calls: list[tuple[CallFact, dict[str, Any], str]] = []
        self.hidden: dict[int, set[str]] = {}
        self.thoughts: list[str] = []
        self.pending: list[CallFact] = []
        self.pending_events: list[int] = []
        self.versions: list[list[str]] = []
        self.any_model_words = False
        self.knowledge: list[KnowledgeUse] = []
        self.open_questions: list[str] = []

    def readable(self, conditions: list[str]) -> list[str]:
        for short, path in self.paths.items():
            conditions = [item.replace(short, path) for item in conditions]
        return conditions

    @property
    def next_ref(self) -> str:
        return f"S{len(self.steps) + 1}"

    def add_step(self, **values: Any) -> StepFact:
        now = self.times.get(self.last_event)
        seconds = max(0.0, (now - self.last_time).total_seconds()) if now and self.last_time else None
        self.last_time = now or self.last_time
        step = StepFact(ref=self.next_ref, thoughts=self.thoughts, seconds=seconds, **values)
        self.thoughts = []
        self.steps.append(step)
        return step

    # -- 查询 ------------------------------------------------------------

    def tool(self, event: int, details: dict[str, Any]) -> None:
        name = str(details.get("tool_name") or "")
        arguments = details.get("arguments") or {}
        returned, hidden = _returned_ids(details)
        known = [record_id for record_id in returned if record_id in self.by_id]
        call = CallFact(
            event=event, tool=name, title=TOOL_LABELS.get(name, name),
            conditions=self.readable([explored] if (explored := _explored(details.get("result")))
                                     else _conditions(arguments)),
            returned_count=details.get("returned_count"),
            entities=_entities(details.get("result")),
            returned=sorted((self.refs[item] for item in known), key=lambda ref: int(ref[1:])),
        )
        for earlier, before, step in self.calls:
            if earlier.tool == name and (_asked(before) == _asked(arguments)
                                         or (call.returned and earlier.returned == call.returned)):
                call.repeats = step
                break
        for item in returned:
            self.seen.setdefault(item, self.next_ref)
        self.hidden[id(call)] = hidden
        self.calls.append((call, arguments, self.next_ref))
        self.pending.append(call)
        self.pending_events.append(event)

    def reading(self, event: int, details: dict[str, Any]) -> None:
        """读调查技能、查知识库：不返回活动记录，只记下读了什么。"""

        if details["tool_name"] != "load_skill":
            self.given(details, self.next_ref)
        name = str(details["tool_name"])
        asked = details.get("skill_name") or details.get("query") or (details.get("arguments") or {}).get("query")
        titles = [str(item["title"]) for item in details.get("items") or []
                  if isinstance(item, dict) and item.get("title")]
        self.pending.append(CallFact(
            event=event, tool=name, title=TOOL_LABELS.get(name, name), conditions=[str(asked)] if asked else [],
            entities=list(dict.fromkeys(titles))[:20]))
        self.pending_events.append(event)

    def given(self, details: dict[str, Any], step: str | None = None) -> None:
        self.knowledge.append(KnowledgeUse(step=step, query=str(details.get("query") or ""), items=[
            KnowledgeGiven(knowledge_id=str(item["knowledge_id"]), title=str(item.get("title") or ""),
                           category=str(item.get("source_category") or ""))
            for item in details.get("items") or [] if isinstance(item, dict) and item.get("knowledge_id")]))

    def tool_error(self, event: int, details: dict[str, Any]) -> None:
        message = str(details.get("error_message") or details.get("error_type") or "调用失败")
        name = str(details.get("tool_name") or "")
        if not name:
            guessed = re.search(r"query_(\w+?)'", message)
            name = f"query_{guessed[1]}_activities" if guessed else ""
        self.pending.append(CallFact(event=event, tool=name, title=TOOL_LABELS.get(name, name or "工具"),
                                     error=message[:300]))
        self.pending_events.append(event)

    def close_round(self, number: Any) -> None:
        if not self.pending and not self.thoughts:
            return
        topics = list(dict.fromkeys(call.title for call in self.pending))
        shown = "、".join(topics[:4]) + (" 等" if len(topics) > 4 else "")
        self.add_step(kind="query", title=f"第 {number} 轮：{shown or '整理线索'}",
                      calls=self.pending, events=self.pending_events)
        self.pending, self.pending_events = [], []

    # -- 报告与审核 --------------------------------------------------------

    def report(self, event: int, output: dict[str, Any]) -> None:
        self.versions.append(_report_texts(output))
        self.open_questions = [str(item) for item in output.get("unresolved_questions") or []]
        version = len(self.versions)
        self.add_step(
            kind="report", title="写报告" if version == 1 else f"第 {version - 1} 次改报告",
            events=[event], version=version, verdict=str(output.get("verdict_level") or ""),
            summary=str(output.get("verdict_summary") or ""),
            statements=[str(unit.get("text") or "") for unit in output.get("units") or [] if unit.get("text")],
        )

    def check(self, event: int, findings: list[tuple[str, str]], note: str = "") -> None:
        count = sum(step.kind == "check" and not step.note for step in self.steps)
        self.add_step(
            kind="check", title="审核报告（没有成功）" if note else f"第 {count + 1} 次审核报告",
            events=[event], passed=None if note else not findings, note=note,
            findings=[ReviewFinding(claim=claim, reason=reason,
                                    first_version=_first_version(claim, self.versions))
                      for claim, reason in findings],
        )

    def verdict_check(self, event: int) -> None:
        self.add_step(kind="check", title="审结论：记录够不够", events=[event], passed=True)

    def verdict_disputed(self, details: dict[str, Any]) -> None:
        """复核不认同时，把刚才那一步改成没通过，并写明缺什么。"""

        last = next((step for step in reversed(self.steps) if step.kind == "check"), None)
        if last is None:
            return
        question = str(details.get("question") or "")
        reason = str(details.get("why") or "") + (f" 还要查：{question}" if question else "")
        last.passed = False
        last.findings = [ReviewFinding(claim=_LEVEL_CLAIMS.get(str(details.get("drafted")), "报告结论"), reason=reason)]

    def wording_fixed(self, event: int, edits: list[dict[str, Any]]) -> None:
        self.add_step(
            kind="check", title=f"改正 {len(edits)} 处写错的句子", events=[event], passed=True,
            findings=[ReviewFinding(claim=str(edit.get("claim") or ""), reason=f"已改成“{edit.get('replacement') or ''}”",
                                    first_version=_first_version(str(edit.get("claim") or ""), self.versions))
                      for edit in edits],
        )

    # -- 记录的下落 --------------------------------------------------------

    def _related(self) -> set[str]:
        known = {f"path:{self.target_path}"} if self.target_path else set()
        for record_id in self.seen:
            if record_id in self.by_id and not self.by_id[record_id].withheld:
                known |= self.by_id[record_id].link_refs
        linked: dict[str, set[str]] = {}
        for record in self.records:
            own = str(record.payload.get("process_ref") or record.payload.get("acting_process_ref") or "")
            for ref in record.link_refs:
                if own and own != ref:
                    linked.setdefault(ref, set()).add(own)
        hubs = {ref for ref, processes in linked.items() if len(processes) > MAX_LINKED_PROCESSES}
        known -= hubs - {f"path:{self.target_path}"}
        related: set[str] = set()
        while True:
            fresh = [record for record in self.records
                     if record.activity_id not in related and record.link_refs & known]
            if not fresh:
                return related
            for record in fresh:
                related.add(record.activity_id)
                known |= record.link_refs - hubs

    def shared_identities(self, kept: set[str]) -> list[SharedIdentity]:
        groups: dict[str, list[StoredRecord]] = {}
        for record in self.records:
            for ref in record.link_refs:
                if ref.startswith("file:"):
                    groups.setdefault(ref, []).append(record)
        return [SharedIdentity(label=f"文件标识 {_short_ref(ref)}", refs=refs)
                for ref, records in groups.items()
                if len({record.source_system for record in records}) > 1
                and len(refs := [self.refs[item.activity_id] for item in records
                                 if self.refs[item.activity_id] in kept]) > 1]

    def record_facts(self) -> list[RecordFact]:
        # 同一条原始记录会以“进程”和“文件”两种形式入库，看过一种就算看过
        seen_sources = {self.by_id[item].source_record_id: step
                        for item, step in self.seen.items() if item in self.by_id}
        related = self._related()
        tools_used = {call.tool for call, _, _ in self.calls}
        queried = {kind for kind, tool in TYPE_TOOLS.items() if tool in tools_used}
        unseen = {record.activity_id for record in self.records
                  if record.activity_id not in self.seen and record.source_record_id not in seen_sources}
        for call, arguments, step in self.calls:
            kinds = [kind for kind, tool in TYPE_TOOLS.items() if tool == call.tool]
            if not kinds:
                continue
            reasons: list[str] = []
            for record in self.records:
                if (record.activity_type not in kinds or record.withheld or record.activity_id not in unseen):
                    continue
                ref = self.refs[record.activity_id]
                call.missed.append(ref)
                if record.activity_id in self.hidden[id(call)]:
                    call.hidden.append(ref)
                    continue
                reasons.extend(_blocked_by(arguments, record) or ["没有返回，可能超出条数上限"])
            call.missed.sort(key=lambda ref: (ref not in {self.refs[item] for item in related}, int(ref[1:])))
            del call.missed[MAX_MISSED_PER_CALL:]
            call.blocked_by = self.readable(list(dict.fromkeys(reasons)))
        facts, unrelated = [], 0
        for record in self.records:
            step = self.seen.get(record.activity_id) or seen_sources.get(record.source_record_id)
            if step:
                state = "returned"
            elif record.withheld:
                state = "withheld"
            elif record.activity_type in queried:
                state = "filtered"
            else:
                state = "not_queried"
            is_related = record.activity_id in related
            if state != "returned" and not is_related:
                unrelated += 1
                if unrelated > MAX_UNRELATED_RECORDS:
                    continue
            facts.append(RecordFact(
                ref=self.refs[record.activity_id], activity_id=record.activity_id, at=record.observed_at[:19],
                activity_type=record.activity_type, source=record.source_system,
                text=describe(record, self.names), data=record.source_data, state=state,
                first_step=step, related=is_related,
            ))
        kept = {fact.ref for fact in facts}
        for call, _, _ in self.calls:
            call.missed = [ref for ref in call.missed if ref in kept]
            call.hidden = [ref for ref in call.missed if ref in call.hidden]
        return facts


def seen_activity_ids(events: Iterable[tuple[int, str, str, dict[str, Any]]]) -> set[str]:
    return {ref for _, kind, _, details in events if kind == "tool" for ref in _returned_ids(details)[0]}


def build_facts(
    events: Iterable[tuple[int, str, str, dict[str, Any]]],
    records: list[StoredRecord],
    *,
    run_name: str,
    case_name: str,
    scenario: str = "",
    target_path: str = "",
    recorded_at: str = "",
    verdict: str = "",
    publication: str = "",
    expected: str = "",
    expected_basis: str = "",
    correct: bool | None = None,
    peers: Iterable[tuple[PeerRun, set[str]]] = (),
    times: dict[int, datetime] | None = None,
    notes: Iterable[str] = (),
) -> TrajectoryFacts:
    """events 为 (序号, 类型, 说明, 详情)，新旧两种事件格式都能读。times 为事件序号对应的发生时间。"""

    # 调测重放会往同一次运行里追加事件，不属于这次调查
    items = [item for item in events if not item[3].get("debug_replay")]
    seen = seen_activity_ids(items)
    known_ids = {record.activity_id for record in records}
    # 查到过的记录一条都不在库里，说明拿错了库；宁可不对照，也不能误报“漏查”
    available = bool(records) and (not seen or bool(seen & known_ids))
    builder = _Builder(records if available else [], target_path, times or {})
    rounds = 0
    for event, kind, _message, details in items:
        if kind not in {"error", "complete"}:
            builder.last_event = event
        if kind == "model_output":
            output = details.get("output")
            if details.get("phase") == "judgment_planning":
                words = _model_words(details)
                builder.any_model_words = builder.any_model_words or bool(words)
                builder.thoughts.extend(words)
            elif details.get("call") in {"synthesize", "rejudge_judgment"} and isinstance(output, dict):
                builder.report(event, output)
            elif details.get("call") == "semantic_review":
                if isinstance(output, dict):
                    builder.check(event, [(str(item.get("claim") or ""), str(item.get("reason") or ""))
                                          for item in output.get("findings") or []])
                else:
                    reason = str(details.get("error_message") or "").split("\nFor troubleshooting")[0].strip()
                    builder.check(event, [], note=reason or "审核没有返回可用结果")
            elif details.get("call") == "verdict_review" and isinstance(output, dict):
                builder.verdict_check(event)
        elif details.get("action") == "verdict_disputed":
            builder.verdict_disputed(details)
        elif details.get("action") == "wording_fixed":
            builder.wording_fixed(event, [edit for edit in details.get("edits") or [] if isinstance(edit, dict)])
        elif kind == "tool":
            builder.tool(event, details)
        elif kind in {"skill", "knowledge"} and details.get("tool_name"):
            builder.reading(event, details)
        elif kind == "knowledge" and details.get("entry") == "baseline":
            builder.given(details)
        elif kind == "tool_error":
            builder.tool_error(event, details)
        elif kind == "round":
            rounds += 1
            builder.close_round(details.get("round") or rounds)
        elif kind == "validation" and details.get("issues"):
            issues = [_split_issue(str(issue.get("message") or issue.get("code") or ""))
                      for issue in details["issues"]]
            last = builder.steps[-1] if builder.steps else None
            # 语义审核已经单独成步，这里只补没有模型审核记录的校验失败
            if last is None or last.kind != "check" or last.passed is not False:
                builder.check(event, issues)
        elif kind == "report":
            if builder.pending:
                builder.close_round(rounds + 1)
            verdict = verdict or str(details.get("verdict") or "")
            publication = publication or str(details.get("publication_status") or "")
            builder.add_step(
                kind="publish", events=[event],
                title="报告作废，改发“证据不足”" if publication == "fallback"
                else "发布报告" if builder.versions else "写报告并发布",
                verdict=str(details.get("verdict") or verdict),
            )
    if builder.pending:
        builder.close_round(rounds + 1)

    record_facts = builder.record_facts()
    peer_facts = []
    for peer, peer_seen in peers:
        extra = [fact.ref for fact in record_facts
                 if fact.activity_id in peer_seen and fact.state not in {"returned", "withheld"}]
        peer_facts.append(peer.model_copy(update={"extra": extra}))
    notes = list(notes)
    if not available and not notes:
        notes.append("没有找到这次调查对应的数据库，无法对照出漏查的记录。")
    if not builder.any_model_words:
        notes.append("当时没有保存模型每一步的想法，只能从查询条件反推。")
    return TrajectoryFacts(
        run_name=run_name, case_name=case_name, scenario=scenario, target_path=target_path,
        recorded_at=recorded_at, verdict=verdict, publication=publication, expected=expected,
        expected_basis=expected_basis, correct=correct, steps=builder.steps, records=record_facts,
        peers=peer_facts, knowledge=builder.knowledge, open_questions=builder.open_questions,
        shared=builder.shared_identities({fact.ref for fact in record_facts}), database_available=available, thoughts_recorded=builder.any_model_words,
        notes=notes,
    )
