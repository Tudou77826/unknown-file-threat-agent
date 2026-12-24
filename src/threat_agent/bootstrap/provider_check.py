"""接入自检：每类数据接没接上、缺了影响什么判断、查询条件有没有真的生效。

只读几条样本，不建案、不调用模型。只输出数量、字段名和错误类型，不输出记录内容。
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, NamedTuple, get_args

from ..contracts import Scope, SearchEntitiesInput
from ..contracts.activity_query import FILTER_LABELS, SAME_VALUE, own_filters, unmet_filters
from ..contracts.situational_awareness import AlertQuery, UnknownFileAlert
from ..contracts.tool_catalog import tool_label
from ..data_foundation import UnsupportedDataQuery
from ..judgment.adapters.investigation_tools import FILE_CONTENT_EVENTS, QUERY_CLASSES
from ..judgment.application.evidence_gate import ACCEPTED_CAPABILITIES, activity_capabilities
from ..judgment.application.report_validation import is_external_assessment
from ..judgment.application.tool_observation import activity_brief

SAMPLE = 50
NOBODY = "secagent-self-check-no-such-value"
LONG_AGO = datetime(1971, 1, 1, tzinfo=timezone.utc)

# 没有这类数据时，调查会少看到什么
IMPACT = {
    "query_process_activities": "看不到文件有没有运行、谁启动的、带了什么参数",
    "query_file_activities": "看不到文件是谁放的、什么时候换过，也没法批量看加密和删除",
    "query_file_contents": "读不到脚本和配置写了什么，只能靠命令行和文件名猜用途",
    "query_extension_activities": "查不到变更单和运维记录，正常运维容易判成“证据不足”",
    "query_authentication_activities": "看不出是谁登录后动的手，也看不出账号有没有被盗用",
    "query_service_activities": "看不到服务和自启动项的变化，容易漏掉驻留",
    "query_package_activities": "分不清文件是装软件带来的，还是别人放进去的",
    "query_asset_activities": "不知道主机的用途、负责人和批准过的维护",
    "query_network_activities": "看不到实际连了哪里，外联只能从命令行和文件内容里看",
    "query_socket_activities": "看不到收发了多少数据，外传的数据量没法核实",
    "query_related_alerts": "看不到同一台主机的其他告警",
    "get_raw_records": "没法回查原文，分析员也没法核对来源",
    "search_entities": "不能按名字找主机、账号和文件",
    "explore_entity": "不能从一个账号或文件顺着找到相关的记录",
}

CATEGORY_NAMES = {"backdoor_c2": "后门", "data_exfiltration": "数据外传", "ransomware": "勒索"}


class Finding(NamedTuple):
    tool: str
    status: str  # 有数据 / 接了，没查到 / 没接 / 出错
    detail: str = ""
    problems: tuple[str, ...] = ()


def _error(error: Exception) -> str:
    # 驱动的报错文字里可能有连接串，只留类型名
    return type(error.__cause__ or error).__name__


def _attempt(tool: str, read) -> Finding:
    try:
        return read()
    except UnsupportedDataQuery:
        return Finding(tool, "没接")
    except Exception as error:
        return Finding(tool, "出错", _error(error))


class ProviderProbe:
    def __init__(self, data: Any, tenant: str, alerts: list[UnknownFileAlert]):
        self.data = data
        self.tenant = tenant
        self.alerts = alerts
        self.hosts = list(dict.fromkeys(alert.host_ref for alert in alerts))
        self.samples: list[Any] = []

    def _ask(self, domain: str, **filters):
        query = QUERY_CLASSES[domain](**{
            "tenant_id": self.tenant, "case_id": "provider-check", "run_id": "provider-check",
            "query_id": "provider-check", "source_identity": "provider-check",
            "scope": Scope(host_ids=self.hosts), "host_refs": self.hosts, "limit": SAMPLE, **filters})
        return query, getattr(self.data, f"query_{domain}")(query)

    def run(self) -> list[Finding]:
        found = [_attempt(tool, lambda: self._activities(tool, domain)) for domain, tool in (
            (domain, f"query_{domain}_activities") for domain in QUERY_CLASSES)]
        for tool, read in (("query_file_contents", self._contents), ("query_related_alerts", self._related),
                           ("get_raw_records", self._raw), ("search_entities", self._search),
                           ("explore_entity", self._explore)):
            found.append(_attempt(tool, read))
        order = list(IMPACT)
        return sorted(found, key=lambda item: order.index(item.tool))

    # ---- 九类活动 ----

    def _activities(self, tool: str, domain: str) -> Finding:
        _, result = self._ask(domain)
        rows = result.activities
        if not rows:
            _, anywhere = self._ask(domain, host_refs=[], limit=1)
            return Finding(tool, "接了，没查到", problems=(
                "告警里的主机查不到，别的主机有。请核对两边的主机名是不是同一种写法",) if anywhere.activities else ())
        self.samples += rows
        more = result.execution_boundary.next_cursor
        problems = [*self._paging(domain, rows), *self._conventions(domain, rows)]
        broken, strict = self._filters(domain, rows[0])
        if broken:
            problems.append(f"这些条件没有生效，会把不相关的记录也交回来：{'、'.join(broken)}")
        if strict:
            problems.append(f"用样本自己的值去查，反而查不到它：{'、'.join(strict)}")
        dropped = sum(map(is_external_assessment, rows))
        if dropped:
            problems.append(f"有 {dropped} 条是别的系统给出的评价（信誉、签名、批准一类），调查时会剔除，不当证据")
        detail = f"抽到 {len(rows)} 条" + ("，还有更多" if more else "") + ("" if broken or strict else "，查询条件都有效")
        return Finding(tool, "有数据", detail, tuple(problems))

    def _paging(self, domain: str, rows: list[Any]) -> list[str]:
        if len(rows) < 2:
            return []
        _, first = self._ask(domain, limit=1)
        if len(first.activities) != 1:
            return ["每页条数 limit 没有生效"]
        cursor = first.execution_boundary.next_cursor
        if not cursor:
            return ["后面还有记录，但没有给下一页的游标，调查会以为已经查完"]
        _, second = self._ask(domain, limit=1, cursor=cursor)
        if [row.activity_id for row in second.activities] == [first.activities[0].activity_id]:
            return ["翻到下一页拿到的还是同一条记录"]
        return []

    def _filters(self, domain: str, sample: Any) -> tuple[list[str], list[str]]:
        """拿一条样本试每个条件：对不上的值不该查到记录，样本自己的值应该查得到。"""

        near = {"start_time": sample.observed_at - timedelta(hours=1),
                "end_time": sample.observed_at + timedelta(hours=1)}
        broken, strict = [], []

        def try_one(label: str, wrong: dict, right: dict | None) -> None:
            try:
                query, result = self._ask(domain, **{**near, **wrong})
                literal = _fixed_values(type(query), next(iter(wrong)))
                if any(unmet_filters(row, query) for row in result.activities) if literal else result.activities:
                    broken.append(label)
                    return
            except Exception:
                pass  # 来源拒绝不存在的值，也算没有把不相关的记录交回来
            if right and not self._ask(domain, **{**near, **right})[1].activities:
                strict.append(label)

        host = getattr(sample, "host_ref", None)
        source_type = sample.extension.get("source_event_type")
        try_one("主机 host_refs", {"host_refs": [NOBODY]}, {"host_refs": [host]} if host else None)
        try_one("时间 start_time/end_time", {"start_time": LONG_AGO, "end_time": LONG_AGO}, {"limit": SAMPLE})
        try_one("实体 entity_refs", {"entity_refs": [NOBODY]}, {"entity_refs": [sample.subject_refs[0]]})
        try_one("来源类型 source_event_types", {"source_event_types": [NOBODY]},
                {"source_event_types": [source_type]} if source_type else None)
        for name in own_filters(QUERY_CLASSES[domain]):
            fixed = _fixed_values(QUERY_CLASSES[domain], name)
            own = _own_value(sample, name)
            single = QUERY_CLASSES[domain].model_fields[name].annotation == (str | None)
            wrong = next((value for value in fixed if value != own), NOBODY) if fixed else NOBODY
            wrap = (lambda value: value) if single else (lambda value: [value])
            label = f"{FILTER_LABELS.get(name, name)} {name}"
            try_one(label, {name: wrap(wrong)}, {name: wrap(own)} if own else None)
        return broken, strict

    def _conventions(self, domain: str, rows: list[Any]) -> list[str]:
        """类型检查查不出、但会让调查少看到东西的约定。"""

        notes = []
        empty = {
            "process": (("command_line", "看不到参数、下载地址和外联目标"), ("parent_process_ref", "看不出是谁启动的"),
                        ("executable", "看不出运行的是哪个程序")),
            "file": (("path", "按路径查不到"), ("content_digest", "没法和变更单里的哈希核对"),
                     ("acting_process_ref", "看不出是哪个进程改的")),
        }.get(domain, ())
        for name, effect in empty:
            if not any(getattr(row, name) for row in rows):
                notes.append(f"{name} 全是空的，{effect}")
        if any(row.observed_at.tzinfo is None for row in rows):
            notes.append("observed_at 没带时区，时间先后会算错")
        hidden = sorted({name for row in rows for name in _hidden_fields(row)
                         if name != "host_id" and not name.endswith(("_ref", "_refs"))})  # 引用另有字段展示
        if hidden:
            notes.append("这些字段填了，但模型看不到：" + "、".join(hidden[:15]) + (" 等" if len(hidden) > 15 else ""))
        return notes

    # ---- 其他读取 ----

    def _contents(self) -> Finding:
        tool = "query_file_contents"
        _, result = self._ask("extension", source_event_types=list(FILE_CONTENT_EVENTS))
        rows = [row for row in result.activities if row.extension.get("source_event_type") in FILE_CONTENT_EVENTS]
        if not rows:
            return Finding(tool, "接了，没查到", "文件内容要作为扩展活动提供，source_event_type 填 file_content")
        self.samples += rows
        problems = []
        for name, types, effect in (("path", FILE_CONTENT_EVENTS, "按路径读文件会查不到"),
                                    ("content", ("file_content",), "文件内容会显示不出来")):
            missing = sum(not (row.extension.get("source_data") or {}).get(name)
                          for row in rows if row.extension["source_event_type"] in types)
            if missing:
                problems.append(f"有 {missing} 条缺 extension.source_data.{name}，{effect}")
        return Finding(tool, "有数据", f"抽到 {len(rows)} 条", tuple(problems))

    def _related(self) -> Finding:
        tool = "query_related_alerts"

        def ask(hosts):
            return self.data.query_alerts(AlertQuery(
                tenant_id=self.tenant, scope=Scope(host_ids=hosts), limit=SAMPLE)).records

        rows = ask(self.hosts[:1])
        wrong = any(row.host_ref != self.hosts[0] for row in rows)
        return Finding(tool, "有数据" if rows else "接了，没查到", f"抽到 {len(rows)} 条" if rows else "",
                       ("按主机筛选没有生效，会带回别的主机的告警",) if wrong else ())

    def _raw(self) -> Finding:
        tool = "get_raw_records"
        if not self.samples:
            return Finding(tool, "接了，没查到", "没有活动样本，无法验证")
        ref = self.samples[0].activity_id
        found = self.data.get_activities(self.tenant, [ref])
        problems = [] if len(found) == 1 and found[0] and found[0].activity_id == ref else [
            "用活动编号回查，拿不到同一条活动"]
        if self.data.get_raw_record(self.tenant, ref) is None:
            return Finding(tool, "接了，没查到", "活动查得到，原文查不到", tuple(problems))
        return Finding(tool, "有数据", "", tuple(problems))

    def _search(self) -> Finding:
        tool = "search_entities"
        hits = self.data.search_entities(SearchEntitiesInput(text=self.hosts[0], limit=5)).entities
        return Finding(tool, "有数据" if hits else "接了，没查到")

    def _explore(self) -> Finding:
        tool = "explore_entity"
        refs = list(dict.fromkeys([ref for row in self.samples[:5] for ref in row.subject_refs] or self.hosts))
        known = any(self.data.resolve_entity(self.tenant, ref) is not None for ref in refs[:5])
        return Finding(tool, "有数据" if known else "接了，没查到",
                       problems=() if known or not self.samples else ("活动里写的实体引用，在实体索引里查不到",))

    def opening(self) -> list[str]:
        """调查开场固定要查告警文件的改动，这里照着查一遍。"""

        alert = next((item for item in self.alerts if item.file_path), None)
        if alert is None or not self.samples:
            return []
        try:
            _, result = self._ask("file", host_refs=[alert.host_ref], paths=[alert.file_path], limit=5)
        except Exception:
            return []  # 文件变更没接上，前面已经说过
        if any(getattr(row, "path", None) == alert.file_path for row in result.activities):
            return []
        return ["第一条告警的文件，在文件变更里按路径查不到改动。请核对两边路径写法和数据留存时间"]

    def out_of_reach(self) -> list[str]:
        """按抽到的记录，哪几类告警下不了“确认恶意”的结论。规则来自定性时的证据下限。"""

        have = {name for row in self.samples for name in activity_capabilities(row)}
        return [label for category, label in CATEGORY_NAMES.items() if not have & ACCEPTED_CAPABILITIES[category]]


def _fixed_values(model, name: str) -> tuple[str, ...]:
    """只能取固定几个值的条件，返回这几个值。"""

    inner = get_args(model.model_fields[name].annotation)
    return tuple(value for value in get_args(inner[0]) if isinstance(value, str)) if inner else ()


def _own_value(sample: Any, name: str) -> str | None:
    """样本自己在这个条件上的值。引用类条件去掉末尾的 s 就是记录里的字段名。"""

    field = SAME_VALUE.get(name, name.removesuffix("s"))
    if field == "process_ref" and not hasattr(sample, field):
        field = "acting_process_ref"
    return getattr(sample, field, None)


def _hidden_fields(row: Any) -> set[str]:
    raw = row.model_dump(mode="json")
    if row.activity_type == "extension":
        return set()  # 这一类会把整份内容给模型看
    brief = activity_brief(raw)
    shown = [value for value in brief.values() if not isinstance(value, (list, dict))]
    source = raw["extension"].get("source_data")
    fields = {**{key: value for key, value in raw["extension"].items()
                 if key not in {"source_event_type", "source_domain", "source_reference_values", "source_data"}},
              **(source if isinstance(source, dict) else {})}
    return {str(key) for key, value in fields.items()
            if value not in (None, "", [], {}) and key not in brief and key != "content" and value not in shown}


def describe(data: Any, tenant: str, alerts: list[UnknownFileAlert]) -> str:
    probe = ProviderProbe(data, tenant, alerts)
    findings = probe.run()
    lines = ["", f"每类数据（用 {len(probe.hosts)} 台告警主机试查）"]
    for item in findings:
        lines.append(f"  {item.status} · {tool_label(item.tool)} {item.tool}" + (f" · {item.detail}" if item.detail else ""))
        if item.status != "有数据":
            lines.append(f"      影响：{IMPACT[item.tool]}")
        lines += [f"      注意：{problem}" for problem in item.problems]
    lines += ["", "对判断的影响"]
    blocked = probe.out_of_reach()
    lines.append("  按抽到的记录，这几类告警即使查得再全也不会判“确认恶意”：" + "、".join(blocked)
                 if blocked else "  后门、数据外传、勒索都有能支撑“确认恶意”的记录")
    lines += [f"  注意：{note}" for note in probe.opening()]
    working = sum(item.status == "有数据" for item in findings)
    problems = sum(len(item.problems) for item in findings)
    lines += ["", f"合计：{len(findings)} 类里 {working} 类有数据，{problems} 处要注意"]
    return "\n".join(lines)
