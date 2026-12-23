"""The same immutable catalog drives planning, execution and policy for a deployment."""
from __future__ import annotations

import json
from types import MappingProxyType
from typing import Iterable

from pydantic import TypeAdapter

from ...contracts.extension_tools import ToolSpec
from ...contracts.investigation_tools import InvestigationToolName
from ...contracts import (
    AssetActivitiesInput,
    AuthenticationActivitiesInput,
    CalculateActivityMetricsInput,
    ExploreEntityInput,
    ExtensionActivitiesInput,
    FileActivitiesInput,
    FileContentsInput,
    GetRawRecordsInput,
    NetworkActivitiesInput,
    PackageActivitiesInput,
    ProcessActivitiesInput,
    SearchEntitiesInput,
    ServiceActivitiesInput,
    SocketActivitiesInput,
)
from ...shared import StrictModel
from ...contracts.situational_awareness import SearchAlertsInput

# Model-facing tools bound by the middleware runtime.
TOOL_DEFINITIONS = [
    ("query_related_alerts", SearchAlertsInput,
     "查询安全告警线索。可按主机或时间过滤、分页；省略条件则不限制。"
     "返回的告警为待验证线索，不能直接作为已证实证据或结论。"),
    ("query_process_activities", ProcessActivitiesInput,
     "查询进程活动：进程创建/执行/终止、父子关系、可执行文件与命令行。"),
    ("query_network_activities", NetworkActivitiesInput,
     "查询网络活动：进程发起/接受的连接、目标端点和协议。时间可省略；按进程筛选时可查看其跨天活动。"),
    ("query_socket_activities", SocketActivitiesInput,
     "查询 socket 活动：进程的收发字节与 socket 会话。"),
    ("query_file_activities", FileActivitiesInput,
     "查询文件活动：创建、写入、重命名、删除、执行和读取；可直接按完整路径 paths 过滤。"
     "同一路径上的文件被换掉后会变成另一个文件引用，只按 file_refs 查会漏掉替换前后的记录。"),
    ("query_file_contents", FileContentsInput,
     "读取文件里写了什么：已采集的脚本、配置、定时任务等文件的内容，以及属主和权限。可直接按完整路径查。"
     "判断一个文件是做什么用的，先看这里。没有返回表示没有采集到内容，不表示文件是空的。"),
    ("query_service_activities", ServiceActivitiesInput,
     "查询服务活动：systemd 等服务的定义、启用、启动与停止。"),
    ("query_package_activities", PackageActivitiesInput,
     "核对软件安装、升级、卸载等实际变更。包归属和签名记录不表示本次执行的行为。"),
    ("query_asset_activities", AssetActivitiesInput,
     "查询资产活动：主机环境、业务关键度、负责人和维护任务的批准上下文。"
     "可按相关账号等 entity_refs 查找关联记录；同时设置 host_refs 与 entity_refs 时，"
     "只返回同时满足两者的记录。查询同账号跨主机的维护记录时可省略 host_refs。"),
    ("query_authentication_activities", AuthenticationActivitiesInput,
     "查询登录与账号会话事件：登入尝试（成功/失败）、su/sudo 切换账号的会话记录。"
     "公钥/账号持久化类调查的关键半事实——'凭据被真实使用'由此证实。"),
    ("query_extension_activities", ExtensionActivitiesInput,
     "查询变更单、运维记录、应用会话、请求响应等其他记录，可按主机、实体、时间或关键词 mentions 过滤。核对某个操作有没有登记时要查这里。扩展类型是完整标识且为精确匹配；"
     "不认识具体标识时不要猜测 extension_schemas，先省略该字段查询并查看结果中的 extension_schema。"),
    ("search_entities", SearchEntitiesInput,
     "按实体类型或关键词查找主机、文件、进程、账号和网络端点等；返回实体引用，可继续探索关系及来源记录。"),
    ("explore_entity", ExploreEntityInput,
     "读取实体身份、关系、来源活动和资料，并返回其他来源中同名标识的候选线索。"
     "资料未必带有观测时间，不能当作活动证据引用。"
     "相关告警按主机标识匹配，只是待核实线索。"
     "候选不是已确认的同一实体，可使用其 alias_ref 查询对应来源后再判断；"
     "候选未列完时使用 candidate_cursor 翻页。"),
    ("get_raw_records", GetRawRecordsInput,
     "读取本次运行中已返回活动对应的原始记录。"),
    ("calculate_activity_metrics", CalculateActivityMetricsInput,
     "对本次运行已返回的活动执行进程树、连接模式、传输汇总或文件变更等确定性计算。"),
]

TOOL_EXAMPLES = {
    "query_related_alerts": {"host_refs": ["host-a"], "limit": 20},
    "query_process_activities": {"host_refs": ["host-a"], "operations": ["execute"]},
    "query_network_activities": {"host_refs": ["host-a"], "protocols": ["tcp"]},
    "query_socket_activities": {"host_refs": ["host-a"]},
    "query_file_activities": {"host_refs": ["host-a"], "paths": ["/usr/local/bin/example"]},
    "query_file_contents": {"host_refs": ["host-a"], "paths": ["/etc/cron.d/example"]},
    "query_service_activities": {"host_refs": ["host-a"], "operations": ["start"]},
    "query_package_activities": {"host_refs": ["host-a"]},
    "query_authentication_activities": {"host_refs": ["host-a"], "results": ["failure"]},
    "query_asset_activities": {"entity_refs": ["<复制已查询到的账号实体引用>"]},
    "query_extension_activities": {"host_refs": ["host-a"]},
    "search_entities": {"text": "host-a", "entity_type": "host", "limit": 20},
    "explore_entity": {"entity_ref": "<复制已查询到的实体引用>"},
    "get_raw_records": {"activity_refs": ["<复制活动查询结果的 activity_id>"]},
    "calculate_activity_metrics": {"operation": "connection_pattern", "activity_refs": ["<复制活动查询结果的 activity_id>"]},
}


_RESERVED = {
    "finish_investigation",  # Retired control name must not be reused as a data query.
    "lookup_attack_technique", "interpret_telemetry_field", "consult_judgment_experience",
    "load_skill", "recall", "archive_context", "open_archive", "get_raw",
}
_NAME = TypeAdapter(InvestigationToolName)


class ToolRegistry:
    def __init__(self, extensions: Iterable[ToolSpec] = ()):
        specs = {}
        definitions = list(TOOL_DEFINITIONS)
        examples = dict(TOOL_EXAMPLES)
        for spec in extensions:
            if not isinstance(spec, ToolSpec):
                raise TypeError("Expected a ToolSpec")
            name = _NAME.validate_python(spec.name)
            if name in examples or name in _RESERVED:
                raise ValueError(f"Duplicate or reserved tool name: {name}")
            if not callable(spec.execute) or not spec.description.strip():
                raise ValueError(f"Incomplete tool registration: {name}")
            if not issubclass(spec.input_model, StrictModel) or spec.input_model.model_config.get("extra") != "forbid":
                raise TypeError(f"{name} requires a StrictModel input")
            fields = set(spec.input_model.model_fields)
            fields.update(spec.input_model.model_json_schema().get("properties", {}))
            if fields & {"tenant_id", "case_id", "run_id", "scope"}:
                raise ValueError(f"{name}: run identity is server-owned")
            spec.input_model.model_validate(spec.example)
            examples[name] = json.loads(json.dumps(spec.example, allow_nan=False))
            specs[name] = spec
            definitions.append((name, spec.input_model, spec.description))
        self.extensions = MappingProxyType(specs)
        self.definitions = tuple(definitions)
        self.examples = MappingProxyType(examples)
        self.names = tuple(name for name, _, _ in definitions)

    def describe(self, name: str, description: str) -> str:
        example = json.dumps(self.examples[name], ensure_ascii=False)
        return description + " 参数示例：" + example + "。示例中的标识需替换为实际数据。"


BUILTINS = ToolRegistry()
