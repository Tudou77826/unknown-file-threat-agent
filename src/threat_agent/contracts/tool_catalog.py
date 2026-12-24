"""内置调查工具的清单：名字、中文名、参数、给模型看的说明和示例都只写在这里。

加一个工具：在 investigation_tools.py 定义参数，在这里加一条，
再到 judgment/adapters/investigation_tools.py 写一个同名方法。
"""
from __future__ import annotations

from typing import Any, NamedTuple

from ..shared import StrictModel
from .entity_data import SearchEntitiesInput
from .investigation_tools import (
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
    ServiceActivitiesInput,
    SocketActivitiesInput,
)
from .situational_awareness import SearchAlertsInput


class ToolDefinition(NamedTuple):
    name: str
    label: str  # 页面和调查梳理里显示的中文名，模型看不到
    input_model: type[StrictModel]
    description: str
    example: dict[str, Any]


TOOL_DEFINITIONS = (
    ToolDefinition(
        "query_related_alerts", "查相关告警", SearchAlertsInput,
        "查询安全告警线索。可按主机或时间过滤、分页；省略条件则不限制。"
        "返回的告警为待验证线索，不能直接作为已证实证据或结论。",
        {"host_refs": ["host-a"], "limit": 20},
    ),
    ToolDefinition(
        "query_process_activities", "查进程", ProcessActivitiesInput,
        "查询进程活动：进程创建/执行/终止、父子关系、可执行文件与命令行。",
        {"host_refs": ["host-a"], "operations": ["execute"]},
    ),
    ToolDefinition(
        "query_network_activities", "查网络连接", NetworkActivitiesInput,
        "查询网络活动：进程发起/接受的连接、目标端点和协议。时间可省略；按进程筛选时可查看其跨天活动。",
        {"host_refs": ["host-a"], "protocols": ["tcp"]},
    ),
    ToolDefinition(
        "query_socket_activities", "查网络收发", SocketActivitiesInput,
        "查询 socket 活动：进程的收发字节与 socket 会话。",
        {"host_refs": ["host-a"]},
    ),
    ToolDefinition(
        "query_file_activities", "查文件变更", FileActivitiesInput,
        "查询文件活动：创建、写入、重命名、删除、执行和读取；可直接按完整路径 paths 过滤。"
        "同一路径上的文件被换掉后会变成另一个文件引用，只按 file_refs 查会漏掉替换前后的记录。",
        {"host_refs": ["host-a"], "paths": ["/usr/local/bin/example"]},
    ),
    ToolDefinition(
        "query_file_contents", "读文件内容", FileContentsInput,
        "读取文件里写了什么：已采集的脚本、配置、定时任务等文件的内容，以及属主和权限。可直接按完整路径查。"
        "判断一个文件是做什么用的，先看这里。没有返回表示没有采集到内容，不表示文件是空的。",
        {"host_refs": ["host-a"], "paths": ["/etc/cron.d/example"]},
    ),
    ToolDefinition(
        "query_service_activities", "查系统服务", ServiceActivitiesInput,
        "查询服务活动：systemd 等服务的定义、启用、启动与停止。",
        {"host_refs": ["host-a"], "operations": ["start"]},
    ),
    ToolDefinition(
        "query_package_activities", "查软件包", PackageActivitiesInput,
        "核对软件安装、升级、卸载等实际变更。包归属和签名记录不表示本次执行的行为。",
        {"host_refs": ["host-a"]},
    ),
    ToolDefinition(
        "query_asset_activities", "查资产信息", AssetActivitiesInput,
        "查询资产活动：主机环境、业务关键度、负责人和维护任务的批准上下文。"
        "可按相关账号等 entity_refs 查找关联记录；同时设置 host_refs 与 entity_refs 时，"
        "只返回同时满足两者的记录。查询同账号跨主机的维护记录时可省略 host_refs。",
        {"entity_refs": ["<复制已查询到的账号实体引用>"]},
    ),
    ToolDefinition(
        "query_authentication_activities", "查登录", AuthenticationActivitiesInput,
        "查询登录与账号会话事件：登入尝试（成功/失败）、su/sudo 切换账号的会话记录。"
        "公钥/账号持久化类调查的关键半事实——'凭据被真实使用'由此证实。",
        {"host_refs": ["host-a"], "results": ["failure"]},
    ),
    ToolDefinition(
        "query_extension_activities", "查其他记录", ExtensionActivitiesInput,
        "查询变更单、运维记录、应用会话、请求响应等其他记录，可按主机、实体、时间或关键词 mentions 过滤。核对某个操作有没有登记时要查这里。扩展类型是完整标识且为精确匹配；"
        "不认识具体标识时不要猜测 extension_schemas，先省略该字段查询并查看结果中的 extension_schema。",
        {"host_refs": ["host-a"]},
    ),
    ToolDefinition(
        "search_entities", "搜索实体", SearchEntitiesInput,
        "按实体类型或关键词查找主机、文件、进程、账号和网络端点等；返回实体引用，可继续探索关系及来源记录。",
        {"text": "host-a", "entity_type": "host", "limit": 20},
    ),
    ToolDefinition(
        "explore_entity", "展开实体", ExploreEntityInput,
        "读取实体身份、关系、来源活动和资料，并返回其他来源中同名标识的候选线索。"
        "资料未必带有观测时间，不能当作活动证据引用。"
        "相关告警按主机标识匹配，只是待核实线索。"
        "候选不是已确认的同一实体，可使用其 alias_ref 查询对应来源后再判断；"
        "候选未列完时使用 candidate_cursor 翻页。",
        {"entity_ref": "<复制已查询到的实体引用>"},
    ),
    ToolDefinition(
        "get_raw_records", "读原始记录", GetRawRecordsInput,
        "读取本次运行中已返回活动对应的原始记录。",
        {"activity_refs": ["<复制活动查询结果的 activity_id>"]},
    ),
    ToolDefinition(
        "calculate_activity_metrics", "做统计", CalculateActivityMetricsInput,
        "对本次运行已返回的活动执行进程树、连接模式、传输汇总或文件变更等确定性计算。",
        {"operation": "connection_pattern", "activity_refs": ["<复制活动查询结果的 activity_id>"]},
    ),
)

_LABELS = {item.name: item.label for item in TOOL_DEFINITIONS} | {
    "lookup_attack_technique": "查攻击技术库",
    "consult_judgment_experience": "查研判经验",
    "interpret_telemetry_field": "查字段说明",
    "load_skill": "读调查技能",
}


def tool_label(name: str) -> str:
    """工具的中文名；没有登记过的显示原名。"""

    return _LABELS.get(name, name)


def tool_labels() -> dict[str, str]:
    return dict(_LABELS)


def add_tool_label(name: str, label: str) -> None:
    """登记适配包里的工具，只影响页面显示。"""

    _LABELS[name] = label
