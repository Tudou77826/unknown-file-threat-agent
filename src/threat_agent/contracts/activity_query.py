from __future__ import annotations

from datetime import datetime
import json
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from .common import ContractModel
from .evidence import Scope


class ActivityQueryBase(ContractModel):
    run_id: str = Field(min_length=1)
    query_id: str = Field(min_length=1)
    activity_type: str = Field(min_length=1)
    scope: Scope
    host_refs: list[str] = Field(default_factory=list)
    entity_refs: list[str] = Field(default_factory=list)
    start_time: datetime | None = None
    end_time: datetime | None = None
    source_event_types: list[str] = Field(default_factory=list)
    limit: int = Field(default=200, ge=1, le=1000)
    cursor: str | None = None

    @model_validator(mode="after")
    def validate_time_range(self) -> "ActivityQueryBase":
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("start_time cannot be after end_time")
        return self


class ProcessActivityQuery(ActivityQueryBase):
    activity_type: Literal["process"] = "process"
    process_refs: list[str] = Field(default_factory=list)
    operations: list[Literal["create", "execute", "terminate", "observe"]] = Field(default_factory=list)
    executable: str | None = None


class NetworkActivityQuery(ActivityQueryBase):
    activity_type: Literal["network"] = "network"
    process_refs: list[str] = Field(default_factory=list)
    endpoint_refs: list[str] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)


class SocketActivityQuery(ActivityQueryBase):
    activity_type: Literal["socket"] = "socket"
    process_refs: list[str] = Field(default_factory=list)
    socket_refs: list[str] = Field(default_factory=list)


class FileActivityQuery(ActivityQueryBase):
    activity_type: Literal["file"] = "file"
    process_refs: list[str] = Field(default_factory=list)
    file_refs: list[str] = Field(default_factory=list)
    operations: list[Literal["create", "write", "rename", "delete", "execute", "observe"]] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)


class ServiceActivityQuery(ActivityQueryBase):
    activity_type: Literal["service"] = "service"
    service_refs: list[str] = Field(default_factory=list)
    operations: list[Literal["define", "enable", "disable", "start", "stop"]] = Field(default_factory=list)


class PackageActivityQuery(ActivityQueryBase):
    activity_type: Literal["package"] = "package"
    file_refs: list[str] = Field(default_factory=list)
    package_refs: list[str] = Field(default_factory=list)


class AuthenticationActivityQuery(ActivityQueryBase):
    activity_type: Literal["authentication"] = "authentication"
    user_refs: list[str] = Field(default_factory=list)
    results: list[Literal["success", "failure", "unknown"]] = Field(default_factory=list)


class AssetActivityQuery(ActivityQueryBase):
    activity_type: Literal["asset"] = "asset"
    asset_refs: list[str] = Field(default_factory=list)


class ExtensionActivityQuery(ActivityQueryBase):
    activity_type: Literal["extension"] = "extension"
    extension_schemas: list[str] = Field(default_factory=list)
    mentions: list[str] = Field(default_factory=list)


def own_filters(query: ActivityQueryBase | type[ActivityQueryBase]) -> list[str]:
    """这一类查询自己的条件，不含主机、时间这些每类都有的。"""

    model = query if isinstance(query, type) else type(query)
    return [name for name in model.model_fields if name not in ActivityQueryBase.model_fields]


# 条件的中文说法，页面和调查梳理用
FILTER_LABELS = {
    "executable": "程序路径等于", "operations": "动作只要", "protocols": "协议只要",
    "process_refs": "只看", "file_refs": "只看文件", "entity_refs": "只看实体",
    "service_refs": "只看服务", "endpoint_refs": "只看地址", "socket_refs": "只看会话",
    "user_refs": "只看账号", "asset_refs": "只看资产", "package_refs": "只看软件包",
    "start_time": "时间从", "end_time": "时间到",
    "source_event_types": "来源类型只要", "extension_schemas": "扩展类型只要",
    "results": "结果只要", "paths": "路径等于", "mentions": "提到",
}

# 条件 → 记录里要对上的字段
_SAME_VALUE = {
    "operations": "operation", "paths": "path", "protocols": "protocol", "results": "result",
    "extension_schemas": "extension_schema",
}
# 第一版接口就有的条件由数据适配包自己负责；后来加的，旧适配包不认识，宿主会再筛一遍
_SINCE_FIRST_VERSION = {"executable", "operations", "protocols", "results", "extension_schemas"}


def unmet_filters(record: Any, asked: Any) -> list[str]:
    """这条记录不符合哪些条件。加一个按内容筛选的条件，就在这里写怎么比。

    本地查询、宿主复筛和调查梳理都用它。引用、主机和时间由各数据源处理。
    两个参数都可以是对象或字典。
    """

    def read(source: Any, name: str) -> Any:
        return source.get(name) if isinstance(source, dict) else getattr(source, name, None)

    unmet = []
    executable = read(asked, "executable")
    if executable and read(record, "executable") != executable:
        unmet.append("executable")
    for name, field in _SAME_VALUE.items():
        wanted = read(asked, name)
        if wanted and read(record, field) not in wanted:
            unmet.append(name)
    words = [str(word).casefold() for word in read(asked, "mentions") or [] if str(word).strip()]
    if words:
        written = json.dumps(read(record, "extension") or {}, ensure_ascii=False, default=str).casefold()
        if not any(word in written for word in words):
            unmet.append("mentions")
    return unmet


def ignored_by_older_adapters(record: Any, asked: Any) -> bool:
    return bool(set(unmet_filters(record, asked)) - _SINCE_FIRST_VERSION)


ActivityQuery = Annotated[
    ProcessActivityQuery
    | NetworkActivityQuery
    | SocketActivityQuery
    | FileActivityQuery
    | ServiceActivityQuery
    | PackageActivityQuery
    | AssetActivityQuery
    | AuthenticationActivityQuery
    | ExtensionActivityQuery,
    Field(discriminator="activity_type"),
]
