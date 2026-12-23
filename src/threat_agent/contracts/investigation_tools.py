from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from ..shared import StrictModel
from .activity import EntityIdentity, NormalizedActivity, ObservedRelation
from .data_boundary import ActivityQueryResult
from .evidence import Scope
from .knowledge import KnowledgeConsultationStatus, KnowledgeIntent
from .entity_data import EntityObservation, EntitySnapshot
from .situational_awareness import UnknownFileAlert


# Membership is checked by the per-deployment registry. Persisted traces remain
# readable even if a previous provider is no longer installed.
InvestigationToolName = Annotated[str, Field(pattern=r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$")]

BoundaryErrorCode = Literal[
    "single_host_required",
    "host_out_of_scope",
    "time_out_of_scope",
    "domain_out_of_scope",
    "entity_not_authorized",
    "reference_not_authorized",
]


class BoundaryDenied(StrictModel):
    """Structured pre-/post-execution boundary rejection.

    Carries identifiers only; the content of unauthorized objects must never
    enter events, traces or the model context.
    """

    code: BoundaryErrorCode
    tool_name: str
    message: str
    host_refs: list[str] = Field(default_factory=list)
    reference_ids: list[str] = Field(default_factory=list)


class ToolRuntimeContext(StrictModel):
    tenant_id: str = Field(min_length=1)
    case_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    scope: Scope


class DomainActivityQueryInput(StrictModel):
    """活动查询的通用字段；具体领域子类补充各自专属过滤字段。

    ``activity_type`` 由工具名固定，不出现在任何查询参数里。
    """

    host_refs: list[str] = Field(default_factory=list, description="按主机引用过滤")
    entity_refs: list[str] = Field(default_factory=list, description="按实体引用过滤")
    start_time: datetime | None = Field(default=None, description="查询时间下界（含）")
    end_time: datetime | None = Field(default=None, description="查询时间上界（含）")
    source_event_types: list[str] = Field(default_factory=list, description="按来源事件类型过滤")
    cursor: str | None = Field(default=None, description="分页游标，取上次结果的 next_cursor")
    limit: int = Field(default=200, ge=1, le=1000, description="返回条数上限")

    @model_validator(mode="after")
    def validate_time_range(self) -> "DomainActivityQueryInput":
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("start_time cannot be after end_time")
        return self


class ProcessActivitiesInput(DomainActivityQueryInput):
    process_refs: list[str] = Field(default_factory=list, description="按进程引用过滤")
    operations: list[Literal["create", "execute", "terminate", "observe"]] = Field(
        default_factory=list, description="进程操作：create/execute/terminate/observe"
    )
    executable: str | None = Field(default=None, description="按可执行文件路径过滤")


class NetworkActivitiesInput(DomainActivityQueryInput):
    process_refs: list[str] = Field(default_factory=list, description="按进程引用过滤")
    endpoint_refs: list[str] = Field(default_factory=list, description="按目标端点引用过滤")
    protocols: list[str] = Field(default_factory=list, description="按协议过滤，如 tcp/udp")


class SocketActivitiesInput(DomainActivityQueryInput):
    process_refs: list[str] = Field(default_factory=list, description="按进程引用过滤")
    socket_refs: list[str] = Field(default_factory=list, description="按 socket 引用过滤")


class FileActivitiesInput(DomainActivityQueryInput):
    file_refs: list[str] = Field(default_factory=list, description="按文件引用过滤")
    paths: list[str] = Field(
        default_factory=list,
        description="按完整路径过滤。文件被换掉后引用会变，要看一个路径上先后发生过什么就用这个",
    )
    process_refs: list[str] = Field(default_factory=list, description="按进程引用过滤")
    operations: list[Literal["create", "write", "rename", "delete", "execute", "observe"]] = Field(
        default_factory=list, description="文件操作"
    )


class ServiceActivitiesInput(DomainActivityQueryInput):
    service_refs: list[str] = Field(default_factory=list, description="按服务引用过滤")
    operations: list[Literal["define", "enable", "disable", "start", "stop"]] = Field(
        default_factory=list, description="服务操作"
    )


class PackageActivitiesInput(DomainActivityQueryInput):
    package_refs: list[str] = Field(default_factory=list, description="按软件包引用过滤")
    file_refs: list[str] = Field(default_factory=list, description="按文件引用过滤")


class AssetActivitiesInput(DomainActivityQueryInput):
    asset_refs: list[str] = Field(default_factory=list, description="按资产引用过滤")


class AuthenticationActivitiesInput(DomainActivityQueryInput):
    """查询登录/账号会话事件（登入尝试、su/sudo 会话）。"""

    user_refs: list[str] = Field(default_factory=list, description="按用户引用过滤（如 user:svcmaint）")
    results: list[Literal["success", "failure", "unknown"]] = Field(
        default_factory=list, description="按认证结果过滤"
    )


class ExtensionActivitiesInput(DomainActivityQueryInput):
    extension_schemas: list[str] = Field(
        default_factory=list,
        description="按完整扩展类型标识精确匹配；仅填写已在查询结果中见到的 extension_schema，未知时省略以发现类型。",
    )
    mentions: list[str] = Field(
        default_factory=list, description="只要提到其中任一文字的记录，例如文件名、完整路径、哈希或单号",
    )


class FileContentsInput(StrictModel):
    """读取已采集的文件内容与权限属性。"""

    host_refs: list[str] = Field(default_factory=list, description="按主机引用过滤")
    paths: list[str] = Field(default_factory=list, description="文件完整路径；省略则返回所查主机上全部已采集的文件内容")
    limit: int = Field(default=50, ge=1, le=200, description="返回条数上限")


class ExploreEntityInput(StrictModel):
    entity_ref: str = Field(min_length=1)
    include: list[Literal["identity", "relations", "timeline"]] = Field(
        default_factory=lambda: ["identity", "relations", "timeline"]
    )
    relation_direction: Literal["inbound", "outbound", "both"] = "both"
    start_time: datetime | None = None
    end_time: datetime | None = None
    cursor: str | None = None
    limit: int = Field(default=200, ge=1, le=1000)
    candidate_cursor: str | None = Field(default=None, description="跨来源同名候选的分页游标")
    candidate_limit: int = Field(default=50, ge=1, le=100, description="每页跨来源同名候选数")
    observation_cursor: str | None = Field(default=None, description="实体来源记录的分页游标")
    observation_limit: int = Field(default=20, ge=1, le=100, description="每页实体来源记录数")
    snapshot_cursor: str | None = Field(default=None, description="实体资料的分页游标")
    snapshot_limit: int = Field(default=20, ge=1, le=100, description="每页实体资料数")
    alert_cursor: str | None = Field(default=None, description="关联告警线索的分页游标")
    alert_limit: int = Field(default=20, ge=1, le=100, description="每页关联告警线索数")


class OutOfScopeRelationClue(StrictModel):
    """Minimal cross-host relation clue: identifiers and reason only."""

    relation_id: str
    other_endpoint_ref: str
    reason: Literal["host_out_of_scope"] = "host_out_of_scope"


class SourceAliasCandidate(StrictModel):
    """Same alias in another source; it is a lead, not a resolved identity."""

    entity_ref: str
    alias_ref: str
    source_system: str
    source_partition: str
    matched_alias: str
    reason: str = "来源中的标识相同，仅是待验证线索，不能直接认定为同一实体。"


class EntityExplorationResult(StrictModel):
    identity: EntityIdentity | None = None
    resolved_relations: list[ObservedRelation] = Field(default_factory=list)
    candidate_relations: list[ObservedRelation] = Field(default_factory=list)
    out_of_scope_relations: list[OutOfScopeRelationClue] = Field(default_factory=list)
    source_alias_candidates: list[SourceAliasCandidate] | None = None
    source_alias_candidates_truncated: bool = False
    source_alias_candidates_next_cursor: str | None = None
    observations: list[EntityObservation] | None = None
    observations_next_cursor: str | None = None
    snapshots: list[EntitySnapshot] | None = None
    snapshots_next_cursor: str | None = None
    related_alerts: list[UnknownFileAlert] | None = None
    related_alerts_next_cursor: str | None = None
    timeline: list[NormalizedActivity] = Field(default_factory=list)
    returned_count: int = Field(ge=0)
    next_cursor: str | None = None


class GetRawRecordsInput(StrictModel):
    activity_refs: list[str] = Field(
        min_length=1, max_length=10, description="逐字复制本次活动查询返回的 activities[].activity_id；evidence_references 是另一类引用，不能代替活动 ID。案件上下文中的实体 ID 也不能代替活动 ID。",
    )
    field_paths: list[str] = Field(
        default_factory=list, max_length=20,
        description="要提取的字段路径。原始记录是事件信封（event_id/event_type/observed_at/"
        "source_system/data 等），业务字段位于 data 下；直接写字段名（如 remote_ip）"
        "会自动在 data 下查找，也可显式写 data.remote_ip",
    )
    max_records: int = Field(default=10, ge=1, le=10)


class RawRecordView(StrictModel):
    activity_ref: str
    raw_record_ref: str
    source_system: str
    source_record_id: str
    observed_at: datetime
    payload: dict[str, Any]
    field_selection_applied: bool = False
    missing_field_paths: list[str] = Field(default_factory=list)
    available_field_paths: list[str] = Field(default_factory=list)


class RawRecordResult(StrictModel):
    records: list[RawRecordView] = Field(default_factory=list)
    truncated: bool = False


class CalculateActivityMetricsInput(StrictModel):
    operation: Literal[
        "process_tree", "connection_pattern", "transfer_summary", "file_change_summary"
    ]
    activity_refs: list[str] = Field(
        min_length=1, max_length=1000, description="逐字复制本次活动查询返回的 activities[].activity_id；evidence_references 和案件上下文中的实体 ID 不能代替活动 ID。",
    )
    parameters: dict[str, Any] = Field(default_factory=dict)


class ActivityMetricResult(StrictModel):
    operation: str
    activity_refs: list[str]
    metrics: dict[str, Any]
    limitations: list[str] = Field(default_factory=list)


# -- 知识工具（按用途拆分的研判场景服务入口） ---------------------------------
#
# 三个工具是同一场景服务的不同入口：参数只有业务语义，不含知识源、检索
# 参数或授权信息（RK-01）。知识内容只进入模型上下文作指引，不进入
# Evidence/Fact/Verdict（事实隔离）。


KnowledgeToolName = Literal[
    "lookup_attack_technique",
    "interpret_telemetry_field",
    "consult_judgment_experience",
]


class AttackTechniqueLookupInput(StrictModel):
    """查询 ATT&CK 技术：按已观察到的行为描述做攻击技术映射。"""

    behaviors: list[str] = Field(min_length=1, max_length=20, description="已观察到的行为描述")


class InterpretTelemetryFieldInput(StrictModel):
    """解释告警/日志字段：按字段名或告警类型查询遥测语义。"""

    field_ids: list[str] = Field(min_length=1, max_length=20, description="待解释的字段名或告警类型标识")


class JudgmentExperienceLookupInput(StrictModel):
    """查询研判经验：按行为与待验证假设查询历史研判做法。"""

    behaviors: list[str] = Field(default_factory=list, max_length=20, description="已验证的行为描述")
    hypotheses: list[str] = Field(default_factory=list, max_length=20, description="待验证的假设")


class KnowledgeConsultationRecord(StrictModel):
    """结案知识咨询记录：只记录不阻断，凭引用可追溯（设计 §5）。

    ``query_id`` 是审计关联键：供应方调用明细留在适配层，凭它关联（设计 §7-4）。
    """

    consultation_id: str = Field(min_length=1)
    query_id: str = Field(min_length=1)
    entry: Literal["baseline", KnowledgeToolName]
    intent: KnowledgeIntent
    status: KnowledgeConsultationStatus
    item_refs: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class InvestigationToolTrace(StrictModel):
    sequence: int = Field(ge=1)
    tool_name: InvestigationToolName
    arguments: dict[str, Any]
    result_type: str
    result: dict[str, Any]
    tool_call_id: str | None = None
    model_message: dict[str, Any] = Field(default_factory=dict)


class InvestigationToolLedger(StrictModel):
    query_results: list[ActivityQueryResult] = Field(default_factory=list)
    entity_results: list[EntityExplorationResult] = Field(default_factory=list)
    raw_record_results: list[RawRecordResult] = Field(default_factory=list)
    metric_results: list[ActivityMetricResult] = Field(default_factory=list)
    traces: list[InvestigationToolTrace] = Field(default_factory=list)
    knowledge_consultations: list[KnowledgeConsultationRecord] = Field(default_factory=list)
    authorized_activity_refs: list[str] = Field(default_factory=list)
    authorized_entity_refs: list[str] = Field(default_factory=list)
