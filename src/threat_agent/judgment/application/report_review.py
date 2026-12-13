"""Model-assisted review of report statements against observed query results.

The reviewer supplies possible issues; it is not an oracle or an evidence
source. Only claims actually present in the draft are admitted for repair.
"""
from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import Field, model_validator

from ...shared import StrictModel
from .report_validation import BEHAVIOR_JUDGMENT_RULE
from .tool_observation import brief_result


class SemanticFinding(StrictModel):
    claim: str = Field(min_length=1, description="报告中需要核查的原文")
    reason: str = Field(min_length=1, description="与查询结果或查询边界的具体矛盾")


class SemanticReview(StrictModel):
    query_boundary_assessment: str = Field(min_length=1, description="先核对主要事实和否定陈述是否落在实际查询范围内")
    authorization_assessment: str = Field(min_length=1, description="逐项核对报告对授权、审批及来源的断言；无相关断言时写明无")
    authorization_status: Literal["not_applicable", "supported", "unsupported"]
    authorization_claim: str = Field(default="", description="若授权断言 unsupported，逐字引用报告中至少一条不支持的断言")
    findings: list[SemanticFinding] = Field(default_factory=list)

    @model_validator(mode="after")
    def unsupported_authorization_has_claim(self) -> "SemanticReview":
        if self.authorization_status == "unsupported" and not self.authorization_claim.strip():
            raise ValueError("unsupported authorization assessment needs a verbatim claim")
        return self


REVIEW_INSTRUCTIONS = BEHAVIOR_JUDGMENT_RULE + (
    "审查调查报告中的具体事实、因果和否定说法是否被本次工具结果支持，"
    "逐条比对查询的主机、时间、过滤条件和返回内容。查询未覆盖的主机或领域不能断言没有行为；"
    "时间接近不等于因果；通信连接不等于看到通信内容。未知文件不等于未登记或未授权。"
    "连接次数多不自动证明固定周期；间隔明显不均或样本不足时，不可把重复连接说成确定的周期行为。"
    "远程执行、身份查询、服务部署和外联也可能是授权维护；报告若断言某项动作不属于正常运维，"
    "应核对是否有适用的维护规范或基线支持，不能仅凭动作本身认定。"
    "注意区分网络层与应用层：网络流量不可解密不等于应用日志没有内容；"
    "若应用记录已经返回部分请求或响应，不能笼统声称所有指令内容都无法确认。"
    "分别判断时间顺序和行为归因：如果各活动及其先后有记录，单纯写『随后发生』不等于声称由同一主体发起；"
    "只有报告明确断言同一主体或因果关系而证据不足时，才据此提出问题。"
    "例如『一个用户登录后，另有服务启动』只陈述先后，不能当成『该用户启动服务』来指责；"
    "核对意见必须针对引文实际包含的断言，不得将其他段落的主体或推断加到引文中。"
    "查询返回空只代表该查询范围内没有结果，不能断言行为没有发生；"
    "尤其注意：主机审批查询为空，只能说明该查询未返回审批记录；其他主机工单的来源或时间不同，"
    "也不能证明本次来源未获批准、部署未授权或账号被越权使用。除非有直接证据或可验证的完整登记范围，"
    "将这些推断写成已确认事实必须提出问题。"
    "如报告因为外部标签而放行或定恶，指出该断言及缺少的行为关联。"
    "只核对判断实际依赖的说法，不能仅因某种数据未查询就断言结论必然错误。"
    "可使用 observed_connection_intervals 中按已返回记录计算的时间差；它只覆盖本次查询结果，不代表完整流量。"
    "案件输入和告警是待核实线索，不自动成为已证实事实；失败的工具不算成功查询。"
    "若输入有截断，不能根据未展示内容断言不存在。"
    "只列有明确依据的实质性问题，claim 必须逐字摘自报告；没有问题返回空 findings。"
    "不要根据没有展示的查询结果猜测事实。只输出符合以下 JSON Schema 的 JSON："
    + json.dumps(SemanticReview.model_json_schema(), ensure_ascii=False)
)


def review_context(state: Any, draft: Any) -> dict[str, Any]:
    """Retain query boundaries and mark any compressed results explicitly."""
    queries = []
    for result in state.tool_ledger.query_results:
        value = result.model_dump(mode="json")
        queries.append({"query_id": value.get("query_id"),
                        "interface": (value.get("interface_definition") or {}).get("interface_id"),
                        "result": brief_result(value)})
    entities = [brief_result(result) for result in state.tool_ledger.entity_results]
    metrics = [result.model_dump(mode="json") for result in state.tool_ledger.metric_results]
    failed_traces = [trace.model_dump(mode="json") for trace in state.tool_ledger.traces if trace.result_type == "ToolError"]
    raw = [result.model_dump(mode="json") for result in state.tool_ledger.raw_record_results]
    raw_json = json.dumps(raw, ensure_ascii=False, default=str)
    connections = {}
    for result in state.tool_ledger.query_results:
        for activity in result.activities:
            if activity.activity_type != "network" or activity.operation != "connect":
                continue
            key = (activity.process_ref, activity.destination_endpoint_ref)
            if all(key):
                connections.setdefault(key, {})[activity.activity_id] = activity.observed_at
    intervals = []
    for (process, endpoint), observations in connections.items():
        timestamps = sorted(observations.values())
        if len(timestamps) > 1:
            intervals.append({"process_ref": process, "endpoint_ref": endpoint,
                              "observed_times": [value.isoformat() for value in timestamps],
                              "interval_seconds": [(b - a).total_seconds() for a, b in zip(timestamps, timestamps[1:])]})
    return {"report": draft.model_dump(mode="json"),
            "case_input_clues": json.loads(json.dumps(state.raw_input, ensure_ascii=False, default=str)),
            "queries": queries, "entity_results": entities, "metric_results": metrics,
            "observed_connection_intervals": intervals, "failed_tool_traces": failed_traces,
            "raw_record_results": raw if len(raw_json) <= 30000 else [],
            "raw_record_results_omitted": len(raw_json) > 30000}


def supported_claim_texts(draft: Any) -> list[str]:
    texts = [draft.executive_summary, draft.verdict.summary, *draft.verdict.limitations,
             *draft.threat_scenarios, *draft.limitations, *draft.unresolved_questions]
    for section in ("current_situation", "affected_scope", "key_evidence", "counter_evidence"):
        for statement in getattr(draft, section):
            texts.extend([statement.text, *statement.limitations])
    return texts
