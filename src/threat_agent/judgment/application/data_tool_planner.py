from __future__ import annotations

import json
from typing import Any, Callable

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from pydantic import Field

from ...shared import StrictModel
from ...contracts.investigation_tools import InvestigationToolName
from .tool_registry import BUILTINS, TOOL_DEFINITIONS, TOOL_EXAMPLES, ToolRegistry
from ...shared.llm import invoke_llm
from ...shared.tokenizer import estimate_messages_tokens
from ..domain.models import (
    DataToolRequest,
    FinishRequest,
    InvestigationAction,
    InvestigationState,
)
from .report_validation import BEHAVIOR_JUDGMENT_RULE
from .native_tool_calling import (
    build_native_tools,
    parse_tool_calls,
    serialize_messages,
)


class DataToolSelection(StrictModel):
    """Legacy contract retained for stored events; online planning uses native tool calls."""

    action: InvestigationToolName
    objective: str = Field(default="执行下一步受控数据调查", min_length=10)
    arguments: dict[str, Any] = Field(default_factory=dict)


# After this many iterations, append a session-round reminder to the model.
REMINDER_THRESHOLD = 15

# Context compaction triggers once total estimated input reaches this fraction
# of the model's context window.
COMPACTION_TRIGGER_PCT = 0.70

# Keep this many most-recent tool traces as raw text after compaction; older
# traces are folded into the LLM-written progress summary.
KEEP_RECENT_TRACES = 6

# Tool name -> activity_type for progress projection and budget accounting.
_TOOL_TO_ACTIVITY_TYPE = {
    "query_process_activities": "process",
    "query_network_activities": "network",
    "query_socket_activities": "socket",
    "query_file_activities": "file",
    "query_service_activities": "service",
    "query_package_activities": "package",
    "query_asset_activities": "asset",
    "query_authentication_activities": "authentication",
    "query_extension_activities": "extension",
}

# Domain -> activity types for the investigation progress projection.
_DOMAIN_TO_ACTIVITY_TYPES = {
    "process": ["process"],
    "network": ["network", "socket"],
    "file": ["file"],
    "persistence": ["service"],
    "reputation": ["package", "asset"],
    "authentication": ["authentication"],
    "extension": ["extension"],
}

_COMPACTION_SYSTEM_PROMPT = (
    "你是安全调查的上下文压缩器。把一段旧的调查历史压缩成结构化的调查进展摘要，"
    "尽可能保留有价值的信息：查了哪些数据领域及关键发现、发现的关键证据（谁、对什么、"
    "做了什么，保留 evidence_id/activity_id）、已确认或候选的实体关系、以及尚未查证或待确认的缺口。"
    "必须继承上一版摘要中已经记录的内容，再并入新增工具历史里的信息，不得从头重写而丢失旧信息。"
    "只输出结构化的中文摘要，不要输出无关内容。"
)


def describe_investigation_tool(name: str, description: str) -> str:
    return BUILTINS.describe(name, description)


def investigation_tools(registry: ToolRegistry = BUILTINS) -> list:
    return build_native_tools([
        (name, schema, registry.describe(name, description))
        for name, schema, description in registry.definitions
    ])


PLANNER_SYSTEM_PROMPT = BEHAVIOR_JUDGMENT_RULE + (
    "你是未知文件安全调查的取证规划器。根据案件证据和历次工具返回，规划下一步调查动作，"
    "可以一次规划多个工具调用（按顺序执行）。"
    "工具参数必须严格遵循已注册 JSON Schema，不要自行创造字段。"
    "不需要的过滤字段直接省略，不要填写 \"null\"、\"none\" 或空字符串。"
    "案件和 run_id 由系统注入，不得作为工具参数提交。"
    "可根据调查线索查询其他主机及更早或更晚的数据；案件初始主机与时间只是调查起点。"
    "空结果只代表该次查询在执行边界内返回零条，不能据此断言行为没有发生。"
    "候选关系只能用于继续调查，不能当作已确认事实。"
    "不清楚实体引用时可先用 search_entities 搜索，再用 explore_entity 查看其关系和来源活动。"
    "告警中的文件哈希或路径不是文件实体引用；不要将哈希或路径自行拼成 file_ref，"
    "应先从搜索或已返回活动中取得引用，或省略 file_refs 查询并根据返回字段核对文件。"
    "必须根据实际返回内容区分非空与空结果；摘要有截断提示时，可用更小 limit 重查并翻页，不得把未展示部分当作已核实。"
    "涉及活动归因或因果时，核对进程实例、父子关系、会话和时间等直接关联；相同主机或时间接近本身不能证明同一进程或远端指令。"
    "对持续运行的服务或进程，初次执行附近的短时间窗不足以覆盖其后续活动；有查询能力且仍有调查预算时，沿已识别的实例检索更早和更晚的相关活动。"
    "如果告警发现时刻晚于文件或服务首次出现，部署当天的活动不足以覆盖发现前的后续行为；"
    "可对已识别的进程或服务省略时间过滤查询，或分段查询直至告警发现时刻，并按返回的游标翻页。"
    "未覆盖到发现时刻的后续活动仍是调查缺口，不能仅因早期时段结果有限就认为后续没有信息。"
    "如判断依赖通信内容或远端请求，按需查找可用的应用会话或来源记录；未查到内容时不能把时间吻合写成已确认的指令响应。"
    "涉及服务配置、认证、维护或应用会话等上下文时，可按需查询对应领域及扩展活动，并考虑可用的正常行为和反证；未查询的批准或基线保持未知。"
    "涉及可能属于正常维护的账号、部署或服务时，若工具和预算允许，应检索与该账号关联的维护任务及其他主机活动，"
    "比较批准目标、来源、时间和实际行为；若无法查询，保留授权情况未知。成功认证本身不证明行为获授权。"
    "结束前检查是否仍存在可能改变结论的合理解释，以及可查询的反证；对仅查了单主机的审批空结果，考虑同账号或其他主机的相关上下文，不能扩大空结果范围。"
    "host_refs 使用数据层返回的主机原始值，例如 server-01，不要添加 host: 前缀。"
    "get_raw_records 和 calculate_activity_metrics 的参数只能引用本次运行中活动查询返回的活动 ID；"
    "案件上下文里的实体 ID（例如上游上报的进程链）属于线索而非证据，直接引用会被边界拒绝——"
    "需要查看某个进程的原始记录或统计时，先用 query_process_activities 等查询取得活动 ID 再引用它们。"
    "必须逐字复制工具返回的 activities[].activity_id，证据引用列表中的引用不是活动 ID，"
    "不能用于上述活动 ID 参数；禁止按命名规律自行构造或推测 ID。"
    "被拒绝时阅读拒绝原因并更换查询方式，不要重复同一次调用。"
    "当证据足够、进一步查询没有信息增益或预算将尽时，可直接结束调查并说明尚未确认的内容。"
)


def planner_system_prompt(*, memory_contract: bool = True) -> str:
    """PLANNER_SYSTEM_PROMPT + optional memory-contract section.

    实验开关（r8）：glm-5.3-flash 四轮共 20+ 案次零次调用 archive_context，
    记忆契约提示目前只带来 +40% 模型调用数而无归档收益——关闭以隔离其影响；
    归档启用问题解决后恢复默认 True。
    """
    if not memory_contract:
        return PLANNER_SYSTEM_PROMPT
    return PLANNER_SYSTEM_PROMPT + (
        "\n\n"
        "记忆契约（引导，非强制）：上下文是你的工作内存，归档区是你的长期记忆。"
        "一段内容的作用已经兑现——结论落定、方向排除、背景确认——它大概率不再被逐字使用，"
        "此时调用 archive_context 归档它：区间会被收起，原位保留你写的摘要与一份事实附录，"
        "原内容始终可用 recall 取回。摘要写给未来看不到细节的自己："
        "这段做了什么、得到了什么（结论/排除/确认）、留下哪些关键线索；写得含糊，未来就得多花一次探查。"
        "典型节奏（示例非规定）：一条推断的查证得出结论（含排除）时归档该段；"
        "切换新方向前先用 archive_context(from_round=…) 只收走旧方向。"
        "需要细节时用 recall：提一个问题（question）让独立上下文的探查助手去查，答案带引用；"
        "要亲自重看某段推理用句柄展开（archives）；要证据原文用 ID 取回（ids）；"
        "下结论的关键事实以按 ID 取回的原始记录为准。"
        "归档之后不要为找回已归档的细节而重复相同查询——用 recall 取回；"
        "只有需要新的时间窗或新的过滤条件时才再次查询。"
    )


class StructuredDataToolPlanner:
    """Native OpenAI-compatible tool-calling planner controlled by JudgmentGraph."""

    uses_data_tools = True

    def __init__(
        self,
        model: Any,
        event_sink: Callable | None = None,
        *,
        context_window_tokens: int = 100000,
        output_reserve_tokens: int = 4096,
        registry: ToolRegistry = BUILTINS,
    ):
        self.registry = registry
        self.tools = investigation_tools(registry)
        self.model = model
        self.bound_model = model.bind_tools(
            self.tools,
            tool_choice="required",
            strict=True,
            extra_body={"thinking": {"type": "disabled"}},
        )
        self.event_sink = event_sink or (lambda _kind, _message, _details=None: None)
        self.context_window_tokens = context_window_tokens
        self.output_reserve_tokens = output_reserve_tokens
        # Compaction state, persisted on the planner instance across rounds
        # within a single investigation run.
        self._compaction_summary = ""
        self._replay_from = 0
        self.system_prompt = PLANNER_SYSTEM_PROMPT + "需要结束时调用 finish_investigation。"

    def plan(self, state: InvestigationState) -> list[InvestigationAction]:
        messages = self._messages(state)
        self.event_sink("model_input", "研判模型输入", {
            "phase": "judgment_planning",
            "iteration": state.budget.iterations_used,
            "messages": serialize_messages(messages),
            "registered_tools": [
                {"name": tool.name, "description": tool.description,
                 "parameters": tool.args_schema.model_json_schema()}
                for tool in self.tools
            ],
        })
        response = invoke_llm(
            lambda: self.bound_model.invoke(messages),
            on_failure=lambda _attempt, error, _kind: self.event_sink(
                "model_output", "研判模型调用失败", {
                    "phase": "judgment_planning",
                    "iteration": state.budget.iterations_used,
                    "error_type": type(error).__name__,
                    "error_message": str(error),
                }
            ),
        )
        if not isinstance(response, AIMessage):
            response = AIMessage(content=getattr(response, "content", str(response)))
        self.event_sink("model_output", "研判模型输出", {
            "phase": "judgment_planning",
            "iteration": state.budget.iterations_used,
            "content": response.content,
            "tool_calls": response.tool_calls,
            "response_metadata": response.response_metadata,
            "usage_metadata": response.usage_metadata,
            "additional_kwargs": response.additional_kwargs,
            "invalid_tool_calls": response.invalid_tool_calls,
        })
        if not response.tool_calls:
            return [self._finish(state, "模型未请求新的数据工具，使用现有调查结果生成研判报告")]

        data_tool_names = self.registry.names
        actions: list[InvestigationAction] = []
        for index, (name, arguments, call_id) in enumerate(parse_tool_calls(response)):
            if not call_id:
                call_id = f"tool-call-{state.budget.iterations_used}-{index}"
            if name in data_tool_names:
                actions.append(DataToolRequest(
                    tool_name=name,
                    objective=self._objective(name),
                    arguments=arguments,
                    tool_call_id=call_id,
                    model_message={
                        "content": response.content,
                        "tool_call": {"name": name, "args": arguments, "id": call_id, "type": "tool_call"},
                        "additional_kwargs": response.additional_kwargs,
                        "response_metadata": response.response_metadata,
                        "usage_metadata": response.usage_metadata,
                    },
                ))
            elif name == "finish_investigation":
                actions.append(FinishRequest(**arguments))
            else:
                raise ValueError(f"Model requested an unregistered tool: {name}")
        return self._order_actions(actions)

    @staticmethod
    def _order_actions(actions: list[InvestigationAction]) -> list[InvestigationAction]:
        # finish_investigation must run last: if the model mixed it with other
        # calls, move it to the end so remaining queries still execute first.
        finish = [item for item in actions if isinstance(item, FinishRequest)]
        others = [item for item in actions if not isinstance(item, FinishRequest)]
        return others + finish

    def _messages(self, state: InvestigationState) -> list[Any]:
        # Message layout (prefix-cache friendly):
        #   [0] system_prompt                 — byte-stable; the ONLY system message,
        #                                          since qwen/DashScope rejects any
        #                                          additional system role mid-conversation
        #   [1] case_context (no budget)      — byte-stable
        #   [2] progress summary (optional)   — written once, replaced only on compaction
        #   [3..] raw tool call pairs         — most-recent traces, kept verbatim
        #   [last] dynamic state message      — changes each round, recomputed only
        # Mid-conversation injections (summary, dynamic state) are delivered as
        # tagged HumanMessages: providers such as qwen/DashScope allow exactly one
        # system message and it must come first.
        prefix = [
            SystemMessage(content=self.system_prompt),
            HumanMessage(content=json.dumps(self._case_context(state), ensure_ascii=False)),
        ]
        dynamic = self._build_dynamic_state(state)
        self._maybe_compact(state, prefix, dynamic)
        tool_history = self._build_tool_history(state)
        return prefix + tool_history + dynamic

    def _case_context(self, state: InvestigationState) -> dict[str, Any]:
        """Byte-stable case context: no budget/round/progress fields."""
        return {
            "case_id": state.case_id,
            "initial_case_scope": state.scope.model_dump(mode="json"),
            "entities": [item.model_dump(mode="json") for item in state.entities],
            "claims": [item.model_dump(mode="json") for item in state.claims],
        }

    def _compaction_threshold_tokens(self) -> int:
        return int(COMPACTION_TRIGGER_PCT * self.context_window_tokens)

    def _maybe_compact(
        self,
        state: InvestigationState,
        prefix: list[Any],
        dynamic: list[Any],
    ) -> None:
        """Compress old tool history once total input crosses the trigger.

        Raw history is replayed verbatim below the threshold; only when the
        whole message list reaches 70% of the window do we fold the oldest
        traces into an LLM-written summary.
        """
        traces = state.tool_ledger.traces
        # Nothing to fold if the un-summarized span is already small enough.
        if len(traces) - self._replay_from <= KEEP_RECENT_TRACES:
            return
        current = prefix + self._build_tool_history(state) + dynamic
        if estimate_messages_tokens(current) < self._compaction_threshold_tokens():
            return
        self._compact(state)

    def _compact(self, state: InvestigationState) -> None:
        traces = state.tool_ledger.traces
        keep_from = max(self._replay_from, len(traces) - KEEP_RECENT_TRACES)
        if keep_from <= self._replay_from:
            return
        to_compact = traces[self._replay_from:keep_from]
        summary = self._generate_summary(self._compaction_summary, to_compact)
        if summary:
            self._compaction_summary = summary
            self._replay_from = keep_from

    def _generate_summary(self, previous: str, traces: list) -> str | None:
        items = [
            {
                "tool": trace.tool_name,
                "arguments": trace.arguments,
                "result": trace.result,
            }
            for trace in traces
        ]
        payload = json.dumps(
            {"previous_summary": previous or None, "new_tool_history": items},
            ensure_ascii=False,
        )
        messages = [
            {"role": "system", "content": _COMPACTION_SYSTEM_PROMPT},
            {"role": "user", "content": payload},
        ]

        def invoke_once() -> str:
            response = self.model.invoke(messages)
            content = getattr(response, "content", "")
            if isinstance(content, list):
                content = "".join(str(part) for part in content)
            return str(content or "").strip()

        try:
            text = invoke_llm(
                invoke_once,
                parse_max_attempts=1,
                transport_max_attempts=2,
                transport_backoff=1.0,
            )
        except Exception:
            # Compaction is best-effort: on failure keep history verbatim and
            # retry on a later round. Never drop information silently.
            return None
        return text or None

    def _build_tool_history(self, state: InvestigationState) -> list[Any]:
        """Replay tool history: summary first, then recent raw traces verbatim."""
        messages: list[Any] = []
        if self._compaction_summary:
            messages.append(HumanMessage(
                content=f"<investigation_history_summary>\n{self._compaction_summary}\n</investigation_history_summary>"
            ))
        for trace in state.tool_ledger.traces[self._replay_from:]:
            call_id = trace.tool_call_id or f"trace-{trace.sequence}"
            ai = AIMessage(
                content=trace.model_message.get("content", ""),
                tool_calls=[{
                    "name": trace.tool_name,
                    "args": trace.arguments,
                    "id": call_id,
                    "type": "tool_call",
                }],
                additional_kwargs=dict(trace.model_message.get("additional_kwargs") or {}),
                response_metadata=dict(trace.model_message.get("response_metadata") or {}),
            )
            tool = ToolMessage(
                content=json.dumps(trace.result, ensure_ascii=False),
                tool_call_id=call_id,
                name=trace.tool_name,
                status="error" if trace.result_type == "ToolError" else "success",
            )
            messages.append(ai)
            messages.append(tool)
        return messages

    def _build_dynamic_state(self, state: InvestigationState) -> list[Any]:
        """Assemble the trailing per-round state message (budget + progress + reminder)."""
        progress = self._build_progress(state)
        parts: list[str] = [json.dumps(progress, ensure_ascii=False)]
        if state.budget.iterations_used > REMINDER_THRESHOLD:
            parts.append(
                f"{{system_remind}}可用会话轮次：{state.budget.iterations_used}/{state.budget.max_iterations} {{/system_remind}}"
            )
        return [HumanMessage(content="\n".join(parts))]

    def _build_progress(self, state: InvestigationState) -> dict[str, Any]:
        """Deterministic progress projection derived from the tool ledger."""
        queried: dict[str, dict[str, int]] = {}
        explored: dict[str, dict[str, int]] = {}
        for trace in state.tool_ledger.traces:
            activity_type = _TOOL_TO_ACTIVITY_TYPE.get(trace.tool_name)
            if activity_type is not None:
                bucket = queried.setdefault(activity_type, {"queries": 0, "returned": 0})
                bucket["queries"] += 1
                bucket["returned"] += self._trace_returned_count(trace.result)
            elif trace.tool_name == "explore_entity":
                ref = (trace.arguments or {}).get("entity_ref")
                if ref:
                    bucket = explored.setdefault(ref, {"resolved": 0, "candidate": 0})
                    result = trace.result
                    if isinstance(result, dict):
                        bucket["resolved"] += len(result.get("resolved_relations") or [])
                        bucket["candidate"] += len(result.get("candidate_relations") or [])

        all_supported = {item for values in _DOMAIN_TO_ACTIVITY_TYPES.values() for item in values}
        unqueried = sorted(all_supported - set(queried))

        return {
            "round": state.budget.iterations_used,
            "queried_domains": queried,
            "unqueried_domains": unqueried,
            "explored_entities": explored,
            "evidence_refs": len(state.tool_ledger.authorized_activity_refs),
            "initial_case_scope": {
                "host_ids": state.scope.host_ids,
                "allowed_domains": state.scope.allowed_domains,
            },
        }

    @staticmethod
    def _trace_returned_count(result: dict[str, Any]) -> int:
        if not isinstance(result, dict):
            return 0
        boundary = result.get("execution_boundary") or {}
        if isinstance(boundary, dict) and "returned_count" in boundary:
            return int(boundary["returned_count"] or 0)
        if "returned_count" in result:
            return int(result["returned_count"] or 0)
        activities = result.get("activities") or result.get("timeline") or []
        return len(activities) if isinstance(activities, list) else 0

    @staticmethod
    def _objective(name: str) -> str:
        return {
            "query_related_alerts": "查询关联告警并获取待验证的调查线索",
            "query_process_activities": "查询进程活动并获取可引用数据对象",
            "query_network_activities": "查询网络活动并获取可引用数据对象",
            "query_socket_activities": "查询 socket 活动并获取可引用数据对象",
            "query_file_activities": "查询文件活动并获取可引用数据对象",
            "query_service_activities": "查询服务活动并获取可引用数据对象",
            "query_package_activities": "查询软件包活动并获取可引用数据对象",
            "query_asset_activities": "查询资产活动并获取可引用数据对象",
            "query_authentication_activities": "查询认证活动并获取可引用数据对象",
            "query_extension_activities": "查询扩展活动并获取可引用数据对象",
            "search_entities": "查找安全实体及其来源引用",
            "explore_entity": "沿已知实体身份和关系继续调查关联活动与上下文",
            "get_raw_records": "读取已授权活动对应的原始记录以核对关键字段",
            "calculate_activity_metrics": "对已授权活动执行确定性计算以验证行为模式",
        }.get(name, "查询业务数据并核实相关活动记录")

    @classmethod
    def _finish(cls, state: InvestigationState, objective: str) -> FinishRequest:
        return FinishRequest(objective=objective)
