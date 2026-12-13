from __future__ import annotations

import copy
import json
from typing import Any, Callable, Protocol

from pydantic import ValidationError

from ...contracts import (
    JudgmentResult,
    KnowledgeConsultationResult,
    ResponseContext,
)
from ...shared.draft_editor import DraftEdits, apply_edits
from ...shared.llm import forced_structured, invoke_llm, structured_output_method
from ..domain.models import ResponseProposal


class ResponsePlanner(Protocol):
    def propose(
        self,
        judgment: JudgmentResult,
        knowledge: KnowledgeConsultationResult | None,
        validation_errors: list[str],
        response_context: ResponseContext | None = None,
    ) -> ResponseProposal: ...


# Few-shot exemplar 1: a high-impact containment action done properly. Weaker
# models imitate the shape — impact narration, a conservative approval class
# and rollback steps — instead of having to recognize "high risk" on their own.
_EXAMPLE_HIGH_IMPACT = {
    "actions": [
        {
            "action_id": "act-isolate",
            "action_type": "isolate_host",
            "target_refs": ["server-01"],
            "rationale": "证据显示 PID 1234 通过 /tmp/.cache/sysupd 持久化并每分钟回连 203.0.113.50:443（引用 judgment 中的连接与 socket 活动），隔离主机是切断 C2 通道最直接的手段",
            "judgment_refs": ["activity-raw-net-001", "activity-raw-net-004", "activity-raw-socket-out"],
            "preconditions": ["确认 203.0.113.50 不承载任何合法业务", "通知业务负责人并约定窗口"],
            "expected_impact": "隔离 server-01 可能中断主机网络通信及依赖该主机的业务；受影响的服务、持续时间和恢复成本尚未核实，需与业务负责人确认。误判时可解除隔离，但不能据此保证没有业务损失",
            "approval_class": "security_lead",
            "rollback_steps": ["解除网络隔离策略", "验证主机恢复内网连通", "观察 15 分钟确认无异常回连"],
            "verification_steps": ["确认不再出现到 203.0.113.50 的新连接", "复查 sysupd.service 已停止且未自启"],
        }
    ],
    "missing_context": ["缺少 203.0.113.50 的威胁情报归属"],
    "residual_risk": ["样本可能已在其他主机落地，隔离单机不能阻断横向扩散"],
}

# Few-shot exemplar 2: conservative advice when the verdict is not reliable.
_EXAMPLE_CONSERVATIVE = {
    "actions": [
        {
            "action_id": "act-collect",
            "action_type": "collect_more_data",
            "target_refs": ["server-02"],
            "rationale": "当前证据不足以定性，先补齐进程与网络遥测再研判",
            "judgment_refs": ["evidence-ref-sample-1"],
            "preconditions": ["确认采集代理在线"],
            "expected_impact": "只读采集可能产生资源开销；具体影响和采集通道需在执行前核实",
            "approval_class": "none",
            "rollback_steps": [],
            "verification_steps": ["确认新增数据可被查询接口返回"],
        },
        {
            "action_id": "act-review",
            "action_type": "manual_review",
            "target_refs": ["server-02"],
            "rationale": "结论可靠性不足，需要人工复核告警原文与采样样本",
            "judgment_refs": ["evidence-ref-sample-1"],
            "preconditions": ["安全值班同事可接手"],
            "expected_impact": "无系统影响，仅占用人工复核时间",
            "approval_class": "none",
            "rollback_steps": [],
            "verification_steps": ["复核结论回填到工单"],
        }
    ],
    "missing_context": ["告警样本本体尚未取得"],
    "residual_risk": ["复核期间样本可能继续运行"],
}


class StructuredResponsePlanner:
    """Use a chat model's structured-output capability for response planning."""

    def __init__(self, model: Any, event_sink: Callable | None = None):
        self.model = model
        self.event_sink = event_sink or (lambda _kind, _message, _details=None: None)
        if structured_output_method(model) == "json_mode":
            self.structured_model = model.with_structured_output(
                ResponseProposal, method="json_mode"
            )
        else:
            self.structured_model = forced_structured(model, ResponseProposal)
        # 定点修补绑定：整写失败后，模型只交编辑指令而不是重写整份草稿
        # （str_replace 纪律：锚点必须逐字命中，程序只动被点名的字段）。
        self.repair_model = forced_structured(model, DraftEdits)
        self.repair_system_prompt = (
            "你是结构化草稿的修复器。上一版处置建议草稿未通过校验，你只输出定点编辑，"
            "不要重写整份草稿。规则：set 修改已存在字段时必须给 anchor=当前值，"
            "anchor 不匹配的编辑会被拒绝；字段缺失时 set 不带 anchor 直接补值；"
            "insert 向数组指定位置插入完整对象（追加用末尾下标）；remove 删除。"
            "被拒绝的编辑会在回执里给出实际当前值，按它重新定位。"
            "已合格的部分不会被改动。只输出符合 DraftEdits JSON Schema 的对象。"
            + json.dumps(DraftEdits.model_json_schema(), ensure_ascii=False)
        )
        self.max_repair_rounds = 2
        self.system_prompt = (
            "Return one JSON object matching the ResponseProposal schema. "
            "The top-level keys are actions, missing_context and residual_risk; "
            "do not wrap the object in ResponsePlan or add contract metadata. "
            "Return no more than three actions. "
            "Write all natural-language fields in Simplified Chinese. "
            "Create a response advisory plan. Judgment facts are read-only. "
            "Preserve judgment.counter_evidence, unresolved_questions and limitations: "
            "do not claim an alternative has been excluded, an action is unauthorized, "
            "or business impact is absent when the judgment leaves it unverified. "
            "Describe unresolved conditions as preconditions for human verification. "
            "Do not invent business dependencies, impact duration, blast radius, "
            "data-loss guarantees, reversibility, approval authority or policy terms. "
            "If context does not establish them, explicitly say they are unknown "
            "and require verification; describe possible impact conditionally. "
            "An IP-only block does not establish a port, host or policy scope: "
            "do not assert it affects only one port or host without a specific "
            "supported action scope. Reversing a rule does not guarantee business "
            "recovery. Read-only collection may still consume resources. "
            "Every action must include rationale, preconditions, expected impact, "
            "approval class, rollback steps, verification steps, and resolvable "
            "judgment references. approval_class must be exactly one of none, operator, "
            "security_lead, business_owner. Never claim that an action "
            "was executed. "
            "Every action must read like an operational work card, not a slogan: "
            "rationale cites the judgment evidence and explains the causal chain; "
            "expected_impact is a real impact narration — what the action touches, "
            "the potential business/availability cost, the blast radius if the "
            "judgment is wrong, and whether it is reversible where supported. "
            "High-impact discipline: any action that isolates, blocks, quarantines, "
            "terminates or deletes — regardless of how you name it — must carry "
            "approval_class of operator or above and non-empty rollback_steps, "
            "and its expected_impact must state the availability cost. "
            # 处置知识并列呈现规则（设计 §6-3）：知情权优先，不按来源取舍
            "The knowledge object is merged disposal knowledge: every qualified item "
            "from every source is present, labeled with source_category and its "
            "category_limitations. Do not drop, downweight or hide any item because "
            "of its source; weigh items by relevance only. When multiple references "
            "disagree, present them side by side in your rationale, state that "
            "multiple references exist, and give at most one recommendation with "
            "reasons — never silently discard a reference. When two same-level "
            "policies conflict, present both, mark the conflict explicitly, and "
            "require human confirmation via approval_class of security_lead or "
            "above. Knowledge presentation never weakens the final constraints: "
            "every action must still pass asset-condition checks, disposal policy "
            "and the approval flow. Cite knowledge you relied on in "
            "knowledge_refs using each item's exact "
            "knowledge_id@version#chunk_id reference. "
            "If judgment.publication_status is 'fallback', the verdict did not "
            "survive grounding validation: use ONLY the action types "
            "re_run_analysis, collect_more_data or manual_review. Any other "
            "action type will be rejected. "
            "Follow the exemplar matching the situation. "
            "Exemplar A — malicious verdict, high-impact containment done properly: "
            + json.dumps(_EXAMPLE_HIGH_IMPACT, ensure_ascii=False)
            + " "
            "Exemplar B — insufficient/fallback verdict, conservative advice only: "
            + json.dumps(_EXAMPLE_CONSERVATIVE, ensure_ascii=False)
            + " "
            "JSON schema: "
            + json.dumps(ResponseProposal.model_json_schema(), ensure_ascii=False)
        )

    def propose(
        self,
        judgment: JudgmentResult,
        knowledge: KnowledgeConsultationResult | None,
        validation_errors: list[str],
        response_context: ResponseContext | None = None,
    ) -> ResponseProposal:
        payload = {
            "judgment": judgment.model_dump(mode="json"),
            "knowledge": knowledge.model_dump(mode="json") if knowledge else None,
            "validation_errors": validation_errors,
            "response_context": (
                response_context.model_dump(mode="json") if response_context else None
            ),
        }
        messages = [
            {
                "role": "system",
                "content": self.system_prompt,
            },
            {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
        ]

        captured: dict[str, Any] = {"partial": None, "errors": ""}

        def invoke_once() -> ResponseProposal:
            return ResponseProposal.model_validate(self.structured_model.invoke(messages))

        def build_feedback(_attempt: int, error: Exception):
            return {
                "role": "user",
                "content": (
                    "The previous JSON did not match ResponseProposal. Return only a "
                    "corrected JSON object with the exact schema and enum values. "
                    f"Validation error: {str(error)[:1200]}"
                ),
            }

        def on_attempt(attempt: int) -> None:
            self.event_sink("model_input", "处置建议模型输入", {
                "phase": "response_advisory",
                "attempt": attempt,
                "messages": messages,
            })

        def on_output(_attempt: int, output: ResponseProposal) -> None:
            self.event_sink("model_output", "处置建议模型输出", {
                "phase": "response_advisory",
                "output": output.model_dump(mode="json"),
            })

        def on_failure(attempt: int, error: Exception, kind: str) -> None:
            self.event_sink(
                "model_output",
                "处置建议模型输出校验失败" if kind == "parse" else "处置建议模型调用失败",
                {
                    "phase": "response_advisory",
                    "attempt": attempt,
                    "error_type": type(error).__name__,
                    "error_message": str(error),
                },
            )
            # 整写失败的残稿留底：有它就可以走定点修补，而不是再整写一遍。
            partial = getattr(error, "args_payload", None)
            if isinstance(partial, dict) and partial:
                captured["partial"] = partial
                captured["errors"] = str(error)

        # 第一轮整写（解析预算 1：失败立刻转入修补，不再整写重试）；
        # 无残稿的失败（模型没按工具调用作答）保留一次带纠错反馈的整写重试。
        last_error: Exception | None = None
        for attempt in (1, 2):
            try:
                return invoke_llm(
                    invoke_once,
                    messages=messages,
                    build_feedback=build_feedback,
                    on_attempt=on_attempt,
                    on_output=on_output,
                    on_failure=on_failure,
                    parse_max_attempts=1,
                )
            except RuntimeError as error:
                last_error = error
                if isinstance(captured["partial"], dict) and captured["partial"]:
                    repaired = self._repair_draft(messages, captured)
                    if repaired is not None:
                        return repaired
                    raise last_error
                captured["partial"] = None
                feedback = build_feedback(attempt, error)
                if feedback is not None:
                    messages.append(feedback)
        raise last_error

    def _repair_draft(self, messages: list, captured: dict[str, Any]) -> ResponseProposal | None:
        """Targeted repair of the failed draft (str_replace discipline).

        The model emits edit operations only; the applier enforces exact
        anchors and touches nothing else. Each round feeds validation
        errors and rejected-edit receipts back. Returns None when repair
        cannot produce a valid proposal — the caller then degrades exactly
        as before.
        """

        draft = copy.deepcopy(captured["partial"])
        error_text = str(captured.get("errors") or "")[:2000]
        for attempt in range(1, self.max_repair_rounds + 1):
            instruction = json.dumps({
                "task": "只输出修补上一版草稿所需的定点编辑（DraftEdits）",
                "broken_draft": draft,
                "validation_errors": [error_text],
                "rules": [
                    "set 补缺失字段（无 anchor）；改已存在字段必须带 anchor=当前值",
                    "insert 可向 actions 追加完整新建议（下标=当前长度）",
                    "不要重写整份草稿；未列出的字段不会被改动",
                ],
            }, ensure_ascii=False)
            repair_messages = [
                *messages,
                {"role": "assistant", "content": json.dumps(draft, ensure_ascii=False)},
                {"role": "user", "content": instruction},
                {"role": "system", "content": self.repair_system_prompt},
            ]

            def invoke_edits() -> DraftEdits:
                return DraftEdits.model_validate(self.repair_model.invoke(repair_messages))

            def on_edits_failure(round_attempt: int, error: Exception, kind: str) -> None:
                self.event_sink(
                    "model_output",
                    "处置建议修补编辑校验失败" if kind == "parse" else "处置建议修补编辑调用失败",
                    {
                        "phase": "response_advisory",
                        "call": "draft_repair",
                        "attempt": attempt,
                        "round_attempt": round_attempt,
                        "error_type": type(error).__name__,
                        "error_message": str(error)[:500],
                    },
                )

            try:
                edits = invoke_llm(
                    invoke_edits,
                    messages=repair_messages,
                    parse_max_attempts=2,
                    on_failure=on_edits_failure,
                )
            except Exception as error:
                self.event_sink("repair", "处置建议定点修补失败，转入降级", {
                    "phase": "response_advisory",
                    "attempt": attempt,
                    "error_type": type(error).__name__,
                    "error_message": str(error)[:500],
                })
                return None

            result = apply_edits(draft, edits.edits)
            self.event_sink("repair", f"处置建议草稿定点修补（第 {attempt} 轮）", {
                "phase": "response_advisory",
                "call": "draft_repair",
                "attempt": attempt,
                "edits_total": len(edits.edits),
                "edits_applied": len(result.applied),
                "edits_rejected": [
                    {"index": item.index, "reason": item.reason} for item in result.rejected
                ],
            })
            draft = result.draft
            try:
                proposal = ResponseProposal.model_validate(draft)
            except ValidationError as error:
                error_text = str(error)[:2000]
                continue
            self.event_sink("model_output", "处置建议修补后草稿通过校验", {
                "phase": "response_advisory",
                "call": "draft_repair",
                "attempt": attempt,
                "output": proposal.model_dump(mode="json"),
            })
            return proposal
        return None
