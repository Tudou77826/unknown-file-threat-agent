from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any, Callable

from ...contracts import InvestigationReport
from ...contracts.investigation import CandidateVerdict, VerdictLevel
from ...shared.llm import forced_structured, invoke_llm, structured_output_method
from ..domain.models import InvestigationState
from .memory_store import MemoryStore
from .report_draft import ReportDraft
from .report_validation import (
    BEHAVIOR_JUDGMENT_RULE,
    external_assessment_refs,
    ReportValidationIssue,
    executed_query_ids,
)

PROMPT_VERSION = "investigation-report/1.2"


def _archive_cards(memory_store: MemoryStore | None) -> list[dict[str, Any]]:
    """All archive cards: the model-written summary plus the deterministic
    per-round query appendix (tool, arguments digest, returned count,
    negatives, produced IDs)."""
    if memory_store is None:
        return []
    cards: list[dict[str, Any]] = []
    for handle in memory_store.handles():
        block = memory_store.get_archive(handle)
        if block is None:
            continue
        queries: list[dict[str, Any]] = []
        for round_record in block.get("rounds", []):
            for call in round_record.get("tool_calls", []):
                queries.append({
                    "round": round_record.get("round"),
                    "tool": call.get("tool"),
                    "args_digest": call.get("args_digest"),
                    "returned": call.get("returned"),
                    "negative": bool(call.get("negative")),
                    "produced_ids": call.get("ids") or {},
                })
        cards.append({
            "archive_id": block["archive_id"],
            "summary": block["summary"],
            "round_span": block["round_span"],
            "queries": queries,
        })
    return cards


class _ArchiveCoverage:
    """What the archived intervals provably cover, derived from the blocks.

    - ``query_ids`` are exact (a query_id is minted once per activity query);
    - traces are matched against archived tool calls in execution order:
      traces whose ``tool_call_id`` is recorded match exactly, id-less
      traces (middleware runtime) match by chronological per-tool count
      consumption — archived spans are completed rounds, so within one
      tool name the archived instances come first. The gateway normalizes
      arguments before recording (e.g. datetime formats), so argument
      equality must never be the join key;
    - only calls that provably reached the gateway successfully (a returned
      count and no error) join the match — denials and knowledge calls
      produce no gateway trace, and an unmatched trace conservatively
      stays in the tail;
    - entity / metric / raw-record results are only treated as covered when
      every citable object they produced is in the archived ID sets.
    """

    def __init__(self, memory_store: MemoryStore | None):
        self.query_ids: set[str] = set()
        self.activity_ids: set[str] = set()
        self.relation_ids: set[str] = set()
        self._call_ids: set[str] = set()
        self._name_queue: Counter[str] = Counter()
        if memory_store is None:
            return
        for handle in memory_store.handles():
            block = memory_store.get_archive(handle)
            if block is None:
                continue
            for round_record in block.get("rounds", []):
                for call in round_record.get("tool_calls", []):
                    if call.get("error") is None and call.get("returned") is not None:
                        self._name_queue[str(call.get("tool") or "")] += 1
                        call_id = call.get("tool_call_id")
                        if call_id:
                            self._call_ids.add(str(call_id))
                    for kind, values in (call.get("ids") or {}).items():
                        target = {
                            "queries": self.query_ids,
                            "activities": self.activity_ids,
                            "relations": self.relation_ids,
                        }.get(kind)
                        if target is not None:
                            target.update(values)

    def trace_is_archived(self, trace) -> bool:
        call_id = getattr(trace, "tool_call_id", None)
        if call_id:
            if call_id in self._call_ids:
                self._call_ids.discard(call_id)
                return True
            return False
        name = str(trace.tool_name)
        if self._name_queue.get(name, 0) > 0:
            self._name_queue[name] -= 1
            return True
        return False

    def entity_result_is_covered(self, result) -> bool:
        relations = [
            item.relation_id
            for item in (*result.resolved_relations, *result.candidate_relations)
        ]
        activities = [item.activity_id for item in result.timeline]
        if not relations and not activities:
            return False
        return set(relations) <= self.relation_ids and set(activities) <= self.activity_ids

    def activity_refs_are_covered(self, refs: list[str]) -> bool:
        return bool(refs) and set(refs) <= self.activity_ids


def _project_trace(trace) -> dict[str, Any]:
    """Tail trace envelope: keep identity, arguments and status shape.

    Successful gateway results are already carried verbatim by the typed
    sections (``query_results`` / ``entity_results`` / ``metric_results`` /
    ``raw_record_results``); embedding the full result payload again inside
    every trace doubled the report input for no information gain. Failed
    traces stay verbatim — the instructions rely on them for limitations.

    Fields are read from ``model_dump(mode="json")``: the gateway normalizes
    time filters in ``arguments`` into datetime objects, and a bare
    ``dict(trace.arguments)`` leaks them into the composer's ``json.dumps``
    (TypeError: Object of type datetime is not JSON serializable).
    """
    safe = trace.model_dump(mode="json")
    payload = dict(safe.get("result") or {})
    if str(trace.result_type) != "ToolError":
        projected: dict[str, Any] = {}
        if isinstance(payload.get("query_id"), str):
            projected["query_id"] = payload["query_id"]
        for key in ("returned_count",):
            if isinstance(payload.get(key), int):
                projected[key] = payload[key]
        payload = projected
    return {
        "sequence": safe["sequence"],
        "tool_name": str(trace.tool_name),
        "arguments": dict(safe.get("arguments") or {}),
        "result_type": str(trace.result_type),
        "result": payload,
        "tool_call_id": safe.get("tool_call_id"),
    }


def report_context(
    state: InvestigationState, memory_store: MemoryStore | None = None
) -> dict[str, Any]:
    """Report input v2: case background + all archive cards + the projection
    of the not-yet-archived tail + the citable-ID catalog + grounding rules.

    Replaces the full ledger dump of v1: archived intervals are represented
    by their cards (investigator conclusions and negatives) while their ID
    -level facts stay available through ``evidence_catalog``; the citation
    whitelist and every downstream stage (forced structured output,
    grounding validation, constrained rejudgment, deterministic fallback)
    keep reading the ledger and are unaffected by this projection.
    """
    coverage = _ArchiveCoverage(memory_store)
    tail_traces = [
        trace for trace in state.tool_ledger.traces
        if not coverage.trace_is_archived(trace)
    ]
    context: dict[str, Any] = {
        "case_id": state.case_id,
        "case_background": {
            "case_input": dict(state.raw_input),
            "initial_case_scope": state.scope.model_dump(mode="json"),
            "initial_entities": [item.model_dump(mode="json") for item in state.entities],
        },
        "initial_case_scope": state.scope.model_dump(mode="json"),
        "entities": [item.model_dump(mode="json") for item in state.entities],
        "archive_cards": _archive_cards(memory_store),
        # Not-yet-archived tail: full-fidelity ledger entries.
        "query_results": [
            item.model_dump(mode="json")
            for item in state.tool_ledger.query_results
            if item.query_id not in coverage.query_ids
        ],
        "entity_results": [
            item.model_dump(mode="json")
            for item in state.tool_ledger.entity_results
            if not coverage.entity_result_is_covered(item)
        ],
        "metric_results": [
            item.model_dump(mode="json")
            for item in state.tool_ledger.metric_results
            if not coverage.activity_refs_are_covered(list(item.activity_refs))
        ],
        "raw_record_results": [
            item.model_dump(mode="json")
            for item in state.tool_ledger.raw_record_results
            if not coverage.activity_refs_are_covered(
                [record.activity_ref for record in item.records]
            )
        ],
        "tool_traces": [_project_trace(trace) for trace in tail_traces],
        "evidence_catalog": evidence_catalog(state),
        "instructions": [
            "returned_count=0 only means this query returned zero rows under its execution boundary",
            "judge data sufficiency yourself; the data layer provides no Coverage grade",
            "candidate entity relations may guide investigation but cannot be stated as confirmed",
            "all material claims must cite a supplied evidence_id or activity_id",
            "initial_case_scope is case context, not a limit on investigation or proof of queried domains",
            "only query_results represent successful queries; failed tool traces must be stated as limitations",
            "cross-host findings may be reported when supported by queried evidence; unverified leads are not confirmed facts",
            "key_evidence is a list of ReportStatement; put each key judgment basis as one statement citing its evidence",
            "write all natural-language content in Simplified Chinese",
            "archive_cards carry the investigator's stage conclusions and negatives for already-archived intervals; "
            "their IDs are citable exactly when present in evidence_catalog",
            "archive_cards are the investigator's own notes written during the run, not verified facts: "
            "treat every card conclusion as a claim to corroborate against evidence_catalog and the tail query_results "
            "before restating it in the report",
            "evidence_catalog lists every citable activity/evidence/relation ID of the run with per-activity summaries; "
            "it is the authoritative index when a card references an ID whose details are no longer in query_results",
        ],
    }
    if state.knowledge_guidance:
        # 基线检索合并后的调查指引：内容连同来源类别与适用限制一起给出，
        # 但知识条目不是案件证据——引用约束由 instructions 与接地校验双重保证。
        context["knowledge_guidance"] = [
            item.model_dump(mode="json") for item in state.knowledge_guidance
        ]
        context["instructions"].append(
            "knowledge_guidance is external reference only: it may guide wording, "
            "hypotheses and next-step suggestions, but must never be cited as "
            "supporting_evidence_refs or stated as a fact about this case"
        )
    return context


def evidence_catalog(state: InvestigationState) -> dict[str, Any]:
    """Whitelist of citable evidence for constrained rejudgment.

    Identifiers and minimal deterministic summaries only: out-of-scope object
    content never enters the rejudgment context.
    """

    excluded = external_assessment_refs(state)
    activities = []
    for result in state.tool_ledger.query_results:
        for activity in result.activities:
            if activity.activity_id in excluded:
                continue
            activities.append({
                "activity_id": activity.activity_id,
                "type": activity.activity_type,
                "observed_at": activity.observed_at.isoformat(),
                "operation": getattr(activity, "operation", None),
                "subject_refs": list(activity.subject_refs),
            })
    evidence_ids = [
        item.evidence_id
        for result in state.tool_ledger.query_results
        for item in result.evidence_references
    ]
    relations = [
        item.relation_id
        for result in state.tool_ledger.entity_results
        for item in result.resolved_relations
    ]
    return {
        "citable_activity_ids": sorted(set(state.tool_ledger.authorized_activity_refs) - excluded),
        "citable_evidence_ids": sorted(set(evidence_ids) - excluded),
        "citable_relation_ids": sorted(set(relations) - excluded),
        "activity_summaries": activities,
        "executed_query_ids": sorted(executed_query_ids(state)),
    }


class StructuredReportComposer:
    """LLM draft generation and constrained rejudgment; never publishes."""

    def __init__(
        self,
        model: Any,
        event_sink: Callable | None = None,
        *,
        tenant_id: str = "default",
        memory_store: MemoryStore | None = None,
    ):
        self.model_name = str(getattr(model, "model_name", getattr(model, "model", "unknown")))
        if structured_output_method(model) == "json_mode":
            self.structured_model = model.with_structured_output(
                ReportDraft, method="json_mode"
            )
        else:
            self.structured_model = forced_structured(model, ReportDraft)
        self.event_sink = event_sink or (lambda _kind, _message, _details=None: None)
        self.tenant_id = tenant_id
        # Run-scoped archive memory: the compose input projects archived
        # intervals as cards instead of full ledger dumps. Rejudgment keeps
        # its whitelist-driven path and never reads the store.
        self.memory_store = memory_store
        schema = json.dumps(ReportDraft.model_json_schema(), ensure_ascii=False)
        self.system_prompt = BEHAVIOR_JUDGMENT_RULE + (
            "你是未知文件安全调查的主研判模型。基于给定查询接口、实际执行边界、活动与实体关系，"
            "输出结构化简体中文调查报告。不得把查询空结果直接解释为行为未发生，"
            "没有执行过的查询只能写为未调查，不得表述为未观察到；观察结论须限定在实际查询范围内。"
            "不得引用输入外对象，不得把 candidate 关系写成已确认关系。最终威胁判断和数据充分性由你负责。"
            "只输出符合下列 ReportDraft JSON Schema 的 JSON 对象，不得增加字段：" + schema
        )
        self.rejudge_system_prompt = BEHAVIOR_JUDGMENT_RULE + (
            "你是未知文件安全调查的重新研判模型。上一版报告草稿未通过发布校验，"
            "你将收到结构化校验问题、案件初始上下文和本次运行合法证据的白名单。"
            "规则：只能引用白名单中的 ID，不得构造或模糊匹配引用；"
            "引用、事实陈述和结论是一个语义整体，任一单元包含非法引用时必须重写或删除整个单元"
            "（Verdict 单元＝verdict/executive_summary/threat_scenarios/key_evidence 及报告级引用；"
            "Statement 单元＝陈述文本/支撑引用/限制；Scope 单元＝受影响范围/主机与时间断言/确认关系）；"
            "你被明确允许修改、降低或完全放弃原有结论，包括改为证据不足；不得被要求保持原结论。"
            "只输出符合 ReportDraft JSON Schema 的完整 JSON 对象：" + schema
        )

    def compose_draft(self, state: InvestigationState) -> ReportDraft:
        return self._generate(
            self.system_prompt,
            json.dumps(
                report_context(state, memory_store=self.memory_store),
                ensure_ascii=False,
            ),
        )

    def rejudge(
        self,
        state: InvestigationState,
        previous_draft: ReportDraft,
        issues: list[ReportValidationIssue],
        *,
        attempt: int,
    ) -> ReportDraft:
        instruction = json.dumps({
            "task": "根据校验问题重新研判并输出完整的新 ReportDraft",
            "attempt": attempt,
            "previous_draft": previous_draft.model_dump(mode="json"),
            "validation_issues": [
                {
                    "code": issue.code,
                    "location": issue.location,
                    "invalid_refs": issue.invalid_refs,
                }
                for issue in issues
            ],
            "initial_case_scope": state.scope.model_dump(mode="json"),
            "authorized_evidence": evidence_catalog(state),
            "constraint": "只可引用 authorized_evidence 白名单中的 ID；允许改变结论",
        }, ensure_ascii=False)
        return self._generate(self.rejudge_system_prompt, instruction)

    def _generate(self, system_prompt: str, instruction: str) -> ReportDraft:
        # A single large JSON via json_mode; the model can occasionally return
        # malformed/truncated JSON, so the parse is retried with corrective
        # feedback through the shared graded-retry layer.
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": instruction},
        ]

        def invoke_once() -> ReportDraft:
            return ReportDraft.model_validate(self.structured_model.invoke(messages))

        def build_feedback(_attempt: int, error: Exception):
            return {
                "role": "user",
                "content": (
                    "The previous output was not valid ReportDraft JSON. Return only a "
                    "complete JSON object matching the schema, without truncation or "
                    f"extra fields. Parse error: {str(error)[:800]}"
                ),
            }

        def on_attempt(attempt: int) -> None:
            self.event_sink("model_input", "研判报告模型输入", {
                "phase": "judgment_report",
                "attempt": attempt,
                "messages": messages,
            })

        def on_output(_attempt: int, output: ReportDraft) -> None:
            self.event_sink("model_output", "研判报告模型输出", {
                "phase": "judgment_report",
                "output": output.model_dump(mode="json"),
            })

        def on_failure(attempt: int, error: Exception, kind: str) -> None:
            self.event_sink(
                "model_output",
                "研判报告模型输出校验失败" if kind == "parse" else "研判报告模型调用失败",
                {
                    "phase": "judgment_report",
                    "attempt": attempt,
                    "error_type": type(error).__name__,
                    "error_message": str(error),
                },
            )

        return invoke_llm(
            invoke_once,
            messages=messages,
            build_feedback=build_feedback,
            on_attempt=on_attempt,
            on_output=on_output,
            on_failure=on_failure,
            parse_max_attempts=3,
        )


class ReportPublisher:
    """The only component allowed to construct a formal InvestigationReport."""

    def __init__(
        self,
        *,
        tenant_id: str = "default",
        run_id: str = "primary",
        model_name: str = "unknown",
        prompt_version: str = PROMPT_VERSION,
    ):
        self.tenant_id = tenant_id
        self.run_id = run_id
        self.model_name = model_name
        # The assembled pipeline produces the same shape through a different
        # production method; the version string keeps experiments attributable.
        self.prompt_version = prompt_version

    def publish(
        self,
        state: InvestigationState,
        draft: ReportDraft,
        *,
        publication_status: str,
    ) -> InvestigationReport:
        if publication_status not in {"grounded", "fallback"}:
            raise ValueError(f"Unknown publication status: {publication_status}")
        run_id = self.run_id
        # Report versions are minted only at publication; model rejudgment
        # attempts are run events, not report versions.
        digest = hashlib.sha256(f"{state.case_id}:{run_id}:{publication_status}".encode()).hexdigest()[:16]
        return InvestigationReport(
            tenant_id=self.tenant_id,
            case_id=state.case_id,
            source_identity="structured-report-composer",
            report_id=f"report-{digest}", report_version=1, run_id=run_id,
            publication_status=publication_status,
            verdict=draft.verdict, threat_scenarios=draft.threat_scenarios,
            executive_summary=draft.executive_summary,
            current_situation=draft.current_situation, affected_scope=draft.affected_scope,
            attack_chain=draft.attack_chain,
            key_evidence=draft.key_evidence,
            supporting_evidence_refs=draft.supporting_evidence_refs,
            counter_evidence=draft.counter_evidence,
            unresolved_questions=draft.unresolved_questions,
            query_boundary_refs=draft.query_boundary_refs,
            asserted_host_refs=draft.asserted_host_refs,
            asserted_start=draft.asserted_start, asserted_end=draft.asserted_end,
            confirmed_relation_refs=draft.confirmed_relation_refs,
            limitations=draft.limitations,
            producer="judgment-report-graph", model_version=self.model_name,
            prompt_version=self.prompt_version,
        )


class DeterministicFallbackBuilder:
    """Build the machine-recognizable insufficient-evidence fallback draft.

    Carries no safety assertions from the failed draft: no verdict, summary,
    scenarios, statements or relations are copied.
    """

    FALLBACK_SUMMARY = (
        "本次调查未能发布可追溯的正式研判报告：报告引用或内容核对未在预算内通过。"
        "系统不发布原结论或事实断言；这表示报告未通过核对，不能据此认定底层没有证据。"
        "请重新生成报告或补充调查后重新研判。"
    )

    def build_draft(
        self, state: InvestigationState, issues: list[ReportValidationIssue]
    ) -> ReportDraft:
        codes = sorted({issue.code for issue in issues})
        draft = ReportDraft(
            verdict=CandidateVerdict(
                level=VerdictLevel.INSUFFICIENT_EVIDENCE,
                threat_type="unknown",
                summary=self.FALLBACK_SUMMARY,
                supporting_refs=[],
                contradicting_refs=[],
                limitations=["report_grounding_failed"],
            ),
            threat_scenarios=[],
            executive_summary=self.FALLBACK_SUMMARY,
            current_situation=[],
            affected_scope=[],
            key_evidence=[],
            supporting_evidence_refs=[],
            counter_evidence=[],
            unresolved_questions=[
                "报告接地校验未通过，需要重新生成报告或补充调查数据后重新研判",
            ],
            query_boundary_refs=sorted(executed_query_ids(state)),
            asserted_host_refs=list(state.scope.host_ids),
            asserted_start=state.scope.start_time,
            asserted_end=state.scope.end_time,
            confirmed_relation_refs=[],
            limitations=[
                "report_grounding_failed",
                *(f"validation_issue:{code}" for code in codes),
            ],
        )
        self.validate_fallback(draft, state)
        return draft

    @staticmethod
    def validate_fallback(draft: ReportDraft, state: InvestigationState) -> None:
        """Deterministic fallback invariants; violation is a programming error."""

        assert draft.verdict.level == VerdictLevel.INSUFFICIENT_EVIDENCE, (
            "fallback verdict must be insufficient_evidence"
        )
        assert draft.verdict.threat_type == "unknown"
        assert not draft.verdict.supporting_refs and not draft.verdict.contradicting_refs
        assert not draft.threat_scenarios
        assert not draft.current_situation and not draft.affected_scope
        assert not draft.key_evidence and not draft.counter_evidence
        assert not draft.supporting_evidence_refs and not draft.confirmed_relation_refs
        assert set(draft.query_boundary_refs) <= executed_query_ids(state)
        assert set(draft.asserted_host_refs) <= set(state.scope.host_ids)
        assert "report_grounding_failed" in draft.limitations
