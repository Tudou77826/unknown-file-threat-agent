from __future__ import annotations

from ...contracts import JudgmentResult
from ...judgment.domain.models import InvestigationState


def build_judgment_result(
    state: InvestigationState,
    *,
    tenant_id: str = "default",
    source_identity: str = "judgment-engine",
) -> JudgmentResult:
    if state.verdict is None:
        raise ValueError("A published JudgmentResult requires a verdict")
    evidence_refs = sorted(
        {
            ref.evidence_id
            for result in state.tool_ledger.query_results
            for ref in result.evidence_references
        }
    )
    report = state.investigation_report
    return JudgmentResult(
        tenant_id=tenant_id,
        case_id=state.case_id,
        source_identity=source_identity,
        verdict=state.verdict,
        evidence_refs=evidence_refs,
        asserted_host_refs=list(state.scope.host_ids),
        limitations=list(dict.fromkeys([*state.verdict.limitations, *(report.limitations if report else [])])),
        counter_evidence=[item.model_dump(mode="json") for item in report.counter_evidence] if report else [],
        unresolved_questions=list(report.unresolved_questions) if report else [],
        publication_status=(
            report.publication_status
            if report is not None
            else "grounded"
        ),
    )
