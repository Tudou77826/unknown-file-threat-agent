from __future__ import annotations

from threat_agent.contracts import AttackChainStep, InvestigationReport, ReportStatement
from threat_agent.contracts.investigation import CandidateVerdict, VerdictLevel
from threat_agent.judgment.application.report_assembly import (
    AttackChainUnit,
    InvestigationJudgment,
    PointerCatalog,
    assemble_report_draft,
)
from threat_agent.judgment.application.report_draft import ReportDraft
from threat_agent.judgment.application.report_validation import ReportGroundingValidator
from threat_agent.judgment.application.reporting import ReportPublisher
from threat_agent.judgment.domain.models import InvestigationState
from threat_agent.contracts.evidence import Scope


from threat_agent.case_management import initialize_state


def _minimal_state() -> InvestigationState:
    return initialize_state({
        "File_id": "f-ac-1",
        "File_hash": "a" * 64,
        "File_path": "/tmp/x",
        "Sub_asset": "server-01",
    })


def test_attack_chain_step_ungrounded_observed_downgrades_to_inferred():
    state = _minimal_state()
    catalog = PointerCatalog.build(state)
    judgment = InvestigationJudgment(
        verdict_level=VerdictLevel.INSUFFICIENT_EVIDENCE,
        threat_type="backdoor_c2",
        verdict_summary="证据不足",
        attack_chain=[
            AttackChainUnit(stage="初始进入", status="missing", summary="未观测到入口", refs=[]),
            AttackChainUnit(stage="进程执行", status="observed", summary="未引用证据的断言", refs=[]),
        ],
    )
    draft, _ = assemble_report_draft(state, judgment, catalog)
    assert len(draft.attack_chain) == 2
    assert draft.attack_chain[0].status == "missing"
    assert draft.attack_chain[1].status == "inferred"

    report = ReportPublisher(run_id="run-ac-1").publish(state, draft, publication_status="grounded")
    assert len(report.attack_chain) == 2
    assert report.attack_chain[0].step_id == "ac-01"


def test_attack_chain_validator_rejects_unknown_refs():
    state = _minimal_state()
    draft = ReportDraft(
        verdict=CandidateVerdict(
            level=VerdictLevel.INSUFFICIENT_EVIDENCE,
            threat_type="backdoor_c2",
            summary="证据不足",
        ),
        executive_summary="证据不足",
        attack_chain=[
            AttackChainStep(
                step_id="ac-01",
                stage="进程执行",
                status="observed",
                summary="执行了未知文件",
                supporting_refs=["act-fabricated-999"],
            )
        ],
        asserted_host_refs=["server-01"],
    )
    issues = ReportGroundingValidator().validate(state, draft)
    assert any(
        issue.code == "unknown_evidence_ref" and "attack_chain[ac-01]" in issue.location
        for issue in issues
    )
