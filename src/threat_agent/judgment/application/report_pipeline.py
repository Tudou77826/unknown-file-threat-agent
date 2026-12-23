"""Validate, repair and publish a report after the middleware investigation."""
from __future__ import annotations

from ..domain.models import InvestigationState


def publish_investigation_report(
    state: InvestigationState,
    composer,
    *,
    validator=None,
    coordinator=None,
    fallback_builder=None,
    publisher=None,
    follow_up=None,
    tenant_id: str = "default",
    run_id: str = "primary",
):
    """Publish the investigation result with the configured report composer.

    Stages per Feature 14: draft -> grounding validation -> constrained
    rejudgment within budget -> cited-evidence gate -> final consistency ->
    publish grounded or fallback. Reference filtering, evidence capability
    math and fallback field assembly live in the collaborators.

    Composers exposing ``pipeline == "assembled"`` route through the
    assembled pipeline first (one judgment call + deterministic assembly +
    tiered repair); it returns ``None`` on judgment-call failure and this
    legacy flow then runs unchanged — the optimization degrades, never
    blocks.
    """
    from .evidence_gate import gate_verdict
    from .report_assembly import assembled_pipeline_supported, publish_report_via_assembly
    from .report_repair import ReportRepairCoordinator
    from .report_validation import ReportGroundingValidator
    from .reporting import DeterministicFallbackBuilder, ReportPublisher

    validator = validator or ReportGroundingValidator()
    coordinator = coordinator or ReportRepairCoordinator(composer, validator)
    fallback_builder = fallback_builder or DeterministicFallbackBuilder()
    publisher = publisher or ReportPublisher(
        tenant_id=tenant_id,
        run_id=run_id,
        model_name=str(getattr(composer, "model_name", "unknown")),
    )

    if assembled_pipeline_supported(composer):
        report = publish_report_via_assembly(
            state,
            composer,
            validator=validator,
            fallback_builder=fallback_builder,
            publisher=publisher,
            follow_up=follow_up,
            tenant_id=tenant_id,
            run_id=run_id,
        )
        if report is not None:
            return report
        # Judgment call degraded — fall through to the legacy flow below.

    draft = composer.compose_draft(state)
    outcome = coordinator.evaluate(
        state, draft, max_rejudgments=state.budget.max_report_rejudgments
    )
    draft = outcome.draft
    state.budget.report_rejudgments_used = outcome.rejudgments_used

    issues = outcome.issues
    if not issues:
        gated_verdict = gate_verdict(state, draft.verdict)
        draft = draft.model_copy(update={"verdict": gated_verdict})
        # Final consistency after the deterministic gate (downgrade adds a
        # limitation; grounding must still hold on the gated draft).
        issues = validator.validate(state, draft)

    if issues:
        state.report_validation_errors = [
            f"{issue.code}@{issue.location}" for issue in issues
        ]
        fallback_draft = fallback_builder.build_draft(state, issues)
        return publisher.publish(state, fallback_draft, publication_status="fallback")

    state.report_validation_errors = []
    return publisher.publish(state, draft, publication_status="grounded")
