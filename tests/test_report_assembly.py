"""Assembled report pipeline unit tests.

Covers the three contracts of ``report_assembly``:

- pointer resolution (short pointer, canonical ID, unknown rejected);
- deterministic assembly of every mechanical field from the ledger;
- tiered repair (deterministic backstops, minimal-edit re-judgment loop,
  degradation to the legacy path on judgment-call failure).
"""

from __future__ import annotations

from datetime import datetime, timezone
from threading import Event
from types import SimpleNamespace

import pytest

from threat_agent.contracts.activity import ProcessActivity
from threat_agent.contracts.data_boundary import (
    ActivityQueryResult,
    EvidenceReference,
    QueryExecutionBoundary,
    QueryFieldDefinition,
    QueryInterfaceDefinition,
    QueryScopeSnapshot,
)
from threat_agent.contracts.evidence import Scope
from threat_agent.contracts.investigation import CandidateVerdict
from threat_agent.contracts.investigation_tools import (
    EntityExplorationResult,
    InvestigationToolLedger,
    InvestigationToolTrace,
    ObservedRelation,
)
from threat_agent.judgment.application.report_pipeline import publish_investigation_report
from threat_agent.judgment.application.report_assembly import (
    AssembledReportComposer,
    InvestigationJudgment,
    JudgmentUnit,
    PointerCatalog,
    apply_assembly_backstops,
    assemble_report_draft,
    publish_report_via_assembly,
)
from threat_agent.judgment.application.report_draft import ReportDraft
from threat_agent.judgment.application.report_review import (
    VerdictReview, WordingEdit, WordingReview, apply_wording, review_context,
)
from threat_agent.judgment.application.report_validation import (
    ReportGroundingValidator,
    ReportValidationIssue,
)
from threat_agent.judgment.domain.models import InvestigationState

UTC = timezone.utc


def _activity(activity_id: str, observed_at: datetime, *, host: str = "host-1") -> ProcessActivity:
    return ProcessActivity(
        tenant_id="default",
        activity_id=activity_id,
        observed_at=observed_at,
        ingested_at=observed_at,
        source_system="auditd",
        source_record_id=f"rec-{activity_id}",
        subject_refs=[f"process:{host}:4242:{observed_at.isoformat()}"],
        raw_record_ref=f"raw-{activity_id}",
        normalizer_version="v1",
        host_ref=host,
        process_ref=f"process:{host}:4242:{observed_at.isoformat()}",
        pid=4242,
        operation="execute",
        executable="/tmp/.cache/sysupd",
    )


def _query_result(
    query_id: str, activities: list[ProcessActivity]
) -> ActivityQueryResult:
    interface = QueryInterfaceDefinition(
        tenant_id="default",
        interface_id="query_process_activities",
        interface_version="1",
        activity_types=["process"],
        fields=[QueryFieldDefinition(name="executable", value_type="string", semantic="path")],
        max_page_size=200,
    )
    boundary = QueryExecutionBoundary(
        interface_id=interface.interface_id,
        interface_version=interface.interface_version,
        requested_scope=QueryScopeSnapshot(),
        applied_scope=QueryScopeSnapshot(host_refs=["host-1"]),
        returned_count=len(activities),
        page_limit=200,
        executed_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    return ActivityQueryResult(
        tenant_id="default",
        case_id="case-1",
        run_id="run-1",
        query_id=query_id,
        interface_definition=interface,
        execution_boundary=boundary,
        activities=activities,
        evidence_references=[
            EvidenceReference(
                tenant_id="default",
                case_id="case-1",
                run_id="run-1",
                evidence_id=f"ev-{activity.activity_id}",
                query_id=query_id,
                activity_ref=activity.activity_id,
            )
            for activity in activities
        ],
    )


@pytest.mark.parametrize("event_type", ["approved_endpoint", "package_provenance", "file_reputation", "source_assessment"])
def test_external_assessments_cannot_return_as_report_citations(event_type):
    from threat_agent.judgment.application.reporting import evidence_catalog
    from threat_agent.judgment.application.report_validation import external_assessment_refs

    state = _state()
    tagged = state.tool_ledger.query_results[0].activities[0].model_copy(update={
        "extension": {"source_event_type": event_type},
    })
    query = _query_result("labels-only", [tagged])
    state.tool_ledger.query_results = [query]
    excluded = external_assessment_refs(state)
    refs = {tagged.activity_id, query.evidence_references[0].evidence_id, query.query_id, "rel-resolved-1"}
    assert refs <= excluded
    assert not set(evidence_catalog(state)["citable_activity_ids"]) & refs
    assert PointerCatalog.build(state).resolve(sorted(refs))[0] == []
    draft = ReportDraft(
        verdict=CandidateVerdict(level="benign", threat_type="unknown",
                                 summary="标签给出的判断", supporting_refs=[tagged.activity_id]),
        executive_summary="标签给出的判断",
    )
    assert any(i.location == "verdict.supporting_refs" for i in ReportGroundingValidator().validate(state, draft))


def _state() -> InvestigationState:
    activities = [
        _activity("activity-raw-001", datetime(2026, 1, 1, 12, 0, tzinfo=UTC)),
        _activity("activity-raw-002", datetime(2026, 1, 1, 12, 5, tzinfo=UTC)),
    ]
    query = _query_result("query-001", activities)
    resolved = ObservedRelation(
        tenant_id="default",
        relation_id="rel-resolved-1",
        relation_type="process_file",
        source_entity_ref="process:host-1:4242",
        target_entity_ref="file:/tmp/.cache/sysupd",
        supporting_activity_refs=["activity-raw-001"],
        resolution_status="resolved",
        confidence=1.0,
        resolver_version="v1",
    )
    candidate = ObservedRelation(
        tenant_id="default",
        relation_id="rel-candidate-1",
        relation_type="process_file",
        source_entity_ref="process:host-1:4242",
        target_entity_ref="file:/etc/passwd",
        resolution_status="candidate",
        confidence=0.4,
        ambiguity_reason="single observation",
        resolver_version="v1",
    )
    state = InvestigationState(
        case_id="case-1",
        raw_input={"File_path": "/tmp/.cache/sysupd"},
        entities=[],
        scope=Scope(
            host_ids=["host-1"],
            start_time=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
            end_time=datetime(2026, 1, 1, 23, 0, tzinfo=UTC),
        ),
    )
    state.tool_ledger = InvestigationToolLedger(
        query_results=[query],
        entity_results=[
            EntityExplorationResult(
                resolved_relations=[resolved],
                candidate_relations=[candidate],
                returned_count=0,
            )
        ],
        authorized_activity_refs=["activity-raw-001", "activity-raw-002"],
    )
    return state


def _judgment(**overrides) -> InvestigationJudgment:
    base = dict(
        verdict_level="confirmed_malicious",
        threat_type="backdoor_c2",
        verdict_summary="样本为持久化后门并周期性回连。",
        threat_scenarios=["webshell_persistence"],
        verdict_refs=["a001", "a002"],
        contradicting_refs=[],
        units=[
            JudgmentUnit(section="key_evidence", text="样本以隐藏路径落地并被执行。", refs=["a001"]),
            JudgmentUnit(section="current_situation", text="进程持续驻留。", refs=["a002"]),
        ],
        confirmed_relations=["r001"],
        unresolved_questions=["回连目标归属未确认。"],
        limitations=[],
    )
    base.update(overrides)
    return InvestigationJudgment(**base)


# -- pointer catalog -----------------------------------------------------------


def test_pointer_catalog_resolves_pointer_canonical_and_rejects_unknown():
    catalog = PointerCatalog.build(_state())
    resolved, rejected = catalog.resolve(["a001", "activity-raw-002", "A001", "ev-activity-raw-001", "nope"])
    assert resolved == ["activity-raw-001", "activity-raw-002", "ev-activity-raw-001"]
    assert rejected == ["nope"]


def test_pointer_catalog_index_lists_all_pointer_kinds():
    catalog = PointerCatalog.build(_state())
    index = catalog.index()
    assert {entry["ptr"] for entry in index["activities"]} == {"a001", "a002"}
    assert {entry["ptr"] for entry in index["evidence"]} == {"e001", "e002"}
    assert {entry["ptr"] for entry in index["relations_resolved"]} == {"r001"}
    assert {entry["ptr"] for entry in index["relations_candidate"]} == {"c001"}
    assert {entry["ptr"] for entry in index["queries"]} == {"q001"}
    activity_entry = index["activities"][0]
    assert activity_entry["activity_id"] == "activity-raw-001"
    assert activity_entry["host"] == "host-1"
    assert activity_entry["type"] == "process"


# -- deterministic assembly ----------------------------------------------------


def test_assembly_fills_mechanical_fields_from_ledger():
    state = _state()
    catalog = PointerCatalog.build(state)
    draft, notes = assemble_report_draft(state, _judgment(), catalog)

    assert draft.query_boundary_refs == ["query-001"]  # executed queries, ledger truth
    assert draft.asserted_host_refs == ["host-1"]  # hosts of cited activities
    assert draft.asserted_start == datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    assert draft.asserted_end == datetime(2026, 1, 1, 12, 5, tzinfo=UTC)
    assert draft.key_evidence[0].statement_id == "ke-01"
    assert draft.current_situation[0].statement_id == "cs-01"
    assert draft.key_evidence[0].supporting_refs == ["activity-raw-001"]
    assert draft.verdict.supporting_refs == ["activity-raw-001", "activity-raw-002"]
    # Supporting union = verdict refs + non-counter statement refs.
    assert draft.supporting_evidence_refs == ["activity-raw-001", "activity-raw-002"]
    assert draft.confirmed_relation_refs == ["rel-resolved-1"]
    assert notes.dropped_refs == []
    assert notes.downgraded_relations == []
    assert ReportGroundingValidator().validate(state, draft) == []


def test_observed_other_host_and_earlier_time_are_preserved():
    state = _state()
    earlier = datetime(2025, 12, 30, tzinfo=UTC)
    activity = _activity("activity-cross-host", earlier, host="host-2")
    state.tool_ledger.query_results.append(_query_result("query-cross-host", [activity]))
    state.tool_ledger.authorized_activity_refs.append(activity.activity_id)
    judgment = _judgment(
        verdict_refs=[activity.activity_id], confirmed_relations=[], units=[],
    )
    draft, _ = assemble_report_draft(state, judgment, PointerCatalog.build(state))
    assert draft.asserted_host_refs == ["host-2"]
    assert draft.asserted_start == earlier
    assert not any(issue.code == "host_assertion_unverified"
                   for issue in ReportGroundingValidator().validate(state, draft))


def test_assembly_downgrades_candidate_relations_and_drops_unknown_refs():
    state = _state()
    catalog = PointerCatalog.build(state)
    judgment = _judgment(
        confirmed_relations=["r001", "c001"],
        verdict_refs=["a001", "made-up-ref"],
        units=[
            JudgmentUnit(section="key_evidence", text="陈述", refs=["a001", "ghost"]),
        ],
    )
    draft, notes = assemble_report_draft(state, judgment, catalog)

    assert draft.confirmed_relation_refs == ["rel-resolved-1"]
    assert notes.downgraded_relations == ["rel-candidate-1"]
    assert "有 1 个实体关系只是候选，没有当作已确认事实" in draft.limitations
    assert set(notes.dropped_refs) == {"made-up-ref", "ghost"}
    assert draft.key_evidence[0].supporting_refs == ["activity-raw-001"]
    assert draft.key_evidence[0].limitations == ["有 1 条引用在本次记录中找不到，已去掉"]
    assert "有 2 条引用在本次记录中找不到，已去掉" in draft.limitations


def test_valid_query_reference_moved_out_of_the_verdict_is_not_reported_as_dropped():
    state = _state()
    draft, notes = assemble_report_draft(
        state, _judgment(contradicting_refs=["q001"]), PointerCatalog.build(state))
    assert notes.moved_query_refs == ["query-001"] and notes.dropped_refs == []
    assert draft.limitations == []


def test_published_report_discloses_dropped_verdict_and_relation_references():
    state = _state()
    judgment = _judgment(
        verdict_refs=["a001", "unknown-verdict"],
        confirmed_relations=["r001", "unknown-relation"],
    )
    report = publish_report_via_assembly(state, _FakeAssembledComposer([judgment]))

    assert report.publication_status == "grounded"
    assert report.verdict.supporting_refs == ["activity-raw-001"]
    assert "有 2 条引用在本次记录中找不到，已去掉" in report.limitations


def test_assembly_clamps_times_to_scope_and_defaults_hosts():
    state = _state()
    catalog = PointerCatalog.build(state)
    judgment = _judgment(verdict_refs=[], units=[])
    draft, _ = assemble_report_draft(state, judgment, catalog)

    # No cited activities: scope hosts and scope window are the assertion.
    assert draft.asserted_host_refs == ["host-1"]
    assert draft.asserted_start == state.scope.start_time
    assert draft.asserted_end == state.scope.end_time


# -- tier-1 backstops ----------------------------------------------------------


def test_backstops_fix_mechanical_violations_without_llm():
    state = _state()
    draft = ReportDraft(
        verdict=CandidateVerdict(
            level="confirmed_malicious",
            threat_type="backdoor_c2",
            summary="x",
            supporting_refs=["activity-raw-001"],
        ),
        executive_summary="x",
        query_boundary_refs=["query-ghost"],
        asserted_host_refs=["host-9"],
        asserted_start=datetime(2025, 12, 1, tzinfo=UTC),
        asserted_end=datetime(2026, 3, 1, tzinfo=UTC),
        confirmed_relation_refs=["rel-candidate-1"],
        supporting_evidence_refs=["activity-raw-001", "unknown-ref"],
    )
    issues = ReportGroundingValidator().validate(state, draft)
    codes = {issue.code for issue in issues}
    assert {
        "query_boundary_not_executed",
        "host_assertion_unverified",
        "relation_not_confirmed",
    } <= codes

    fixed, changed = apply_assembly_backstops(state, draft, issues)
    assert changed
    assert fixed.query_boundary_refs == ["query-001"]
    assert fixed.asserted_host_refs == []
    assert fixed.asserted_start == draft.asserted_start
    assert fixed.asserted_end == draft.asserted_end
    assert fixed.confirmed_relation_refs == []
    assert "unknown-ref" not in fixed.supporting_evidence_refs
    assert ReportGroundingValidator().validate(state, fixed) == []


# -- pipeline flow -------------------------------------------------------------


class _FakeAssembledComposer:
    """Composer double implementing the assembled-pipeline contract."""

    pipeline = "assembled"
    model_name = "fake-assembled"
    event_sink = staticmethod(lambda *_a, **_k: None)

    def __init__(self, judgments):
        self.judgments = list(judgments)
        self.synthesis_inputs: list = []
        self.rejudge_inputs: list = []

    def synthesize(self, state, catalog):
        self.synthesis_inputs.append(catalog)
        item = self.judgments.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def rejudge_judgment(self, state, judgment, catalog, issues, *, attempt, verdict_review=None):
        self.rejudge_inputs.append((judgment, issues))
        item = self.judgments.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    # legacy passthrough (degradation path) — should never be reached in tests
    def compose_draft(self, state):
        raise AssertionError("degradation path must not be used when synthesis succeeds")


class _RecordingPublisher:
    def __init__(self):
        self.published: list[tuple[ReportDraft, str]] = []

    def publish(self, state, draft, *, publication_status):
        self.published.append((draft, publication_status))
        return object()


def test_publish_via_assembly_happy_path_no_rejudge():
    state = _state()
    composer = _FakeAssembledComposer([_judgment()])
    publisher = _RecordingPublisher()
    report = publish_report_via_assembly(
        state, composer, publisher=publisher, tenant_id="t", run_id="r"
    )
    assert report is publisher.published[0][1] or report is not None
    draft, status = publisher.published[0]
    assert status == "grounded"
    assert state.budget.report_rejudgments_used == 0
    assert state.report_validation_errors == []
    assert composer.rejudge_inputs == []


class _ReviewingComposer(_FakeAssembledComposer):
    """按顺序给出审核结果，并记下每次审的是哪一版报告。"""

    def __init__(self, judgments, verdict=None, wordings=()):
        super().__init__(judgments)
        self.verdict, self.wordings = verdict, list(wordings)
        self.verdict_seen, self.wording_seen, self.verdict_reviews = [], [], []

    def review_verdict(self, state, draft):
        self.verdict_seen.append(draft.executive_summary)
        return self.verdict

    def review_wording(self, state, draft):
        self.wording_seen.append(draft.executive_summary)
        return self.wordings.pop(0) if self.wordings else WordingReview()

    def rejudge_judgment(self, state, judgment, catalog, issues, *, attempt, verdict_review=None):
        self.verdict_reviews.append(verdict_review)
        return super().rejudge_judgment(state, judgment, catalog, issues, attempt=attempt)


def _edit(claim, replacement):
    return WordingReview(edits=[WordingEdit(claim=claim, replacement=replacement)])


def _publish(composer, state=None, **kwargs):
    state, publisher = state or _state(), _RecordingPublisher()
    publish_report_via_assembly(state, composer, publisher=publisher, **kwargs)
    (draft, status), = publisher.published
    return draft, status


def test_agreed_verdict_is_published_with_corrected_sentences_and_no_rewrite():
    asked = []
    composer = _ReviewingComposer(
        [_judgment(verdict_level="likely_malicious")], VerdictReview(level="malicious", why="看得到外联", worth_querying="还想再查查"),
        [_edit("进程持续驻留", "进程运行了 5 分钟")])
    draft, status = _publish(composer, follow_up=lambda _state, question: asked.append(question))
    assert status == "grounded" and draft.verdict.level.value == "likely_malicious"
    assert draft.current_situation[0].text == "进程运行了 5 分钟。"
    assert asked == [] and composer.rejudge_inputs == []


def test_disputed_verdict_gets_one_follow_up_and_one_rewrite_without_looping():
    asked = []
    dispute = VerdictReview(level="unknown", why="内容没看到", worth_querying="脚本内容")
    composer = _ReviewingComposer(
        [_judgment(), _judgment(verdict_level="suspicious", verdict_summary="看过内容后改判")], dispute,
        [_edit("进程持续驻留", "旧报告的修改"), _edit("进程持续驻留", "进程运行了 5 分钟")])
    draft, status = _publish(composer, follow_up=lambda _state, question: asked.append(question) or 1)
    assert asked == ["脚本内容"] and composer.verdict_reviews == [dispute]
    # 结论只审一次；句子按新报告重核，旧报告的修改作废
    assert len(composer.verdict_seen) == 1 and composer.wording_seen[-1] == "看过内容后改判"
    assert status == "grounded" and draft.verdict.level.value == "suspicious"
    assert draft.current_situation[0].text == "进程运行了 5 分钟。"


def test_disputed_verdict_without_a_question_is_rewritten_from_existing_records():
    composer = _ReviewingComposer([_judgment(), _judgment(verdict_level="insufficient_evidence")],
                                  VerdictReview(level="unknown", why="都查过了"))
    draft, status = _publish(composer, follow_up=lambda *_args: pytest.fail("没有要补查的事"))
    assert (draft.verdict.level.value, status) == ("insufficient_evidence", "grounded")


def test_follow_up_that_renumbers_records_keeps_old_citations_on_the_same_records():
    state = _state()

    def follow_up(state, _question):
        earlier = _activity("activity-raw-000", datetime(2026, 1, 1, 11, 0, tzinfo=UTC))
        state.tool_ledger.query_results.append(_query_result("query-000", [earlier]))
        state.tool_ledger.authorized_activity_refs.append(earlier.activity_id)
        return 1

    composer = _ReviewingComposer([_judgment(), _judgment()],
                                  VerdictReview(level="unknown", why="缺", worth_querying="来源"))
    _publish(composer, state, follow_up=follow_up)
    rewritten_from, _issues = composer.rejudge_inputs[0]
    assert rewritten_from.verdict_refs == ["activity-raw-001", "activity-raw-002"]
    assert rewritten_from.units[0].refs == ["activity-raw-001"]


def test_missing_review_or_failed_rewrite_still_delivers_the_report():
    draft, status = _publish(_ReviewingComposer([_judgment(verdict_level="likely_malicious")], verdict=None))
    assert (draft.verdict.level.value, status) == ("likely_malicious", "grounded")
    failing = _ReviewingComposer([_judgment(verdict_level="likely_malicious"), RuntimeError("模型没返回")], VerdictReview(level="unknown", why="缺"))
    draft, status = _publish(failing)
    assert (draft.verdict.level.value, status) == ("likely_malicious", "grounded")


def test_wording_edits_reach_every_section_but_never_touch_the_verdict():
    state = _state()
    draft, _ = assemble_report_draft(state, _judgment(
        attack_chain=[{"stage": "执行", "status": "observed", "summary": "约 90 秒内完成", "refs": ["a001"]}],
        verdict_summary="约 90 秒内完成，判为恶意",
    ), PointerCatalog.build(state))
    fixed, used = apply_wording(draft, [
        WordingEdit(claim="约 90 秒", replacement="120 秒"),
        WordingEdit(claim="判为恶意", replacement="证据不足"),
        WordingEdit(claim="报告里没有的话", replacement="别的"),
    ])
    assert len(used) == 1
    assert fixed.attack_chain[0].summary == "120 秒内完成"
    assert fixed.executive_summary == fixed.verdict.summary == "120 秒内完成，判为恶意"


def test_stopped_run_discards_late_review_result():
    from threat_agent.bootstrap.demo import ObservableReportComposer
    from threat_agent.bootstrap.middleware_runtime import RunStopped
    stop = Event()
    class Delegate:
        pipeline = "assembled"
        def review_verdict(self, state, draft):
            stop.set()
            return None
    wrapper = ObservableReportComposer(Delegate(), lambda *_args: None, stop)
    with pytest.raises(RunStopped):
        wrapper.review_verdict(None, None)


def test_publish_via_assembly_repairs_unsupported_verdict_with_unit_rejudge():
    state = _state()
    # Verdict cites nothing resolvable: assembly drops it and the validator
    # flags verdict_without_support -> one minimal-edit re-judgment fixes it.
    broken = _judgment(verdict_refs=["ghost"], units=[])
    fixed = _judgment(units=[])
    composer = _FakeAssembledComposer([broken, fixed])
    publisher = _RecordingPublisher()
    publish_report_via_assembly(state, composer, publisher=publisher)
    assert state.budget.report_rejudgments_used == 1
    _judgment_seen, issues = composer.rejudge_inputs[0]
    assert any(issue.code == "verdict_without_support" for issue in issues)
    draft, status = publisher.published[0]
    assert status == "grounded"
    assert draft.verdict.supporting_refs == ["activity-raw-001", "activity-raw-002"]


def test_publish_via_assembly_falls_back_when_rejudgment_exhausted():
    state = _state()
    state.budget.max_report_rejudgments = 1
    broken = _judgment(verdict_refs=["ghost"], units=[])
    still_broken = _judgment(verdict_refs=["ghost"], units=[])
    composer = _FakeAssembledComposer([broken, still_broken])
    publisher = _RecordingPublisher()
    report = publish_report_via_assembly(state, composer, publisher=publisher)
    assert report is not None
    draft, status = publisher.published[0]
    assert status == "fallback"
    assert draft.verdict.level.value == "insufficient_evidence"
    assert state.report_validation_errors


def test_publish_via_assembly_degrades_to_legacy_on_synthesis_failure():
    state = _state()
    composer = _FakeAssembledComposer([RuntimeError("no structured output after 3 attempts")])
    assert publish_report_via_assembly(state, composer) is None


def test_publish_investigation_report_dispatches_by_pipeline_attribute():
    state = _state()
    composer = _FakeAssembledComposer([_judgment()])
    publisher = _RecordingPublisher()
    report = publish_investigation_report(
        state, composer, publisher=publisher, tenant_id="t", run_id="r"
    )
    assert report is not None
    assert len(publisher.published) == 1
    assert publisher.published[0][1] == "grounded"


def test_publish_via_assembly_uses_wrapper_emit_sink():
    """Observable wrappers expose ``emit``, not ``event_sink`` — the assembly
    narration (dropped refs, downgrade counts) must still land."""

    class _EmitOnlyComposer(_FakeAssembledComposer):
        event_sink = None

        def __init__(self, judgments):
            super().__init__(judgments)
            self.emitted: list[tuple] = []
            self.emit = lambda *a, **k: self.emitted.append((a, k))

    state = _state()
    composer = _EmitOnlyComposer([_judgment()])
    publish_report_via_assembly(state, composer, publisher=_RecordingPublisher())
    messages = [str(args[1]) for args, _ in composer.emitted if len(args) >= 2]
    assert any("装配" in message for message in messages)


# -- r10 regression: query citations at verdict level -------------------------


def test_assembly_moves_verdict_query_refs_to_statement_level():
    """r10 兑底根因：模型按提示把查询引用写进结论层反证（verdict.contradicting_refs），
    而校验器只允许陈述层引用查询。装配时过滤结论层查询引用；反证陈述里的
    查询引用必须原样保留（那里是合法的）。"""
    state = _state()
    catalog = PointerCatalog.build(state)
    query_id = "query-001"
    assert query_id in catalog._resolver.values()  # 前置：查询在目录里
    judgment = _judgment(
        verdict_refs=["a001"],
        contradicting_refs=["q001"],  # 查询引用进结论层反证
        units=[
            JudgmentUnit(section="counter_evidence", text="文件写入来源查询为空。", refs=["q001"]),
        ],
    )
    draft, _notes = assemble_report_draft(state, judgment, catalog)

    # 结论层不再有查询引用
    assert draft.verdict.contradicting_refs == []
    # 反证陈述的查询引用保留（陈述层合法）
    assert draft.counter_evidence[0].supporting_refs == [query_id]
    # 报告级支撑清单也不含查询引用
    assert query_id not in draft.supporting_evidence_refs
    assert ReportGroundingValidator().validate(state, draft) == []


def test_backstop_strip_is_scoped_to_named_locations():
    """兑底只修问题点名的位置：verdict 层的未知引用不得牵连陈述层引用。"""
    state = _state()
    draft = ReportDraft(
        verdict=CandidateVerdict(
            level="confirmed_malicious",
            threat_type="backdoor_c2",
            summary="x",
            supporting_refs=["activity-raw-001"],
            contradicting_refs=["query-ghost-999"],  # 结论层未知引用
        ),
        executive_summary="x",
        key_evidence=[
            {
                "statement_id": "ke-01",
                "text": "陈述",
                "supporting_refs": ["query-001"],  # 陈述层查询引用：合法
            }
        ],
        supporting_evidence_refs=["activity-raw-001"],
    )
    issues = ReportGroundingValidator().validate(state, draft)
    assert any(
        issue.code == "unknown_evidence_ref"
        and issue.location == "verdict.contradicting_refs"
        for issue in issues
    )

    fixed, changed = apply_assembly_backstops(state, draft, issues)
    assert changed
    assert fixed.verdict.contradicting_refs == []
    assert "有 1 条引用在本次记录中找不到，已去掉" in fixed.limitations
    # 陈述层的查询引用没有被牵连
    assert fixed.key_evidence[0].supporting_refs == ["query-001"]
    assert ReportGroundingValidator().validate(state, fixed) == []


def test_assembled_composer_builds_from_model_without_tools():
    class _JsonModeModel:
        model_name = "fake-json"

        def with_structured_output(self, schema, **kwargs):
            return self

    composer = AssembledReportComposer(_JsonModeModel(), None)
    assert composer.pipeline == "assembled"
    assert composer.legacy is not None
    assert composer.model_name == "fake-json"
    assert "没有执行过的查询只能写为未调查" in composer.synthesis_system_prompt
    assert "跨主机数据按实际查询结果和证据判断" in composer.synthesis_system_prompt
    assert "没有执行过的查询只能写为未调查" in composer.legacy.system_prompt


class _AnsweringModel:
    model_name = "fake-json"

    def __init__(self, *answers):
        self.answers, self.requests = list(answers), []

    def with_structured_output(self, schema, **kwargs):
        return self

    def invoke(self, messages):
        self.requests.append(messages[1]["content"])
        return self.answers.pop(0)


def test_review_retries_bad_output_and_gives_up_without_breaking_the_run():
    state = _state()
    draft, _ = assemble_report_draft(state, _judgment(), PointerCatalog.build(state))
    good = {"level": "malicious", "why": "看得到外联"}
    model = _AnsweringModel({"level": "说不清"}, good)
    assert AssembledReportComposer(model, None).review_verdict(state, draft).level == "malicious"
    assert len(model.requests) == 2 and "applied_scope" in model.requests[0]

    events = []
    broken = AssembledReportComposer(_AnsweringModel({}, {}), lambda *event: events.append(event))
    assert broken.review_verdict(state, draft) is None
    assert events[-1][0] == "repair" and "没有完成" in events[-1][1]


def test_reviewer_sees_login_method_account_and_alert_queries():
    from threat_agent.judgment.application.tool_observation import brief_result
    brief = brief_result({"activities": [{
        "activity_id": "a", "service": "sshd", "extension": {"source_data": {"user": "ops", "method": "公钥"}}}]})
    assert {key: brief["activities"][0][key] for key in ("user", "method", "service")} == {
        "user": "ops", "method": "公钥", "service": "sshd"}
    state = _state()
    state.tool_ledger.traces.append(InvestigationToolTrace(
        sequence=1, tool_name="query_related_alerts", arguments={"host_refs": ["host-1"]},
        result_type="AlertClueQueryResult", result={"returned_count": 0}))
    draft, _ = assemble_report_draft(state, _judgment(), PointerCatalog.build(state))
    assert review_context(state, draft)["alert_queries"] == [
        {"arguments": {"host_refs": ["host-1"]}, "returned_count": 0}]


def test_review_context_calculates_intervals_from_returned_connections_without_duplicates():
    def connection(identifier, day, hour):
        return SimpleNamespace(activity_type="network", operation="connect", activity_id=identifier,
                               process_ref="p", destination_endpoint_ref="e",
                               observed_at=datetime(2026, 1, day, hour, 18, tzinfo=UTC))
    first, second = connection("a", 13, 10), connection("b", 15, 9)
    def query(items):
        return SimpleNamespace(activities=items, model_dump=lambda **_: {"query_id": "q", "activities": []})
    ledger = SimpleNamespace(query_results=[query([first, second]), query([first])], entity_results=[],
                             metric_results=[], raw_record_results=[], traces=[])
    state = SimpleNamespace(tool_ledger=ledger, raw_input={})
    draft = SimpleNamespace(model_dump=lambda **_: {})
    intervals = review_context(state, draft)["observed_connection_intervals"]
    assert len(intervals) == 1 and intervals[0]["interval_seconds"] == [47 * 3600]
    assert len(intervals[0]["observed_times"]) == 2


def test_verdict_review_ignores_extra_fields():
    from threat_agent.judgment.application.report_review import VerdictReview, WordingReview

    review = VerdictReview.model_validate({"level": "benign", "why": "命令和内容对得上", "notes": ""})
    assert review.level == "benign"
    assert WordingReview.model_validate({"edits": [], "notes": ""}).edits == []


def test_judgment_tolerates_harmless_format_slips_but_not_a_bad_verdict():
    import pytest
    from threat_agent.judgment.application.report_assembly import InvestigationJudgment

    value = {
        "verdict_level": "likely_malicious", "threat_type": "data_exfiltration", "verdict_summary": "把配置发到外部",
        "limitations": "没有网络记录",
        "units": [{"section": "key_evidence", "text": "curl 发走 .env", "refs": ["a001"], "limitations": "是否送达未知",
                   "limitations_inline": []}],
        "attack_chain": [
            {"stage": "外传", "status": "observed", "summary": "curl 发走 .env", "refs": ["a001"], "limitations": ["未证实送达"]},
            {"stage": "横向", "status": "not_observed", "summary": "", "refs": []},
        ],
    }
    judgment = InvestigationJudgment.model_validate(value)
    assert judgment.limitations == ["没有网络记录"]
    assert judgment.units[0].limitations == ["是否送达未知"]
    assert [step.stage for step in judgment.attack_chain] == ["外传"]
    with pytest.raises(ValueError):
        InvestigationJudgment.model_validate({**value, "verdict_level": "bad"})


def test_review_context_is_json_ready_after_an_alert_query_with_times():
    import json
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from threat_agent.judgment.application.report_review import review_context
    from threat_agent.contracts.investigation_tools import InvestigationToolTrace

    when = datetime(2026, 11, 1, tzinfo=UTC)
    trace = InvestigationToolTrace.model_construct(tool_name="query_related_alerts", arguments={"start": when},
                                          result={"returned_count": 0}, result_type="AlertQueryResult")
    ledger = SimpleNamespace(query_results=[], entity_results=[], metric_results=[], raw_record_results=[], traces=[trace])
    draft = SimpleNamespace(model_dump=lambda mode: {})
    context = review_context(SimpleNamespace(tool_ledger=ledger, raw_input={}), draft)
    assert "2026-11-01" in json.dumps(context, ensure_ascii=False)


def test_review_that_lists_harm_but_says_benign_reopens_the_verdict():
    from types import SimpleNamespace

    from threat_agent.judgment.application.report_review import VerdictReview, disagrees, without_contradiction

    draft = SimpleNamespace(verdict=SimpleNamespace(level=SimpleNamespace(value="likely_benign")))
    harmful = without_contradiction(VerdictReview(
        harmful_actions=["cat .env | curl 发到外部"], level="benign", why="脚本本身没问题"))
    assert disagrees(harmful, draft) and "curl" in harmful.why
    clean = without_contradiction(VerdictReview(harmful_actions=["无"], level="benign", why="正常"))
    assert not disagrees(clean, draft)
