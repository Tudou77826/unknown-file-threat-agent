from types import SimpleNamespace

import pytest
from threat_agent.data_foundation.ports.evidence_query import AmbiguousEntityReference, DataQueryFailed
from threat_agent.presentation.api.case_graph_projection import project_case_run, project_single_conditions


def test_projection_uses_only_report_citations_with_a_returned_activity():
    def model(**values):
        return SimpleNamespace(**values, model_dump=lambda **_: values)

    verdict = model(level="likely_malicious", supporting_refs=["ev-1", "not-returned"])
    statement = model(text="相关依据", supporting_refs=["ev-1"])
    report = model(publication_status="grounded", verdict=verdict, executive_summary="结论",
                   key_evidence=[statement], counter_evidence=[], supporting_evidence_refs=["ev-1"],
                   limitations=[], unresolved_questions=[])
    events = [SimpleNamespace(details={"result": {
        "activities": [{"activity_id": "activity-1"}, {"activity_id": "activity-not-cited"}],
        "evidence_references": [{"evidence_id": "ev-1", "activity_ref": "activity-1"}],
    }})]
    investigation = SimpleNamespace(run=SimpleNamespace(run_id="run", status="completed", stage="published", error_type=None),
                                    events=events, investigation_report=report)
    activity = SimpleNamespace(activity_type="file", observed_at=__import__("datetime").datetime(2026, 1, 1),
                               subject_refs=["raw-entity"], actor_refs=[], target_refs=[])
    class Data:
        def get_raw_record(self, tenant, ref):
            assert ref == "activity-1"
            return SimpleNamespace(activity=activity, payload={"data": {"path": "/tmp/a"}})
        def resolve_entity(self, tenant, ref):
            return SimpleNamespace(entity_id="entity-1")
    value = project_case_run(investigation, Data())
    assert value["queried_activity_count"] == 2
    assert [e["activity_ref"] for e in value["evidence"]] == ["activity-1"]
    assert value["evidence"][0]["entity_refs"] == ["entity-1"]
    assert value["unmapped_refs"] == ["not-returned"]


def test_incomplete_run_does_not_invent_report_or_evidence():
    investigation = SimpleNamespace(run=SimpleNamespace(run_id="run", status="running", stage="investigating", error_type=None),
                                    events=[], investigation_report=None)
    value = project_case_run(investigation, None)
    assert value["report"] is None and value["evidence"] == []


def test_counter_evidence_is_traceable_without_becoming_supporting_evidence():
    def model(**values):
        return SimpleNamespace(**values, model_dump=lambda **_: values)

    verdict = model(level="suspicious", supporting_refs=["positive"], contradicting_refs=["counter"])
    counter = model(text="已登记维护", supporting_refs=["counter", "empty-query", "missing"])
    key = model(text="查询为空", supporting_refs=["empty-query"])
    report = model(publication_status="grounded", verdict=verdict, executive_summary="结论",
                   key_evidence=[key], counter_evidence=[counter], supporting_evidence_refs=["positive"],
                   limitations=[], unresolved_questions=[])
    events = [SimpleNamespace(details={"result": {"query_id": "empty-query", "activities": [
        {"activity_id": "activity-positive"}, {"activity_id": "activity-counter"}],
        "evidence_references": [{"evidence_id": "positive", "activity_ref": "activity-positive"},
                                {"evidence_id": "counter", "activity_ref": "activity-counter"}]}})]
    investigation = SimpleNamespace(run=SimpleNamespace(run_id="run", status="completed", stage="published", error_type=None),
                                    events=events, investigation_report=report)
    activity = SimpleNamespace(activity_type="asset", observed_at=__import__("datetime").datetime(2026, 1, 1),
                               subject_refs=[], actor_refs=[], target_refs=[])
    class Data:
        def get_raw_record(self, tenant, ref):
            return SimpleNamespace(activity=activity, payload={"id": ref})
    result = project_case_run(investigation, Data())
    assert [e["activity_ref"] for e in result["evidence"]] == ["activity-positive"]
    assert [e["activity_ref"] for e in result["counter_evidence_records"]] == ["activity-counter"]
    assert result["counter_query_refs"] == ["empty-query"]
    assert result["query_refs"] == ["empty-query"] and result["unmapped_refs"] == []
    assert result["query_boundaries"]["empty-query"]["query_id"] == "empty-query"
    assert result["unmapped_counter_refs"] == ["missing"]


def test_single_conditions_count_alerts_without_inventing_unknown_files():
    alerts = [{"host_ref": "host-1", "file_path": "/opt/a"},
              {"host_ref": "host-1", "file_path": "/opt/a"}]
    values = {item["condition"]: item["matches"] for item in project_single_conditions([], alerts)}
    assert values["未知文件事件"] == [{"host": "host-1", "object": "/opt/a", "count": 2}]
    assert values["启用服务"] == [] and values["连接目标端口 443"] == []
    assert project_single_conditions([])[0]["matches"] == []


def test_ambiguous_entity_is_reported_without_guessing_or_hiding_other_errors():
    def model(**values):
        return SimpleNamespace(**values, model_dump=lambda **_: values)
    verdict = model(level="suspicious", supporting_refs=["ev"])
    report = model(publication_status="grounded", verdict=verdict, executive_summary="结论", key_evidence=[],
                   counter_evidence=[], supporting_evidence_refs=["ev"], limitations=[], unresolved_questions=[])
    event = SimpleNamespace(details={"result": {"activities": [{"activity_id": "a"}],
                            "evidence_references": [{"evidence_id": "ev", "activity_ref": "a"}]}})
    investigation = SimpleNamespace(run=SimpleNamespace(run_id="r", status="completed", stage="published", error_type=None),
                                    events=[event], investigation_report=report)
    activity = SimpleNamespace(activity_type="asset", observed_at=__import__("datetime").datetime(2026, 1, 1),
                               subject_refs=["ambiguous"], actor_refs=[], target_refs=[])
    class Data:
        def get_raw_record(self, tenant, ref):
            return SimpleNamespace(activity=activity, payload={"id": ref})
        def resolve_entity(self, tenant, ref):
            raise AmbiguousEntityReference("ambiguous")
    result = project_case_run(investigation, Data())
    assert result["evidence"][0]["entity_refs"] == []
    assert result["evidence"][0]["unresolved_entity_refs"] == ["ambiguous"]
    class FailedData(Data):
        def resolve_entity(self, tenant, ref):
            raise DataQueryFailed("query failed")
    with pytest.raises(DataQueryFailed):
        project_case_run(investigation, FailedData())
