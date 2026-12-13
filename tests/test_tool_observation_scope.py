from threat_agent.judgment.application.tool_observation import brief_result


def test_empty_query_brief_preserves_scope_and_does_not_claim_no_behavior():
    scope = {"host_refs": ["host-1"], "start_time": "2026-01-01T00:00:00Z", "filters": {"path": "/tmp/a"}}
    result = {
        "activities": [],
        "evidence_references": [],
        "execution_boundary": {"returned_count": 0, "applied_scope": scope, "page_limit": 50, "next_cursor": None},
    }
    brief = brief_result(result)
    assert brief["applied_scope"] == scope
    assert brief["returned_count"] == 0
    assert "不能证明" in brief["observation"]


def test_query_brief_marks_truncated_activity_list():
    result = {
        "activities": [{"activity_id": str(i)} for i in range(52)],
        "evidence_references": [{"activity_ref": str(i), "evidence_id": f"evidence-{i}"} for i in range(52)],
        "execution_boundary": {"returned_count": 52, "next_cursor": "page-2"},
    }
    brief = brief_result(result)
    assert len(brief["activities"]) == 50
    assert brief["next_cursor"] == "page-2"
    assert "前50条" in brief["display_note"]
    assert brief["activities"][0]["evidence_ids"] == ["evidence-0"]
    assert "evidence-50" not in brief["evidence_references"]


def test_brief_preserves_all_of_a_moderate_page_and_associates_citations():
    result = {"activities": [{"activity_id": str(i), "process_ref": f"p-{i}"} for i in range(39)],
              "evidence_references": [{"activity_ref": str(i), "evidence_id": f"ev-{i}"} for i in range(39)],
              "execution_boundary": {"returned_count": 39, "next_cursor": None}}
    brief = brief_result(result)
    assert len(brief["activities"]) == 39 and len(brief["evidence_references"]) == 39
    assert brief["activities"][38]["evidence_ids"] == ["ev-38"]


def test_network_brief_preserves_application_trace_origin_and_content():
    activity = {"activity_id": "a", "activity_type": "network", "operation": "observe",
                "extension": {"source_event_type": "application_session_observed", "source_data": {
                    "evidence_origin": "application_trace", "session_id": "conn-25",
                    "content": {"request_id": "req-25", "request": "query_current_identity"}}}}
    brief = brief_result({"activities": [activity], "execution_boundary": {"returned_count": 1}})["activities"][0]
    assert brief["evidence_origin"] == "application_trace"
    assert brief["session_id"] == "conn-25" and "req-25" in brief["content_preview"]


def test_empty_extension_query_explains_exact_type_filter():
    result = {
        "activities": [],
        "execution_boundary": {"returned_count": 0, "applied_scope": {
            "filters": {"activity_type": "extension", "extension_schemas": ["dns"]},
        }},
    }
    assert "完整标识精确匹配" in brief_result(result)["observation"]


def test_brief_exposes_outcome_and_marks_large_extension_content():
    result = {
        "activities": [{"activity_id": "a", "activity_type": "extension", "outcome": "failure",
                        "extension_schema": "test/schema", "extension": {"source_data": {"detail": "x" * 5000}}}],
        "execution_boundary": {"returned_count": 1},
    }
    activity = brief_result(result)["activities"][0]
    assert activity["outcome"] == "failure"
    assert activity["extension_schema"] == "test/schema"
    assert activity["extension_data_truncated"] is True
    assert len(activity["extension_data_preview"]) == 4000


def test_brief_keeps_activity_entity_references_and_marks_truncation():
    result = {"activities": [{"activity_id": "a", "subject_refs": [f"entity-{i}" for i in range(25)],
                              "actor_refs": ["actor-1"], "target_refs": ["target-1"]}],
              "execution_boundary": {"returned_count": 1}}
    activity = brief_result(result)["activities"][0]
    assert activity["subject_refs"] == [f"entity-{i}" for i in range(20)]
    assert activity["subject_refs_truncated"] is True
    assert activity["actor_refs"] == ["actor-1"] and activity["target_refs"] == ["target-1"]
