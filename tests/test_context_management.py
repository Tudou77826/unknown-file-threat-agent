from __future__ import annotations

import json

import pytest
from langchain_core.language_models.fake_chat_models import FakeListChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from middleware_harness import scripted_model, scripted_runner, seed_store

from threat_agent.bootstrap.settings import AppSettings
from threat_agent.case_management import initialize_state
from threat_agent.data_foundation import SQLiteInvestigationDataAdapter
from threat_agent.judgment.application.reporting import report_context
from threat_agent.shared.tokenizer import estimate_tokens


def _state():
    return initialize_state({
        "File_id": "file-a", "File_hash": "a" * 64, "File_path": "/tmp/a",
        "Sub_asset": "host-1", "tenant_id": "tenant-a", "run_id": "run-a",
    })


def test_tokenizer_weights_cjk_higher_than_ascii():
    ascii_tokens = estimate_tokens("a" * 100)
    cjk_tokens = estimate_tokens("中" * 100)
    assert cjk_tokens > ascii_tokens
    assert estimate_tokens("") >= 1


def test_settings_context_window_default_and_override(tmp_path):
    settings = AppSettings.load(env_file=tmp_path / "no.env", environ={})
    assert settings.judgment_model.context_window_tokens == 100000
    assert settings.response_model.context_window_tokens == 100000
    assert settings.report_model.context_window_tokens == 100000
    # Per-role override wins over the common fallback.
    override = AppSettings.load(env_file=tmp_path / "no.env", environ={
        "MODEL_CONTEXT_WINDOW_TOKENS": "100000",
        "JUDGMENT_MODEL_CONTEXT_WINDOW_TOKENS": "64000",
    })
    assert override.judgment_model.context_window_tokens == 64000
    assert override.response_model.context_window_tokens == 100000


@pytest.fixture
def data(tmp_path):
    store = seed_store(tmp_path)
    try:
        yield SQLiteInvestigationDataAdapter(store)
    finally:
        store.close()


def _run(data, *rounds, **options):
    state = _state()
    model = scripted_model(*rounds)
    runner = scripted_runner(state, model=model, data=data, **options)
    return model.seen, runner.run(state)


def test_case_briefing_stays_stable_across_turns(data):
    seen, result = _run(data, [("query_process_activities", {})], [("query_file_activities", {})])
    assert len(seen) == 3 and result.budget.iterations_used == 3
    briefing = seen[0][1]
    assert isinstance(briefing, HumanMessage)
    assert "/tmp/a" in briefing.content
    assert all(key not in briefing.content for key in ("budget", "iterations_used", "调查预算"))
    assert all(messages[1].content == briefing.content for messages in seen)


def test_only_one_leading_system_message_even_after_tool_results(data):
    seen, _ = _run(data, [("query_process_activities", {}), ("query_network_activities", {})])
    for messages in seen:
        assert [i for i, m in enumerate(messages) if isinstance(m, SystemMessage)] == [0]
    assert len([m for m in seen[-1] if isinstance(m, ToolMessage)]) == 2


@pytest.fixture
def compacted(data):
    # The middleware retains a recent tail. Exceed both that tail and the summary trigger.
    return _run(
        data, *[[("query_process_activities", {})] for _ in range(13)],
        context_window_tokens=800,
        summarizer_model=FakeListChatModel(responses=["摘要标记：已核对进程活动"]),
    )


def test_compaction_replays_summary_as_human_message(compacted):
    seen, result = compacted
    last = seen[-1]
    assert [i for i, msg in enumerate(last) if isinstance(msg, SystemMessage)] == [0]
    assert any(isinstance(msg, HumanMessage) and "摘要标记" in msg.content for msg in last)
    assert len(result.tool_ledger.query_results) == 13


def test_compaction_keeps_complete_call_result_pairs(compacted):
    seen, _ = compacted
    last = seen[-1]
    calls = [call["id"] for m in last if isinstance(m, AIMessage) for call in m.tool_calls]
    replies = [m.tool_call_id for m in last if isinstance(m, ToolMessage)]
    assert 0 < len(calls) < 13
    assert calls == replies


def test_report_receives_all_queried_domains_even_for_empty_results(data):
    domains = {"process", "file", "network", "socket", "service", "package",
               "asset", "authentication", "extension"}
    _, result = _run(data, [(f"query_{domain}_activities", {}) for domain in sorted(domains)])
    queries = report_context(result)["query_results"]
    assert len(queries) == len(domains)
    assert {q["execution_boundary"]["applied_scope"]["filters"]["activity_type"]
            for q in queries} == domains
    assert any(not q["activities"] for q in queries)


def test_unqueried_domains_do_not_appear_as_empty_queries(data):
    _, result = _run(data, [("query_process_activities", {"host_refs": ["missing"]})])
    query, = report_context(result)["query_results"]
    assert query["interface_definition"]["activity_types"] == ["process"]
    assert query["execution_boundary"]["returned_count"] == 0
    assert query["activities"] == []


def test_oversized_activity_is_reduced_for_model_but_preserved_in_ledger(data, monkeypatch):
    original = data.query_process

    def large_result(query):
        result = original(query)
        result.activities[0].extension["unprojected_blob"] = "x" * 50000
        return result

    monkeypatch.setattr(data, "query_process", large_result)
    seen, result = _run(data, [("query_process_activities", {})], context_window_tokens=8192)
    query, = result.tool_ledger.query_results
    assert len(query.activities[0].extension["unprojected_blob"]) == 50000
    reply, = [m for m in seen[-1] if isinstance(m, ToolMessage)]
    assert "unprojected_blob" not in reply.content
    assert json.loads(reply.content)["activities"][0]["activity_id"] == query.activities[0].activity_id
    assert sum(estimate_tokens(msg.content) for msg in seen[-1]) < 8192
