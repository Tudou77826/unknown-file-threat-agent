"""自检要说得出：哪类没接、缺了影响什么、哪个条件没生效。"""
from __future__ import annotations

import pytest

from threat_agent.bootstrap.evalset_adapter import open_case
from threat_agent.bootstrap.evalset_tasks import EVALSET_ROOT, load_evalset
from threat_agent.bootstrap.provider_check import IMPACT, ProviderProbe, describe
from threat_agent.contracts.situational_awareness import QueryPage, UnknownFileAlert
from threat_agent.contracts.tool_catalog import TOOL_DEFINITIONS
from threat_agent.data_foundation.adapters.situational_awareness import SituationalAwarenessDataAdapter
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from threat_agent.judgment.adapters.investigation_tools import _DOMAIN_TOOLS


@pytest.fixture
def source(tmp_path):
    case = next(case for case in load_evalset(EVALSET_ROOT, split="all")
                if {"run", "file", "content", "login"} <= {fact.kind for fact in case.facts})
    opened = open_case(case, tmp_path)
    alert = UnknownFileAlert(tenant_id="default", source_system="s", source_record_id="1", source_identity="s",
                             host_ref=case.host, file_path=case.target.path)
    yield SQLiteUnifiedInvestigationDataAdapter(opened.activity_store), alert
    opened.activity_store.close()


class Changed:
    """在好用的数据源上改坏一处。"""

    def __init__(self, base, **methods):
        self.base, self.methods = base, methods

    def __getattr__(self, name):
        return self.methods.get(name) or getattr(self.base, name)


def check(source, **methods):
    base, alert = source
    data = SituationalAwarenessDataAdapter(Changed(base, **methods), alerts=lambda query: QueryPage(records=[alert]))
    probe = ProviderProbe(data, "default", [alert])
    return {item.tool: item for item in probe.run()}, probe, describe(data, "default", [alert])


def test_every_data_tool_is_checked_and_explained():
    assert set(_DOMAIN_TOOLS) <= set(IMPACT) <= {item.name for item in TOOL_DEFINITIONS}


def test_a_working_source_raises_no_false_alarm(source):
    found, probe, text = check(source)
    for tool in ("query_process_activities", "query_file_activities", "query_file_contents",
                 "query_authentication_activities", "query_related_alerts", "get_raw_records", "explore_entity"):
        assert found[tool].status == "有数据", (tool, found[tool])
    assert "没有生效" not in text and "反而查不到" not in text and "没接" not in text and "出错" not in text
    assert not probe.out_of_reach() and not probe.opening()


@pytest.mark.parametrize("ignored", ["paths", "operations", "host_refs", "file_refs"])
def test_an_ignored_filter_is_named(source, ignored):
    base, _ = source

    def query_file(query):
        blank = {"operations": [], "paths": [], "host_refs": [], "file_refs": []}[ignored]
        return base.query_file(query.model_copy(update={ignored: blank}))

    found, _, _ = check(source, query_file=query_file)
    broken = [note for note in found["query_file_activities"].problems if "没有生效" in note]
    assert len(broken) == 1 and ignored in broken[0]


def test_missing_and_failing_sources_are_told_apart(source):
    def fail(query):
        raise ConnectionError("postgres://user:password@db")

    found, probe, text = check(source, query_process=fail, query_extension=None)
    assert found["query_process_activities"][1:3] == ("出错", "ConnectionError")
    assert "password" not in text and IMPACT["query_process_activities"] in text
    bare = SituationalAwarenessDataAdapter(alerts=lambda query: QueryPage(records=[source[1]]))
    text = describe(bare, "default", [source[1]])
    assert text.count("没接 ·") == len(IMPACT) - 2  # 相关告警接了；没有样本时原始记录无从验证
    assert "后门、数据外传、勒索" in text


def test_host_written_differently_is_pointed_out(source):
    base, alert = source
    found, _, text = check((base, alert.model_copy(update={"host_ref": "host:" + alert.host_ref})))
    assert found["query_process_activities"].status == "接了，没查到"
    assert "主机名是不是同一种写法" in text


def test_missing_next_page_and_empty_command_lines_are_reported(source):
    base, _ = source

    def query_process(query):
        result = base.query_process(query)
        return result.model_copy(update={
            "activities": [row.model_copy(update={"command_line": None}) for row in result.activities],
            "execution_boundary": result.execution_boundary.model_copy(update={"next_cursor": None})})

    found, _, _ = check(source, query_process=query_process)
    notes = " ".join(found["query_process_activities"].problems)
    assert "command_line 全是空的" in notes and "游标" in notes


def test_file_content_in_the_wrong_place_is_reported(source):
    base, _ = source

    def query_extension(query):
        result = base.query_extension(query)
        return result.model_copy(update={"activities": [row.model_copy(update={
            "extension": {**row.extension, "source_data": {"text": "x"}}}) for row in result.activities]})

    found, _, _ = check(source, query_extension=query_extension)
    notes = " ".join(found["query_file_contents"].problems)
    assert "source_data.path" in notes and "source_data.content" in notes
