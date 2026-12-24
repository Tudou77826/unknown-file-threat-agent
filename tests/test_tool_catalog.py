"""加工具、加查询条件时，漏写一处就在这里报错。"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import typing

import pytest

from threat_agent.contracts import (
    AssetActivity, AuthenticationActivity, ExtensionActivity, FileActivity, NetworkActivity, PackageActivity,
    ProcessActivity, Scope, ServiceActivity, SocketActivity,
)
from threat_agent.contracts import tool_catalog
from threat_agent.contracts.extension_tools import ToolObservation, ToolSpec
from threat_agent.contracts.activity_query import FILTER_LABELS, ActivityQueryBase, own_filters
from threat_agent.contracts.tool_catalog import TOOL_DEFINITIONS, tool_label
from threat_agent.data_foundation.adapters.activity_query import SQLiteActivityQueryAdapter
from threat_agent.judgment.adapters.investigation_tools import (
    _DOMAIN_TOOLS, _QUERY_CLASSES, InvestigationToolGateway,
)
from threat_agent.judgment.application.tool_registry import ToolRegistry
from threat_agent.shared import StrictModel
from threat_agent.trajectory_review.facts import _blocked_by
from threat_agent.trajectory_review.records import StoredRecord

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
COMMON = dict(tenant_id="t", activity_id="a", observed_at=NOW, ingested_at=NOW, source_system="s", source_identity="s",
              source_record_id="a", subject_refs=["host:h"], raw_record_ref="raw", normalizer_version="1",
              extension={"source_event_type": "sample", "source_data": {"note": "工单 7"}})
# 每类一条普通记录；下面拿对不上的条件去查它，必须查不到
RECORDS = {
    "process": ProcessActivity(**COMMON, host_ref="h", process_ref="p", pid=1, executable="/bin/a", operation="execute"),
    "network": NetworkActivity(**COMMON, host_ref="h", process_ref="p", protocol="tcp", operation="connect"),
    "socket": SocketActivity(**COMMON, host_ref="h", socket_ref="k", direction="send"),
    "file": FileActivity(**COMMON, host_ref="h", file_ref="f", path="/tmp/a", operation="write"),
    "service": ServiceActivity(**COMMON, host_ref="h", service_ref="v", operation="stop"),
    "package": PackageActivity(**COMMON, host_ref="h", package_ref="g", operation="install"),
    "asset": AssetActivity(**COMMON, asset_ref="x", operation="observe"),
    "authentication": AuthenticationActivity(**COMMON, host_ref="h", user_ref="u", result="success", operation="login"),
    "extension": ExtensionActivity(**COMMON, extension_schema="e", host_ref="h"),
}
FILTERS = [(domain, name) for domain, model in _QUERY_CLASSES.items() for name in own_filters(model)]


def _query(domain, **filters):
    return _QUERY_CLASSES[domain](tenant_id="t", case_id="c", run_id="r", query_id="q", source_identity="s",
                                  scope=Scope(host_ids=[]), **filters)


def _mismatch(domain, name):
    """一个这条记录对不上的值。取值固定的条件挑另一个合法值。"""

    annotation = _QUERY_CLASSES[domain].model_fields[name].annotation
    if typing.get_origin(annotation) is not list:
        return "对不上的值"
    inner = typing.get_args(annotation)[0]
    if typing.get_origin(inner) is not typing.Literal:
        return ["对不上的值"]
    actual = {getattr(RECORDS[domain], field, None) for field in ("operation", "result")}
    return [next(value for value in typing.get_args(inner) if value not in actual)]


def test_every_domain_has_a_record_to_check_against():
    assert set(RECORDS) == set(_QUERY_CLASSES)
    for domain, record in RECORDS.items():
        assert SQLiteActivityQueryAdapter._matches(record, _query(domain), set())


@pytest.mark.parametrize(("domain", "name"), FILTERS)
def test_every_query_condition_really_filters(domain, name):
    value = _mismatch(domain, name)
    assert not SQLiteActivityQueryAdapter._matches(RECORDS[domain], _query(domain, **{name: value}), set()), (
        f"{domain} 查询的条件 {name} 没有生效：到 contracts/activity_query.py 的 unmet_filters 写怎么比")
    record = RECORDS[domain]
    stored = StoredRecord("a", domain, NOW.isoformat(), "s", "a", "h", record.model_dump(mode="json"))
    assert _blocked_by({name: value}, stored), f"调查梳理说不出 {name} 挡住了记录"
    assert name in FILTER_LABELS, f"给 {name} 写一个中文说法"


def test_tool_arguments_and_queries_carry_the_same_conditions():
    models = {item.name: item.input_model for item in TOOL_DEFINITIONS}
    for name, domain in _DOMAIN_TOOLS.items():
        assert set(models[name].model_fields) | {"activity_type", "scope"} >= set(own_filters(_QUERY_CLASSES[domain]))
        assert set(models[name].model_fields) <= set(_QUERY_CLASSES[domain].model_fields)
    assert set(ActivityQueryBase.model_fields) >= {"host_refs", "start_time", "end_time", "limit", "cursor"}


@pytest.mark.parametrize("item", TOOL_DEFINITIONS, ids=lambda item: item.name)
def test_every_listed_tool_is_complete(item):
    item.input_model.model_validate(item.example)
    assert item.label and item.label != item.name and item.description
    assert item.name in _DOMAIN_TOOLS or callable(getattr(InvestigationToolGateway, item.name, None)), (
        f"{item.name} 还没有实现：到 InvestigationToolGateway 写同名方法")


def test_plugin_tool_can_carry_a_chinese_name(monkeypatch):
    monkeypatch.setattr(tool_catalog, "_LABELS", dict(tool_catalog._LABELS))

    class Request(StrictModel):
        host: str

    spec = ToolSpec("query_site_totals", "按主机查统计", Request, {"host": "h"},
                    lambda *_: ToolObservation(summary="x"))
    assert ToolRegistry([spec]).definitions[-1].label == tool_label(spec.name) == spec.name
    assert ToolRegistry([replace(spec, label="查导出统计")]).definitions[-1].label == "查导出统计"
    assert tool_label(spec.name) == "查导出统计"
