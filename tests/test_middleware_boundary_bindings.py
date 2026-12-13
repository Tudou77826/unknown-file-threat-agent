"""Investigation-facing denial and data-source failure behavior."""

import json
from datetime import datetime, timezone

import pytest

from threat_agent.agent_middleware import BoundaryViolationError
from threat_agent.bootstrap.middleware_bindings import (
    SingleHostToolBoundary,
    investigation_gateway_tools,
)
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import InvestigationToolLedger, Scope, ToolRuntimeContext
from threat_agent.data_foundation.ports.evidence_query import (
    DataQueryFailed,
    UnsupportedDataQuery,
)


def _binding():
    context = ToolRuntimeContext(
        tenant_id="tenant", case_id="case", run_id="run",
        scope=Scope(
            host_ids=["host-a"],
            start_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            end_time=datetime(2026, 1, 8, tzinfo=timezone.utc),
        ),
    )
    ledger = InvestigationToolLedger()
    policy = SingleHostBoundaryPolicy(tenant_id="tenant", case_id="case", run_id="run")
    return SingleHostToolBoundary(policy, context, ledger), context, ledger


@pytest.mark.parametrize("arguments", [
    {"host_refs": ["host-b"]},
    {"start_time": "2025-12-31T00:00:00Z"},
])
def test_initial_host_and_time_do_not_restrict_queries(arguments):
    binding, _, _ = _binding()
    binding.authorize("query_process_activities", arguments, {})


def test_initial_domains_do_not_restrict_authentication_query():
    binding, context, _ = _binding()
    context.scope.allowed_domains = ["process"]
    binding.authorize("query_authentication_activities", {}, {})


@pytest.mark.parametrize("exception,expected", [
    (DataQueryFailed("source unavailable"), "data_query_failed"),
    (UnsupportedDataQuery("unsupported"), "data_capability_unsupported"),
    (ValueError("invalid input"), "tool_input_rejected"),
])
def test_tool_distinguishes_source_failures_from_input_errors(exception, expected):
    class FailingGateway:
        def invoke(self, name, arguments, context, ledger, *, tool_call_id=None):
            raise exception

    _, context, ledger = _binding()
    tool = next(t for t in investigation_gateway_tools(FailingGateway(), context, ledger)
                if t.name == "query_process_activities")
    result = tool.invoke({})
    assert result["error"] == expected
    assert result["error_type"] == type(exception).__name__
    assert "activities" not in result
    if isinstance(exception, (DataQueryFailed, UnsupportedDataQuery)):
        assert "query_conditions" in result


def test_tool_examples_match_schemas_and_invalid_arguments_return_a_correction():
    from threat_agent.judgment.application.data_tool_planner import TOOL_DEFINITIONS, TOOL_EXAMPLES

    for name, schema, _description in TOOL_DEFINITIONS:
        schema.model_validate(TOOL_EXAMPLES[name])

    class UnexpectedGateway:
        def invoke(self, *args):
            raise AssertionError("invalid arguments must not reach the data layer")

    _, context, ledger = _binding()
    tools = investigation_gateway_tools(UnexpectedGateway(), context, ledger)
    process = next(item for item in tools if item.name == "query_process_activities")
    assert "参数示例" in process.description
    result = json.loads(process.invoke({"host_refs": "host-a"}))
    assert result["error"] == "tool_input_rejected"
    assert result["issues"][0]["field"] == "host_refs"
    assert result["parameter_example"] == TOOL_EXAMPLES["query_process_activities"]
