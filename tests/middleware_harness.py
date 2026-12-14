"""Shared fixtures for canonical framework-middleware runtime tests."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from langchain_core.language_models.fake_chat_models import FakeListChatModel, GenericFakeChatModel
from langchain_core.messages import AIMessage
from pydantic import Field

from threat_agent.bootstrap.middleware_runtime import MiddlewareJudgmentRunner
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import CandidateVerdict, DatasetManifest, ToolRuntimeContext
from threat_agent.data_foundation import (
    BatchIngestionService,
    ReferenceEventParser,
    SQLiteActivityStore,
    SituationalAwarenessDataAdapter,
)
from threat_agent.judgment import InvestigationToolGateway
from threat_agent.judgment.application.report_draft import ReportDraft

TENANT = "tenant-a"
RUN = "run-a"


class ScriptedModel(GenericFakeChatModel):
    """Scripted model that accepts (and ignores) tool binding."""

    def bind_tools(self, tools, **kwargs):
        return self


class RecordingModel(ScriptedModel):
    """Capture the actual prompts after budget, history and summary middleware."""

    seen: list = Field(default_factory=list)
    bound_tools: list = Field(default_factory=list)

    def bind_tools(self, tools, **kwargs):
        self.bound_tools = list(tools)
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.seen.append(list(messages))
        return super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)


def scripted_model(*rounds):
    """Each round is a list of native (tool_name, arguments) calls."""
    messages = [
        AIMessage(content="", tool_calls=[
            {"name": name, "args": args, "id": f"call-{turn}-{index}", "type": "tool_call"}
            for index, (name, args) in enumerate(calls)
        ])
        for turn, calls in enumerate(rounds)
    ]
    return RecordingModel(messages=iter([*messages, AIMessage(content="done")]))


class _InsufficientEvidenceComposer:
    model_name = "scripted-report"

    def compose_draft(self, state):
        return ReportDraft(
            verdict=CandidateVerdict(level="insufficient_evidence", threat_type="unknown",
                                     summary="当前证据不足以完成定性。"),
            executive_summary="当前证据不足以完成定性。",
        )


def scripted_runner(state, *, model=None, data=None, tenant_id=TENANT, run_id=RUN,
                    report_composer=None, summarizer_model=None, **kwargs):
    """Run the production middleware stack with deterministic model responses."""
    identity = dict(tenant_id=tenant_id, case_id=state.case_id, run_id=run_id)
    boundary = SingleHostBoundaryPolicy(**identity)
    return MiddlewareJudgmentRunner(
        model=model or scripted_model(),
        summarizer_model=summarizer_model or FakeListChatModel(responses=["调查进展摘要"]),
        gateway=InvestigationToolGateway(data if data is not None else SituationalAwarenessDataAdapter(), boundary),
        boundary_policy=boundary,
        context=ToolRuntimeContext(**identity, scope=state.scope),
        ledger=state.tool_ledger, case_budget=state.budget,
        report_composer=report_composer or _InsufficientEvidenceComposer(),
        **kwargs,
    )


def seed_store(tmp_path: Path) -> SQLiteActivityStore:
    """Two hosts in one tenant sharing one external endpoint."""

    store = SQLiteActivityStore(tmp_path / "activities.sqlite", check_same_thread=False)
    parser = ReferenceEventParser()
    manifest = DatasetManifest(
        tenant_id=TENANT,
        dataset_id="dataset",
        dataset_version="1",
        batch_id="batch",
        source_system="reference",
        connector_version="1",
        parser_name=parser.name,
        parser_version=parser.version,
    )
    events = [
        {
            "event_id": "p1",
            "event_type": "process_exec",
            "domain": "process",
            "source_system": "edr-process",
            "observed_at": "2026-04-23T03:20:44Z",
            "host_id": "host-1",
            "subject_refs": ["process:host-1:10:1776914444000"],
            "data": {
                "process_ref": "process:host-1:10:1776914444000",
                "executable": "/tmp/a",
            },
        },
        {
            "event_id": "n1",
            "event_type": "network_connection",
            "domain": "network",
            "source_system": "edr-network",
            "observed_at": "2026-04-23T03:21:44Z",
            "host_id": "host-1",
            "subject_refs": [
                "process:host-1:10:1776914444000",
                "endpoint:203.0.113.5:443",
            ],
            "data": {
                "process_ref": "process:host-1:10:1776914444000",
                "protocol": "tcp",
            },
        },
        {
            "event_id": "p2",
            "event_type": "process_exec",
            "domain": "process",
            "source_system": "edr-process",
            "observed_at": "2026-04-23T03:22:44Z",
            "host_id": "host-2",
            "subject_refs": ["process:host-2:20:1776914456000"],
            "data": {
                "process_ref": "process:host-2:20:1776914456000",
                "executable": "/tmp/b",
            },
        },
    ]
    BatchIngestionService(store, parser).ingest_payloads(
        manifest,
        events,
        ingested_at=datetime(2026, 8, 12, tzinfo=timezone.utc),
    )
    return store
