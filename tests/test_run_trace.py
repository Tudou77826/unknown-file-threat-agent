from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

from threat_agent.agent_middleware.compaction import ReducerMiddleware
from threat_agent.bootstrap.trace_cli import format_trace_summary, main as trace_cli_main
from threat_agent.case_management.adapters.runtime_store import SQLiteInvestigationRuntimeStore
from threat_agent.contracts import (
    InvestigationRun,
    InvestigationRunReadModel,
    OperationalEvent,
)
from threat_agent.presentation.api.run_trace import (
    SCHEMA_VERSION,
    get_eval_trace_event,
    project_eval_run_trace,
    project_run_trace,
)
from langchain_core.messages import ToolMessage


def _event(seq: int, kind: str, message: str = "", *, node: str = "plan", duration_ms=None, token_usage=None, **details):
    ev_type = {
        "model_input": "model",
        "model_output": "model",
        "tool_message": "tool",
        "skill": "tool",
        "gate": "validation",
        "report": "validation",
        "tool_error": "error",
    }.get(kind, "graph")
    return OperationalEvent(
        tenant_id="demo",
        case_id="case-1",
        run_id="run-1",
        event_id=f"ev-{seq}",
        sequence=seq,
        event_type=ev_type,
        stage="investigating",
        node=node,
        source_identity="test",
        correlation_id="run-1",
        created_at=datetime(2026, 12, 1, 0, 0, seq, tzinfo=timezone.utc),
        duration_ms=duration_ms,
        token_usage=token_usage or {},
        details={"kind": kind, "message": message, **details},
    )


def _sample_events() -> list[OperationalEvent]:
    return [
        _event(
            1, "graph", "AI 已就绪", node="intake",
            orchestration="framework_middleware",
            middlewares=["BudgetMiddleware", "ReducerMiddleware", "ArchiveMiddleware"],
            planner_configuration={
                "system_prompt_sha256": "a" * 64,
                "model": "planner-model",
                "report_model": "report-model",
                "report_pipeline": "v2",
                "available_skills": [{"name": "linux-unknown-file", "content_sha256": "b" * 64, "references": []}],
                "tool_names": ["query_process_activities", "load_skill"],
            },
        ),
        _event(
            2, "model_input", "模型输入", phase="judgment_planning", call_id="c1",
            capture_version=1, reported_model="planner-model",
            message_batches=[[{"role": "system", "content": "sys"}, {"role": "human", "content": "case"}]],
        ),
        _event(
            3, "model_output", "模型输出", phase="judgment_planning", call_id="c1",
            capture_version=1, duration_ms=120.5, token_usage={"input_tokens": 100, "output_tokens": 40, "total_tokens": 140},
            message_batches=[[{
                "role": "ai", "content": "先加载技能并查询进程。",
                "tool_calls": [
                    {"id": "tc-1", "name": "load_skill", "args": {"skill_name": "linux-unknown-file"}},
                    {"id": "tc-2", "name": "query_process_activities", "args": {"host_refs": ["h1"]}},
                ],
            }]],
        ),
        _event(
            4, "skill", "加载技能", node="execute",
            skill_name="linux-unknown-file", content_sha256="b" * 64, status="loaded",
        ),
        _event(
            5, "tool_message", "调用工具", phase="judgment_planning", node="execute",
            capture_version=1, tool_stage="start", tool_name="query_process_activities", tool_call_id="tc-2",
        ),
        _event(
            6, "context", "工具结果已确定性降采样后进入模型上下文", node="execute",
            tool_call_id="tc-2", tool_name="query_process_activities",
            original_chars=4000, reduced_chars=1000, compression_ratio=0.25, dropped_top_keys=["debug_meta"],
        ),
        _event(
            7, "tool_message", "工具返回", phase="judgment_planning", node="execute",
            capture_version=1, tool_stage="end", tool_name="query_process_activities", tool_call_id="tc-2",
            status="success", tool_duration_ms=35.0, query_id="q-1", returned_count=2,
        ),
        _event(
            8, "gate", "重新研判", node="gate",
            action="rejudge", attempt=1, previous_verdict="likely_malicious",
            issue_codes=["UNSUPPORTED_CITATION"],
            issues=[{"code": "UNSUPPORTED_CITATION", "message": "引用不在白名单"}],
        ),
        _event(
            9, "gate", "重新研判完成", node="gate",
            action="rejudge_result", attempt=1, previous_verdict="likely_malicious", new_verdict="suspicious",
        ),
        _event(
            10, "report", "正式调查报告已发布", node="compose",
            report_id="rep-1", publication_status="grounded", verdict="suspicious",
            rejudgments_used=1,
            authorized_activity_count=2,
            authorized_activity_refs=["act-1", "act-2"],
            cited_refs=["act-1"],
            uncited_activity_count=1,
        ),
    ]


def test_project_run_trace_produces_five_blocks_without_diagnostics():
    run = InvestigationRun(
        tenant_id="demo", case_id="case-1", run_id="run-1",
        source_identity="test", status="completed", stage="done",
        graph_thread_id="demo/case-1/run-1",
    )
    investigation = InvestigationRunReadModel(
        run=run, reference_dataset_id="ds-1", profile_id="l3", events=_sample_events(),
    )
    trace = project_run_trace(investigation)

    assert trace["schema_version"] == SCHEMA_VERSION == 2
    assert "diagnostics" not in trace
    assert "planner_configuration" not in trace
    for block in ("run_manifest", "steps", "context_events", "gates_and_limits", "outcome_and_grounding"):
        assert block in trace

    # 1. run_manifest
    manifest = trace["run_manifest"]
    assert manifest["configuration"]["report_model"] == "report-model"
    assert manifest["loaded_skills"][0]["skill_name"] == "linux-unknown-file"
    assert manifest["middlewares"] == ["BudgetMiddleware", "ReducerMiddleware", "ArchiveMiddleware"]

    # 2. steps
    assert len(trace["steps"]) == 1
    step = trace["steps"][0]
    assert step["step_id"] == 1
    assert step["origin"] == "judgment_planning"
    assert step["input_seq"] == 2 and step["output_seq"] == 3
    assert step["input_message_count"] == 2
    assert "先加载技能" in step["assistant_preview"]
    tc2 = next(tc for tc in step["tool_calls"] if tc["tool_call_id"] == "tc-2")
    assert tc2["status"] == "success" and tc2["returned_count"] == 2 and tc2["query_id"] == "q-1"
    assert tc2["start_seq"] == 5 and tc2["end_seq"] == 7
    assert tc2["reduced"]["compression_ratio"] == 0.25
    assert tc2["reduced"]["dropped_top_keys"] == ["debug_meta"]

    # 3. context_events
    assert len(trace["context_events"]) == 1
    assert trace["context_events"][0]["type"] == "reducer_applied"
    assert trace["context_events"][0]["original_chars"] == 4000

    # 4. gates_and_limits
    assert len(trace["gates_and_limits"]) == 3
    assert trace["gates_and_limits"][0]["action"] == "rejudge"
    assert trace["gates_and_limits"][1]["new_verdict"] == "suspicious"
    assert trace["gates_and_limits"][2]["kind"] == "report_published"

    # 5. outcome_and_grounding
    outcome = trace["outcome_and_grounding"]
    assert outcome["verdict"] == "suspicious"
    assert outcome["authorized_activity_count"] == 2
    assert outcome["cited_ref_count"] == 1
    assert outcome["uncited_activity_count"] == 1
    assert outcome["loaded_skill_names"] == ["linux-unknown-file"]

    # summary counters
    assert trace["summary"]["step_count"] == 1
    assert trace["summary"]["tool_call_count"] == 2
    assert trace["summary"]["rejudge_count"] == 1
    assert trace["summary"]["total_tokens"] == 140


def test_reducer_middleware_emits_size_and_dropped_keys():
    captured = []

    class DropBigReducer:
        def reduce(self, tool_name, payload):
            return {"kept": payload["kept"]}

    mw = ReducerMiddleware(DropBigReducer(), on_event=captured.append)

    class _Req:
        tool_call = {"name": "query_file_activities", "id": "call-99"}

    raw_msg = ToolMessage(
        content=json.dumps({"kept": "ok", "big_blob": "x" * 200}),
        tool_call_id="call-99",
        name="query_file_activities",
    )
    out = mw.wrap_tool_call(_Req(), lambda _r: raw_msg)
    assert isinstance(out, ToolMessage)
    assert len(captured) == 1
    detail = captured[0].detail
    assert detail["tool_call_id"] == "call-99"
    assert detail["original_chars"] > detail["reduced_chars"]
    assert detail["dropped_top_keys"] == ["big_blob"]
    assert 0 < detail["compression_ratio"] < 1


def test_eval_trace_projection_and_cli_drilldown(tmp_path: Path, capsys):
    run_dir = tmp_path / "case_run_1"
    artifacts = run_dir / "artifacts"
    artifacts.mkdir(parents=True)
    (run_dir / "run_record.json").write_text(
        json.dumps({"run_id": "eval-case-1", "case_ref": "case-1", "status": "ok"}),
        encoding="utf-8",
    )
    (artifacts / "judgment.json").write_text(
        json.dumps({
            "report_id": "rep-eval-1",
            "publication_status": "grounded",
            "verdict": {"level": "suspicious", "supporting_refs": ["act-1"], "contradicting_refs": []},
            "key_evidence": [{"supporting_refs": ["act-1", "act-2"]}],
        }),
        encoding="utf-8",
    )
    # Deliberately omit sequence/at on line 1 to verify legacy eval events.jsonl compatibility
    lines = [
        {"kind": "model_input", "message": "in", "details": {"phase": "judgment_planning", "call_id": "m1", "capture_version": 1, "message_batches": [[{"role": "human", "content": "go"}]]}},
        {"sequence": 2, "at": "2026-12-01T00:00:02+00:00", "kind": "model_output", "message": "out", "details": {"phase": "judgment_planning", "call_id": "m1", "capture_version": 1, "message_batches": [[{"role": "ai", "content": "done"}]]}},
    ]
    (artifacts / "events.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

    trace = project_eval_run_trace(run_dir)
    assert trace["run_manifest"]["source"] == "eval"
    assert trace["summary"]["step_count"] == 1
    assert trace["outcome_and_grounding"]["cited_refs"] == ["act-1", "act-2"]

    raw_ev = get_eval_trace_event(run_dir, 2)
    assert raw_ev is not None and raw_ev["sequence"] == 2

    assert trace_cli_main(["--eval-dir", str(run_dir), "--format", "summary"]) == 0
    out_summary = capsys.readouterr().out
    assert "eval-case-1" in out_summary and "suspicious" in out_summary

    assert trace_cli_main(["--eval-dir", str(run_dir), "--event", "2"]) == 0
    out_event = json.loads(capsys.readouterr().out)
    assert out_event["sequence"] == 2


def test_trace_cli_reads_workbench_sqlite_db(tmp_path: Path, capsys):
    db_path = tmp_path / "runtime.sqlite"
    store = SQLiteInvestigationRuntimeStore(db_path)
    try:
        run = InvestigationRun(
            tenant_id="demo", case_id="case-1", run_id="run-db-1",
            source_identity="test", status="completed", stage="done",
            graph_thread_id="demo/case-1/run-db-1",
        )
        store.create_run(run, dataset_id="ds-1", profile_id="l3")
        for ev in _sample_events():
            store.append_operational_event(ev.model_copy(update={"run_id": "run-db-1", "correlation_id": "run-db-1"}))
    finally:
        store.close()

    assert trace_cli_main(["--db", str(db_path), "--list"]) == 0
    assert "run-db-1" in capsys.readouterr().out

    out_file = tmp_path / "exported_trace.json"
    assert trace_cli_main(["--db", str(db_path), "--run-id", "run-db-1", "--format", "json", "--out", str(out_file)]) == 0
    exported = json.loads(out_file.read_text(encoding="utf-8"))
    assert exported["schema_version"] == 2
    assert exported["outcome_and_grounding"]["verdict"] == "suspicious"
    assert "run-db-1" in format_trace_summary(exported)

    capsys.readouterr()
    assert trace_cli_main(["--db", str(db_path), "--run-id", "run-db-1", "--event", "6"]) == 0
    ev6 = json.loads(capsys.readouterr().out)
    assert ev6["details"]["original_chars"] == 4000
