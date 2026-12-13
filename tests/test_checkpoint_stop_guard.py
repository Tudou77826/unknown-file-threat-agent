from __future__ import annotations

import asyncio
import threading
import time

import pytest
from langgraph.checkpoint.base import empty_checkpoint

from threat_agent.case_management.adapters.checkpointing import (
    CheckpointWriteStopped,
    LifecycleStopEvent,
    create_configured_checkpointer,
)


CONFIG = {"configurable": {"thread_id": "run-a", "checkpoint_ns": ""}}
METADATA = {"source": "input", "step": 0, "parents": {}}


@pytest.mark.parametrize("operation", ["put", "put_writes"])
def test_stop_first_rejects_sqlite_checkpoint_and_intermediate_writes(tmp_path, operation):
    stop = LifecycleStopEvent()
    saver = create_configured_checkpointer("sqlite", tmp_path / "checkpoints.sqlite", stop_event=stop)
    try:
        base = saver.put(CONFIG, empty_checkpoint(), METADATA, {})
        before = len(list(saver.list(CONFIG)))
        with stop.lifecycle_lock:
            stop.set()
            if operation == "put":
                write = lambda: saver.put(CONFIG, empty_checkpoint(), METADATA, {})
            else:
                write = lambda: saver.put_writes(base, [("value", "late")], "task-a")
            failure = []
            writer = threading.Thread(target=lambda: _capture(write, failure))
            writer.start()
        writer.join(timeout=3)
        assert not writer.is_alive()
        assert len(failure) == 1 and isinstance(failure[0], CheckpointWriteStopped)
        assert len(list(saver.list(CONFIG))) == before
        assert saver.get_tuple(base).pending_writes == []
    finally:
        saver.conn.close()


def _capture(callback, failures):
    try:
        callback()
    except Exception as error:
        failures.append(error)


@pytest.mark.parametrize("operation", ["put", "put_writes"])
def test_sqlite_commit_finishes_before_concurrent_stop_is_published(tmp_path, operation):
    stop = LifecycleStopEvent()
    saver = create_configured_checkpointer("sqlite", tmp_path / "checkpoints.sqlite", stop_event=stop)
    entered, release, stopped = threading.Event(), threading.Event(), threading.Event()
    failures = []
    try:
        base = saver.put(CONFIG, empty_checkpoint(), METADATA, {})
        original = getattr(saver.delegate, operation)

        def paused(*args, **kwargs):
            entered.set()
            assert release.wait(3)
            return original(*args, **kwargs)

        setattr(saver.delegate, operation, paused)
        write = (lambda: saver.put(CONFIG, empty_checkpoint(), METADATA, {})) if operation == "put" else (
            lambda: saver.put_writes(base, [("value", "committed")], "task-a")
        )
        writer = threading.Thread(target=lambda: _capture(write, failures))
        writer.start()
        assert entered.wait(3)
        stopper = threading.Thread(target=lambda: (stop.set(), stopped.set()))
        stopper.start()
        time.sleep(0.05)
        assert not stopped.is_set(), "stop must wait until the SQLite commit completes"
        release.set()
        writer.join(timeout=3)
        stopper.join(timeout=3)
        assert not writer.is_alive() and not stopper.is_alive()
        assert not failures and stopped.is_set()
        if operation == "put":
            assert len(list(saver.list(CONFIG))) == 2
        else:
            assert saver.get_tuple(base).pending_writes[0][2] == "committed"
        with pytest.raises(CheckpointWriteStopped):
            saver.put(CONFIG, empty_checkpoint(), METADATA, {})
    finally:
        release.set()
        saver.conn.close()


def test_async_sqlite_writes_use_the_same_stop_guard(tmp_path):
    stop = LifecycleStopEvent()
    saver = create_configured_checkpointer("sqlite", tmp_path / "async.sqlite", stop_event=stop)

    async def check():
        base = await saver.aput(CONFIG, empty_checkpoint(), METADATA, {})
        await saver.aput_writes(base, [("value", "ok")], "task")
        assert (await saver.aget_tuple(base)).pending_writes[0][2] == "ok"
        stop.set()
        with pytest.raises(CheckpointWriteStopped):
            await saver.aput(CONFIG, empty_checkpoint(), METADATA, {})
        with pytest.raises(CheckpointWriteStopped):
            await saver.aput_writes(base, [("value", "late")], "task2")

    try:
        asyncio.run(check())
    finally:
        saver.conn.close()


def test_guarded_sqlite_saver_works_with_sync_and_async_graphs(tmp_path):
    from typing import TypedDict
    from langgraph.graph import END, START, StateGraph

    class State(TypedDict):
        value: int

    stop = LifecycleStopEvent()
    saver = create_configured_checkpointer("sqlite", tmp_path / "graph.sqlite", stop_event=stop)
    builder = StateGraph(State)
    builder.add_node("increment", lambda state: {"value": state["value"] + 1})
    builder.add_edge(START, "increment")
    builder.add_edge("increment", END)
    graph = builder.compile(checkpointer=saver)
    try:
        assert graph.invoke({"value": 1}, CONFIG)["value"] == 2
        async_config = {"configurable": {"thread_id": "run-b", "checkpoint_ns": ""}}
        assert asyncio.run(graph.ainvoke({"value": 3}, async_config))["value"] == 4
        assert list(saver.list(CONFIG))
        assert list(saver.list(async_config))
    finally:
        saver.conn.close()


def test_run_service_timeout_and_sqlite_saver_share_the_same_transition(tmp_path):
    from threat_agent.case_management import RunService, RunServiceConfig, SQLiteInvestigationRuntimeStore
    from threat_agent.contracts import RunExecutionOutcome

    ready, release, finished = threading.Event(), threading.Event(), threading.Event()
    failures = []
    state = {}

    class Execution:
        def execute_with_stop(self, request, *, emit, stop_event):
            saver = create_configured_checkpointer("sqlite", tmp_path / "run.sqlite", stop_event=stop_event)
            state["saver"] = saver
            try:
                saver.put(CONFIG, empty_checkpoint(), METADATA, {})
                ready.set()
                assert release.wait(3)
                _capture(lambda: saver.put(CONFIG, empty_checkpoint(), METADATA, {}), failures)
                return RunExecutionOutcome(artifacts={"late": {"value": True}})
            finally:
                finished.set()

    runtime = SQLiteInvestigationRuntimeStore(tmp_path / "runtime.sqlite")
    service = RunService(RunServiceConfig(tenant_id="test", timeout_seconds=0.1),
                         execution=Execution(), resolve_case=lambda *_: "case", runtime_store=runtime)
    try:
        run_id = service.start("dataset", "profile")
        assert ready.wait(3)
        deadline = time.monotonic() + 3
        while runtime.get_run("test", run_id).status != "failed" and time.monotonic() < deadline:
            time.sleep(0.01)
        assert runtime.get_run("test", run_id).error_type == "InvestigationTimeout"
        release.set()
        assert finished.wait(3)
        assert len(failures) == 1 and isinstance(failures[0], CheckpointWriteStopped)
        assert len(list(state["saver"].list(CONFIG))) == 1
        assert runtime.get_artifact("test", run_id, "late") is None
    finally:
        release.set()
        finished.wait(3)
        if "saver" in state:
            state["saver"].conn.close()
        service.close()
