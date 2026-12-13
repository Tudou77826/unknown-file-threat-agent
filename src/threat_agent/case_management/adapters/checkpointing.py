from __future__ import annotations

import sqlite3
import asyncio
import threading
from pathlib import Path

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver


class LifecycleStopEvent(threading.Event):
    """Stop signal whose transition is serialized with checkpoint commits."""

    def __init__(self, lifecycle_lock=None):
        super().__init__()
        self.lifecycle_lock = lifecycle_lock if lifecycle_lock is not None else threading.RLock()

    def set(self):
        with self.lifecycle_lock:
            super().set()


class CheckpointWriteStopped(RuntimeError):
    """A checkpoint write was attempted after the run stopped."""


class GuardedCheckpointSaver(BaseCheckpointSaver):
    """Delegate reads and serialize every checkpoint write with stopping.

    The provided lifecycle lock is also held by RunService while it sets the
    stop event and publishes timeout status. A write either commits before
    timeout is published or is refused after the signal is set.
    """

    def __init__(self, delegate, stop_event: LifecycleStopEvent):
        super().__init__(serde=delegate.serde)
        self.delegate = delegate
        self.stop_event = stop_event

    @property
    def conn(self):
        return getattr(self.delegate, "conn", None)

    @property
    def config_specs(self):
        return self.delegate.config_specs

    def get_tuple(self, config):
        return self.delegate.get_tuple(config)

    def list(self, config, *, filter=None, before=None, limit=None):
        return self.delegate.list(config, filter=filter, before=before, limit=limit)

    def get_next_version(self, current, channel):
        return self.delegate.get_next_version(current, channel)

    def with_allowlist(self, extra_allowlist):
        return GuardedCheckpointSaver(self.delegate.with_allowlist(extra_allowlist), self.stop_event)

    def _write(self, method, *args, **kwargs):
        with self.stop_event.lifecycle_lock:
            if self.stop_event.is_set():
                raise CheckpointWriteStopped("Checkpoint write rejected after run stopped")
            return method(*args, **kwargs)

    def put(self, config, checkpoint, metadata, new_versions):
        return self._write(self.delegate.put, config, checkpoint, metadata, new_versions)

    def put_writes(self, config, writes, task_id, task_path=""):
        return self._write(self.delegate.put_writes, config, writes, task_id, task_path)

    async def aget_tuple(self, config):
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(self, config, *, filter=None, before=None, limit=None):
        rows = await asyncio.to_thread(lambda: list(self.list(config, filter=filter, before=before, limit=limit)))
        for row in rows:
            yield row

    async def aput(self, config, checkpoint, metadata, new_versions):
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(self, config, writes, task_id, task_path=""):
        return await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)

    def delete_thread(self, thread_id):
        return self.delegate.delete_thread(thread_id)

    async def adelete_thread(self, thread_id):
        return await asyncio.to_thread(self.delete_thread, thread_id)

    def delete_for_runs(self, run_ids):
        return self.delegate.delete_for_runs(run_ids)

    def copy_thread(self, source_thread_id, target_thread_id):
        return self.delegate.copy_thread(source_thread_id, target_thread_id)

    def prune(self, thread_ids, *, strategy="keep_latest"):
        return self.delegate.prune(thread_ids, strategy=strategy)

    async def adelete_for_runs(self, run_ids):
        return await asyncio.to_thread(self.delete_for_runs, run_ids)

    async def acopy_thread(self, source_thread_id, target_thread_id):
        return await asyncio.to_thread(self.copy_thread, source_thread_id, target_thread_id)

    async def aprune(self, thread_ids, *, strategy="keep_latest"):
        return await asyncio.to_thread(self.prune, thread_ids, strategy=strategy)


def _serializer() -> JsonPlusSerializer:
    return JsonPlusSerializer(
        allowed_msgpack_modules=[
            ("threat_agent.contracts.evidence", "EvidenceStatus"),
            ("threat_agent.contracts.investigation", "VerdictLevel"),
            ("threat_agent.judgment.domain.models", "InvestigationState"),
            ("threat_agent.contracts.investigation", "JudgmentResult"),
            ("threat_agent.contracts.operations", "InvestigationReport"),
            ("threat_agent.contracts.response", "ResponsePlan"),
        ]
    )


def create_memory_checkpointer() -> MemorySaver:
    return MemorySaver(serde=_serializer())


def create_configured_checkpointer(backend: str, path: Path | str | None, *, stop_event=None):
    """Resolve the settings-driven checkpointer: sqlite for durable runs
    (survives restarts, enables time-travel debug), memory for tests."""

    if backend == "sqlite":
        if path is None:
            raise ValueError("SQLite checkpoint backend requires a path")
        saver = create_sqlite_checkpointer(path)
    else:
        saver = create_memory_checkpointer()
    if stop_event is not None:
        if not isinstance(stop_event, LifecycleStopEvent):
            connection = getattr(saver, "conn", None)
            if connection is not None:
                connection.close()
            raise TypeError("Checkpoint guarding requires LifecycleStopEvent")
        return GuardedCheckpointSaver(saver, stop_event)
    return saver


def create_sqlite_checkpointer(path: Path | str) -> SqliteSaver:
    resolved = Path(path).resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(resolved), check_same_thread=False)
    return SqliteSaver(connection, serde=_serializer())
