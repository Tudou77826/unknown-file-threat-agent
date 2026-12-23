"""把评测题变成当前系统查得到的数据。换数据源时只需要重写这一个文件里的 open_case。

内网的写法：新写一个 open_case(case, workdir)，把题目里的事实写进测试库，返回告警和数据入口，
然后用 --adapter 你的模块:open_case 指定。题目、答案和打分都不用动。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import importlib
import json
from pathlib import Path
from typing import Any

from ..contracts import DatasetManifest
from ..data_foundation.adapters.activity_store import SQLiteActivityStore
from ..data_foundation.adapters.parsers import ReferenceEventParser
from ..data_foundation.application.ingestion import BatchIngestionService
from ..evalset import Fact, PortableCase

# 平台的六级结论 → 题目用的四种答案
LEVELS = {"benign": "benign", "likely_benign": "benign", "insufficient_evidence": "unknown",
          "suspicious": "suspicious", "likely_malicious": "malicious", "confirmed_malicious": "malicious"}
_SBIN = {"useradd", "insmod", "chpasswd"}
_SERVICE_ACTION = {"define": "unit_write", "enable": "enable", "start": "start", "stop": "stop"}


@dataclass
class OpenedCase:
    """一次调查需要的输入。活动库和自带的数据入口二选一。"""

    alert: dict[str, Any]
    activity_store: SQLiteActivityStore | None = None
    investigation_data: Any = None
    registry: Any = None


def _moment(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _uid(name: str) -> str:
    return "0" if name == "root" else str(1000 + sum(ord(letter) * 7 for letter in name) % 900)


def _program(command: str) -> str:
    first = command.split()[0]
    if first.startswith("/"):
        return first
    return f"/usr/{'sbin' if first in _SBIN else 'bin'}/{first}"


class _Writer:
    def __init__(self, case: PortableCase) -> None:
        self.case = case
        self.host = case.host
        self.events: list[dict[str, Any]] = []
        self.processes: dict[str, str] = {}
        self.programs: dict[str, str] = {}
        self.hashes: dict[str, str] = {}
        self.pid = 21840

    def add(self, fact: Fact, event_type: str, domain: str, source: str, subjects: list[str],
            data: dict[str, Any]) -> None:
        number = len(self.events) + 1
        self.events.append({
            "event_id": f"{event_type}-{number:04d}", "event_type": event_type, "domain": domain,
            "source_system": source, "observed_at": _moment(fact.at), "host_id": self.host,
            "subject_refs": subjects, "data": data,
        })

    def file_refs(self, path: str) -> list[str]:
        refs = [f"file:{self.host}:{path}"]
        digest = self.hashes.get(path) or (self.case.target.sha256 if path == self.case.target.path else "")
        return [f"file:{self.host}:{digest}", *refs] if digest else refs

    def actor(self, fact: Fact) -> dict[str, Any]:
        name = fact.detail.get("by")
        return {"acting_process_ref": self.processes[name], "acting_executable": self.programs[name]} if name else {}

    def run(self, fact: Fact) -> None:
        d = fact.detail
        self.pid += 7
        ref = f"process:{self.host}:{self.pid}:{int(fact.at.timestamp() * 1000)}"
        program = d.get("program") or _program(fact.subject)
        data = {"process_ref": ref, "executable": program, "cmdline": fact.subject}
        if user := d.get("as"):
            data |= {"user": user, "uid": _uid(user), "euid": _uid(d.get("euid") or user)}
        if program in self.hashes or program == self.case.target.path:
            data["file_ref"] = self.file_refs(program)[0]
        self.add(fact, "process_exec", "process", "host-audit", [ref], data)
        if d.get("id"):
            self.processes[d["id"]], self.programs[d["id"]] = ref, program
        if d.get("by"):
            parent = self.processes[d["by"]]
            self.add(fact, "process_parent_relation", "process", "host-audit", [parent, ref],
                     {"parent_ref": parent, "child_ref": ref})

    def file(self, fact: Fact) -> None:
        d, path = fact.detail, fact.subject
        if d.get("sha"):
            self.hashes[path] = d["sha"]
        data = {"path": path, "operation": d["did"], **self.actor(fact)}
        data |= {"content_sha256": d["sha"]} if d.get("sha") else {}
        data |= {"renamed_from": d["from"]} if d.get("from") else {}
        self.add(fact, "file_event", "file", "host-audit", [f"host:{self.host}", *self.file_refs(path)], data)

    def content(self, fact: Fact) -> None:
        text = fact.detail["text"]
        self.add(fact, "file_content", "file", "file-scan", self.file_refs(fact.subject),
                 {"path": fact.subject, "size": len(text.encode()), "content": text})

    def attrs(self, fact: Fact) -> None:
        d = fact.detail
        self.add(fact, "file_stat_snapshot", "file", "file-scan", self.file_refs(fact.subject), {
            "path": fact.subject, "owner": d.get("owner"), "mode": d.get("mode"), "modify_time": d.get("modified")})

    def connect(self, fact: Fact) -> None:
        address, _, port = fact.subject.rpartition(":")
        process = self.processes.get(fact.detail.get("by", ""))
        self.add(fact, "network_connection", "network", "host-audit",
                 [*([process] if process else []), f"endpoint:{fact.subject}"],
                 {"process_ref": process, "remote_ip": address, "remote_port": int(port), "protocol": "tcp",
                  "observed_count": fact.detail.get("times", 1), "interval": fact.detail.get("every")})

    def service(self, fact: Fact) -> None:
        d = fact.detail
        self.add(fact, "systemd_event", "persistence", "host-audit",
                 [f"host:{self.host}", f"persistence:{fact.subject}"],
                 {"action": _SERVICE_ACTION[d["did"]], "unit": fact.subject, "exec_start": d.get("runs"),
                  "unit_path": f"/etc/systemd/system/{fact.subject}", "exec_file_ref": None})

    def login(self, fact: Fact) -> None:
        d = fact.detail
        self.add(fact, "login_event", "authentication", "host-audit",
                 [f"host:{self.host}", f"user:{fact.subject}"],
                 {"user": fact.subject, "source_ip": d.get("from", ""), "result": d["result"],
                  "service": "sshd", "method": d.get("how")})

    def package(self, fact: Fact) -> None:
        owned = fact.subject != "none"
        self.add(fact, "package_provenance", "reputation", "package-db", self.file_refs(fact.detail["of"]),
                 {"package": fact.subject if owned else None, "owns_file": owned,
                  "signature_valid": fact.detail.get("signed")})

    def record(self, fact: Fact) -> None:
        self.add(fact, "operations_record", "operations", "ops-records",
                 [f"host:{self.host}", *self.file_refs(self.case.target.path)],
                 {"record": fact.subject, "text": fact.detail["says"]})


def to_alert(case: PortableCase) -> dict[str, Any]:
    digest = case.target.sha256
    return {"File_id": f"alert-{digest[:12]}", "File_hash": digest, "File_path": case.target.path,
            "File_type": case.target.type, "source": case.host,
            "Detail": json.dumps({"context": [], "feature": {"hash": digest}})}


def to_events(case: PortableCase) -> list[dict[str, Any]]:
    writer = _Writer(case)
    for fact in case.facts:
        getattr(writer, fact.kind)(fact)
    return writer.events


def open_case(case: PortableCase, workdir: Path) -> OpenedCase:
    path = Path(workdir) / "activities.sqlite"
    store = SQLiteActivityStore(path, check_same_thread=False)
    parser, events = ReferenceEventParser(), to_events(case)
    report = BatchIngestionService(store, parser).ingest_payloads(DatasetManifest(
        tenant_id="default", source_identity="evalset", dataset_id="evalset", dataset_version="1",
        batch_id="evalset-1", source_system="evalset", connector_version="evalset/1.0",
        parser_name=parser.name, parser_version=parser.version, expected_record_count=len(events),
    ), events)
    if report.failures:
        store.close()
        raise ValueError(f"有 {len(report.failures)} 条事实写不进去，例如：{report.failures[0]}")
    return OpenedCase(alert=to_alert(case), activity_store=store)


def load_adapter(name: str | None) -> Callable[[PortableCase, Path], OpenedCase]:
    if not name:
        return open_case
    module, _, function = name.partition(":")
    if not function:
        raise ValueError("--adapter 要写成 模块:函数")
    return getattr(importlib.import_module(module), function)
