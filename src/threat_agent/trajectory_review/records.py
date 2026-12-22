"""读取调查当时可查的全部记录，并写成人能直接看懂的一句话。"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable

MAX_RECORDS = 5000

_HIDDEN_EVENT_TYPES = {
    "approved_endpoint", "package_provenance", "file_reputation", "source_assessment",
}


@dataclass(frozen=True)
class StoredRecord:
    activity_id: str
    activity_type: str
    observed_at: str
    source_system: str
    source_record_id: str
    host_ref: str
    payload: dict[str, Any] = field(default_factory=dict)

    @property
    def source_data(self) -> dict[str, Any]:
        return (self.payload.get("extension") or {}).get("source_data") or {}

    @property
    def withheld(self) -> bool:
        """与 judgment.report_validation.is_external_assessment 相同的规则。"""

        if self.activity_type == "package":
            return self.payload.get("operation") in {"ownership_observed", "signature_observed"}
        extension = self.payload.get("extension") or {}
        return (extension.get("source_domain") == "reputation"
                or extension.get("source_event_type") in _HIDDEN_EVENT_TYPES)

    @property
    def link_refs(self) -> set[str]:
        """能把记录串起来的进程和文件标识。主机、账号太宽，不算关联。"""

        found: set[str] = set()
        for key in ("process_ref", "parent_process_ref", "acting_process_ref", "file_ref",
                    "executable_ref"):
            value = self.payload.get(key)
            if value:
                found.add(str(value))
        for value in [*(self.payload.get("subject_refs") or []),
                      *(self.payload.get("actor_refs") or []),
                      *(self.payload.get("target_refs") or [])]:
            if str(value).startswith(("process:", "file:")):
                found.add(str(value))
        # 程序路径不算：同一个 bash 会把无关进程全部连起来
        path = self.payload.get("path") or self.source_data.get("path")
        if path:
            found.add(f"path:{path}")
        return {ref for ref in found if not ref.endswith(":unknown")}


def load_sqlite_records(path: Path, *, tenant_prefix: str = "", host_ref: str = "") -> list[StoredRecord]:
    """只读打开活动库。条目过多时按时间取最近一批，由调用方提示范围。"""

    path = Path(path)
    if not path.is_file():
        return []
    connection = sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro", uri=True)
    try:
        where, args = [], []
        if tenant_prefix:
            where.append("substr(tenant_id, 1, ?) = ?")
            args.extend([len(tenant_prefix), tenant_prefix])
        if host_ref:
            where.append("(host_ref = ? OR host_ref IS NULL)")
            args.append(host_ref)
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        rows = connection.execute(
            "SELECT activity_id, activity_type, observed_at, source_system, source_record_id, "
            f"host_ref, payload_json FROM normalized_activities{clause} "
            "ORDER BY observed_at DESC LIMIT ?", [*args, MAX_RECORDS],
        ).fetchall()
    except sqlite3.DatabaseError:
        return []
    finally:
        connection.close()
    return [StoredRecord(row[0], row[1], row[2], row[3], row[4], row[5] or "", json.loads(row[6]))
            for row in reversed(rows)]


def process_names(records: Iterable[StoredRecord]) -> dict[str, str]:
    names: dict[str, str] = {}
    for record in records:
        ref, executable = record.payload.get("process_ref"), record.payload.get("executable")
        if record.activity_type == "process" and ref and executable:
            names[str(ref)] = str(executable)
    return names


def _process(ref: Any, names: dict[str, str]) -> str:
    if not ref:
        return "未知进程"
    parts = str(ref).split(":")
    pid = parts[2] if len(parts) > 2 else str(ref)
    name = names.get(str(ref))
    return f"{name}（进程 {pid}）" if name else f"进程 {pid}"


_FILE_VERBS = {"create": "创建", "write": "写入", "rename": "重命名", "delete": "删除",
               "execute": "执行", "read": "读取", "observe": "涉及"}
_SERVICE_VERBS = {"define": "写入服务定义", "enable": "设为开机自启", "start": "启动服务",
                  "stop": "停止服务", "disable": "取消开机自启"}


def describe(record: StoredRecord, names: dict[str, str]) -> str:
    """一条记录一句话。认不出的类型给出原始字段，不猜含义。"""

    p, data, kind = record.payload, record.source_data, record.activity_type
    event = (p.get("extension") or {}).get("source_event_type") or ""
    if event == "approved_endpoint":
        verdict = {True: "在批准清单内", False: "不在批准清单内"}.get(data.get("approved"), "批准情况未知")
        return f"资产基线：外联地址 {data.get('remote_ip', '')} {verdict}"
    if event == "package_provenance":
        owns = {True: "属于已安装软件包", False: "不属于任何软件包"}.get(data.get("owns_file"), "软件包归属未知")
        return f"软件包核对：文件{owns}"
    if kind == "process":
        command = p.get("command_line") or data.get("cmdline") or p.get("executable")
        if command:
            uid, euid = str(data.get("uid", "")), str(data.get("euid", p.get("euid") or ""))
            who = "以 root 运行 " if euid == "0" else (f"以用户 {euid} 运行 " if euid else "运行 ")
            if uid and euid and uid != euid:
                who = f"用户 {uid} 以用户 {euid} 的权限运行 "
            return f"{who}{command}"
        parent = p.get("parent_process_ref") or data.get("parent_ref")
        if parent:
            return f"{_process(parent, names)} 启动了 {_process(p.get('process_ref'), names)}"
    if kind == "network":
        target = f"{data.get('remote_ip') or p.get('destination_endpoint_ref', '')}"
        port = data.get("remote_port")
        return f"{_process(p.get('process_ref'), names)} 连接 {target}{f':{port}' if port else ''}"
    if kind == "socket":
        verb = {"receive": "收到", "send": "发出"}.get(p.get("direction"), "收发")
        return f"{_process(p.get('process_ref'), names)} {verb} {p.get('byte_count', '?')} 字节"
    if kind == "file":
        verb = _FILE_VERBS.get(p.get("operation"), p.get("operation") or "涉及")
        actor = data.get("acting_executable") or (
            _process(p.get("acting_process_ref"), names) if p.get("acting_process_ref") else "")
        path = p.get("path") or data.get("path") or data.get("unit_path") or p.get("file_ref", "")
        extra = f"（原名 {data['renamed_from']}）" if data.get("renamed_from") else ""
        return f"{actor + ' ' if actor else ''}{verb} {path}{extra}"
    if kind == "service":
        verb = _SERVICE_VERBS.get(p.get("operation"), p.get("operation") or "")
        return f"{verb} {p.get('service_ref', '')}"
    if kind == "authentication":
        verb = {"login": "登录", "accounting": "账号会话"}.get(p.get("operation"), p.get("operation") or "认证")
        result = {"success": "成功", "failure": "失败"}.get(p.get("result"), p.get("result") or "")
        user = data.get("user") or str(p.get("user_ref", "")).removeprefix("user:")
        origin = f"，来自 {p['source_ip']}" if p.get("source_ip") else ""
        return f"{verb}{result}：账号 {user}{origin}"
    if event == "file_content":
        content = " ".join(str(data.get("content") or "").split())
        body = f"：{content[:200]}{'…' if len(content) > 200 else ''}" if content else "：内容为空"
        return f"文件内容 {data.get('path', '')}{body}"
    if event == "file_stat_snapshot":
        return f"文件属性 {data.get('path', '')}：权限 {data.get('mode', '?')}，修改于 {str(data.get('modify_time', ''))[:19]}"
    if event == "shell_command":
        return f"用户 {data.get('user', '?')} 执行命令 {data.get('cmd', '')}"
    fields = {key: value for key, value in data.items() if key != "host_id" and value not in (None, "")}
    return f"{event or kind}：{json.dumps(fields, ensure_ascii=False)[:200]}"
