"""Read-only projection of recorded model and tool conversation events."""

from __future__ import annotations

import ast
from collections import defaultdict
import html
import json
import re
from typing import Any
from urllib.parse import quote

from ...contracts import OperationalEvent


def project_conversation(events: list[OperationalEvent], *, run_status: str) -> dict[str, Any]:
    ordered = sorted(events, key=lambda event: event.sequence)
    relevant = [event for event in ordered if (event.details or {}).get("kind") in {
        "model_input", "model_output", "tool_message",
    }]
    callback_tool_returns = {
        str(event.details.get("tool_call_id")) for event in relevant
        if event.details.get("capture_version") == 1
        and event.details.get("kind") == "tool_message"
        and event.details.get("tool_stage") in {"end", "error", "intercepted"}
        and event.details.get("tool_call_id")
    }
    modern_phases = {
        str(event.details.get("phase") or "") for event in relevant
        if event.details.get("capture_version") == 1 and event.details.get("kind") == "model_input"
    }
    inputs: set[str] = set()
    outputs: set[str] = set()
    started_tools: set[str] = set()
    completed_tools: set[str] = set()
    expected_tools: set[str] = set()
    context_tool_returns: set[str] = set()
    legacy_input_counts: dict[str, int] = defaultdict(int)
    modern_input_counts: dict[str, int] = defaultdict(int)
    reasons: list[str] = []
    items: list[dict[str, Any]] = []

    def note(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    for event in relevant:
        details = event.details or {}
        kind = str(details.get("kind"))
        phase = str(details.get("phase") or "")
        modern = details.get("capture_version") == 1
        if kind == "model_input":
            if modern:
                modern_input_counts[phase] += 1
            else:
                legacy_input_counts[phase] += 1

        # Business events can duplicate modern callbacks, but old callback
        # previews may precede a later structured call in the same phase.
        if not modern and phase in modern_phases and "preview" not in details:
            continue
        if not modern:
            note("历史事件可能仅有预览，无法还原完整输入或输出。")
        if details.get("capture_truncated"):
            note("部分内容超过采集上限，未保存完整正文。")
        if details.get("capture_error"):
            note("部分内容无法序列化，未保存完整正文。")
        message_batches = details.get("message_batches")
        if message_batches is not None and (
            not isinstance(message_batches, list)
            or any(not isinstance(batch, list) or any(not isinstance(message, dict) for message in batch)
                   for batch in message_batches)
        ):
            note("部分模型消息格式无效，无法完整回放。")
            message_batches = None

        if modern and kind == "model_input":
            for batch in message_batches or []:
                for message in batch:
                    tool_id = str(message.get("tool_call_id") or "")
                    if (message.get("role") != "tool" or not tool_id
                            or tool_id in callback_tool_returns or tool_id in context_tool_returns):
                        continue
                    # Middleware may reject a call before tool callbacks run.
                    # Its ToolMessage is nevertheless visible in the next model input.
                    context_tool_returns.add(tool_id)
                    items.append({
                        "sequence": event.sequence, "kind": "tool_message", "phase": phase,
                        "call_id": "", "tool_call_id": tool_id, "tool_name": str(message.get("name") or ""),
                        "tool_stage": "context", "status": "", "capture_version": 1,
                        "capture_truncated": False, "message_batches": None,
                        "tool_input": None, "tool_output": message.get("content"),
                        "error_type": "", "error_message": "", "legacy_preview": None,
                        "token_usage": {}, "duration_ms": None,
                    })

        item = {
            "sequence": event.sequence,
            "kind": kind,
            "phase": phase,
            "call_id": str(details.get("call_id") or ""),
            "tool_call_id": str(details.get("tool_call_id") or ""),
            "tool_name": str(details.get("tool_name") or ""),
            "tool_stage": str(details.get("tool_stage") or ""),
            "status": str(details.get("status") or ""),
            "capture_version": details.get("capture_version"),
            "capture_truncated": bool(details.get("capture_truncated")),
            "message_batches": message_batches,
            "tool_input": details.get("tool_input"),
            "tool_output": details.get("tool_output"),
            "error_type": str(details.get("error_type") or ""),
            "error_message": str(details.get("error_message") or ""),
            "legacy_preview": details.get("preview") or details.get("messages") or details.get("content") or details.get("output"),
            "token_usage": dict(event.token_usage or {}),
            "duration_ms": details.get("tool_duration_ms", event.duration_ms),
        }
        items.append(item)
        if not modern:
            continue
        call_id = item["call_id"]
        if kind in {"model_input", "model_output"}:
            if (not item["message_batches"] or not any(item["message_batches"])) and item["status"] != "error":
                note("部分模型调用没有可用的消息正文。")
            if any(
                isinstance(message, dict) and message.get("capture_error")
                for batch in item["message_batches"] or [] for message in batch
            ):
                note("部分内容无法序列化，未保存完整正文。")
            if not call_id:
                note("部分模型调用缺少关联标识。")
            elif kind == "model_input":
                inputs.add(call_id)
            else:
                outputs.add(call_id)
            if kind == "model_output" and phase in {"", "judgment_planning"}:
                for batch in item["message_batches"] or []:
                    for message in batch:
                        if not isinstance(message, dict):
                            continue
                        for call in message.get("tool_calls") or []:
                            if isinstance(call, dict) and call.get("id"):
                                expected_tools.add(str(call["id"]))
                            else:
                                note("部分模型发起的工具调用缺少关联标识。")
        elif kind == "tool_message":
            tool_id = item["tool_call_id"]
            if not tool_id:
                note("部分工具调用缺少关联标识。")
            elif item["tool_stage"] == "start":
                started_tools.add(tool_id)
            elif item["tool_stage"] in {"end", "error", "intercepted"}:
                completed_tools.add(tool_id)

    if any(count > modern_input_counts.get(phase, 0) for phase, count in legacy_input_counts.items()):
        note("部分历史模型调用未采集结构化对话。")
    if inputs - outputs or outputs - inputs:
        note("部分模型调用缺少输入或输出记录。")
    if (completed_tools | context_tool_returns) - (expected_tools | started_tools):
        note("部分工具调用缺少请求记录。")
    if (started_tools | expected_tools) - (completed_tools | context_tool_returns):
        note("部分工具调用缺少返回记录。")
    if not inputs:
        note("本次运行没有可核对的结构化模型输入记录。")
    if run_status in {"queued", "running"}:
        note("调查仍在运行，记录会继续增加。")
    return {
        "status": "partial" if reasons else "recorded",
        "limitations": reasons,
        "items": items,
    }


_PHASES = {
    "judgment_planning": "调查规划",
    "judgment_report": "研判报告",
    "response_advisory": "处置建议",
}
_ROLE_ALIASES = {
    "system": "system", "human": "human", "user": "human", "prompt": "human",
    "ai": "ai", "assistant": "ai", "tool": "tool", "function": "tool",
}
_NO_JSON = object()
_LEGACY_ROLE = re.compile(r"(?m)^(System|Human|AI|Assistant|Tool|Function):[ \t]?")


def _phase_label(phase: str) -> str:
    return _PHASES.get(phase, phase or "调查")


def _norm_role(role: Any, default: str) -> str:
    return _ROLE_ALIASES.get(str(role or "").lower(), default)


def _parse_json(text: str) -> Any:
    stripped = text.strip()
    if stripped[:1] not in {"{", "["}:
        return _NO_JSON
    try:
        return json.loads(stripped)
    except ValueError:
        return _NO_JSON


def _decode_truncated_list(text: str) -> tuple[list[Any] | None, bool]:
    """Decode a JSON string list that the legacy recorder cut at a fixed length."""
    try:
        value = json.loads(text)
        return (value, False) if isinstance(value, list) else (None, False)
    except ValueError:
        pass
    body = re.sub(r"\\u[0-9a-fA-F]{0,3}$", "", text)
    trailing = len(body) - len(body.rstrip("\\"))
    if trailing % 2:
        body = body[:-1]
    for suffix in ('"]', "]", '"}]'):
        try:
            value = json.loads(body + suffix)
        except ValueError:
            continue
        if isinstance(value, list):
            return value, True
    return None, False


def _split_legacy_roles(text: str, default: str) -> list[dict[str, Any]]:
    matches = list(_LEGACY_ROLE.finditer(text))
    if not matches:
        return [{"role": default, "content": text}]
    messages = []
    if text[:matches[0].start()].strip():
        messages.append({"role": default, "content": text[:matches[0].start()]})
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        messages.append(_lift_legacy_tool_calls({"role": _norm_role(match.group(1), default),
                                                 "content": text[match.end():end].rstrip("\n")}))
    return messages


def _lift_legacy_tool_calls(message: dict[str, Any]) -> dict[str, Any]:
    """Old previews appended ``str(tool_calls)`` to the AI text; recover it as structured calls."""
    content = message["content"]
    if message["role"] != "ai" or not isinstance(content, str):
        return message
    start = content.find("[{'name'")
    if start < 0:
        return message
    try:
        calls = ast.literal_eval(content[start:].strip())
    except (ValueError, SyntaxError):
        return message
    if not isinstance(calls, list) or not all(isinstance(call, dict) for call in calls):
        return message
    return {**message, "content": content[:start].rstrip(), "tool_calls": calls}


def _legacy_messages(value: Any, default: str) -> list[dict[str, Any]]:
    truncated = False
    if isinstance(value, str) and value.lstrip().startswith("["):
        decoded, truncated = _decode_truncated_list(value.strip())
        if decoded is not None:
            value = decoded
    if isinstance(value, dict):
        value = [value] if "role" in value and "content" in value else [{"role": default, "content": value}]
    if not isinstance(value, list):
        value = [value]
    messages: list[dict[str, Any]] = []
    for element in value:
        if isinstance(element, str):
            messages.extend(_split_legacy_roles(element, default))
        elif isinstance(element, dict) and "content" in element:
            messages.append({**element, "role": _norm_role(element.get("role") or element.get("type"), default)})
        else:
            messages.append({"role": default, "content": element})
    for message in messages:
        message["legacy"] = True
    if truncated and messages:
        messages[-1]["truncated"] = True
    return messages


def _item_messages(item: dict[str, Any], default: str) -> list[dict[str, Any]]:
    if item["message_batches"] is not None:
        return [{**message, "role": _norm_role(message.get("role"), default)}
                for batch in item["message_batches"] for message in batch if isinstance(message, dict)]
    if item["legacy_preview"] is None:
        return []
    return _legacy_messages(item["legacy_preview"], default)


def _has_body(messages: list[dict[str, Any]]) -> bool:
    return any(message.get("tool_calls") or (message.get("content") not in (None, "", []))
               for message in messages)


def _record_count(value: Any) -> int | None:
    if isinstance(value, str):
        value = _parse_json(value)
    if isinstance(value, list):
        return len(value)
    if isinstance(value, dict):
        for key in ("items", "records", "activities", "results", "entities", "rows", "evidence"):
            if isinstance(value.get(key), list):
                return len(value[key])
    return None


def _snippet(body: str, limit: int = 72) -> str:
    flat = " ".join(body.split())
    return flat if len(flat) <= limit else flat[:limit] + "…"


class _SeenContext:
    """Remembers messages already shown so each model call only adds what is new."""

    def __init__(self) -> None:
        self.keys: set[str] = set()
        self.texts: list[tuple[str, str]] = []

    @staticmethod
    def _key(phase: str, message: dict[str, Any]) -> tuple[str, str]:
        role = message["role"]
        if role == "tool" and message.get("tool_call_id"):
            return "tool-id:" + str(message["tool_call_id"]), ""
        content = message.get("content")
        text = content if isinstance(content, str) else json.dumps(
            content, ensure_ascii=False, sort_keys=True, default=str)
        calls = ",".join(sorted(str(call.get("id")) for call in message.get("tool_calls") or []
                                if isinstance(call, dict)))
        return f"{phase}\x00{role}\x00{text.strip()}\x00{calls}", f"{phase}\x00{role}\x00{text.strip()}"

    def add(self, phase: str, message: dict[str, Any]) -> bool:
        """Record the message; True when it was already shown."""
        key, prefix_key = self._key(phase, message)
        if key in self.keys:
            return True
        if message.get("truncated") and prefix_key and any(
                text.startswith(prefix_key) for text, _ in self.texts):
            return True
        self.keys.add(key)
        if prefix_key:
            self.texts.append((prefix_key, key))
        return False

    def mark_tool(self, tool_call_id: str) -> None:
        if tool_call_id:
            self.keys.add("tool-id:" + tool_call_id)


_MONO = "'JetBrains Mono','Cascadia Code','SFMono-Regular',Consolas,'Microsoft YaHei UI',monospace"


def _segments(content: Any) -> list[tuple[str, str]]:
    """Split a message body into prose and JSON code segments for the transcript."""
    if content is None:
        return [("muted", "（未记录）")]
    if not isinstance(content, str):
        if isinstance(content, list) and content and all(
                isinstance(block, dict) and isinstance(block.get("text"), str) for block in content):
            return _segments("\n\n".join(block["text"] for block in content))
        return [("code", json.dumps(content, ensure_ascii=False, indent=2, default=str))]
    if not content.strip():
        return [("muted", "（无正文）")]
    parsed = _parse_json(content)
    if parsed is not _NO_JSON:
        return _segments(parsed) if isinstance(parsed, str) else [
            ("code", json.dumps(parsed, ensure_ascii=False, indent=2, default=str))]
    segments: list[tuple[str, str]] = []
    prose: list[str] = []

    def flush() -> None:
        text = "\n".join(prose).strip("\n")
        if text.strip():
            segments.append(("text", text))
        prose.clear()

    for line in content.split("\n"):
        starts = [index for index in (line.find("{"), line.find("[")) if index >= 0]
        if starts and len(line) > 40:
            start = min(starts)
            embedded = _parse_json(line[start:])
            if embedded is not _NO_JSON and isinstance(embedded, (dict, list)) and embedded:
                prose.append(line[:start].rstrip())
                flush()
                segments.append(("code", json.dumps(embedded, ensure_ascii=False, indent=2, default=str)))
                continue
        prose.append(line)
    flush()
    return segments or [("muted", "（无正文）")]


def _code_block(body: str, label: str = "JSON") -> str:
    return ("<div class='cx-code'><div class='cx-code-head'><span>" + html.escape(label) + " · " + f"{len(body):,} 字"
            + "</span><button type='button' class='cx-copy' data-conv-copy>复制</button></div><pre>"
            + html.escape(body) + "</pre></div>")


_MD_INLINE_CODE = re.compile(r"`([^`\n]+)`")
_MD_BOLD = re.compile(r"\*\*(.+?)\*\*")
_MD_ITALIC = re.compile(r"(?<!\*)\*(?!\s)(.+?)(?<!\s)\*(?!\*)")
_MD_FENCE = re.compile(r"^```([A-Za-z0-9_+-]*)\s*$")
_MD_HEADING = re.compile(r"^(#{1,4})\s+(.+)$")
_MD_UL = re.compile(r"^\s*[-*•]\s+(.+)$")
_MD_OL = re.compile(r"^\s*\d+\.\s+(.+)$")
_MD_QUOTE = re.compile(r"^>\s?(.*)$")
_MD_HR = re.compile(r"^(?:---+|\*\*\*+)\s*$")


def _md_inline(text: str) -> str:
    """Render safe inline Markdown (code, bold, italic) on an already-plain string."""
    parts: list[str] = []
    pos = 0
    for match in _MD_INLINE_CODE.finditer(text):
        chunk = html.escape(text[pos:match.start()])
        chunk = _MD_BOLD.sub(r"<strong>\1</strong>", chunk)
        chunk = _MD_ITALIC.sub(r"<em>\1</em>", chunk)
        parts.append(chunk)
        parts.append("<code class='cx-icode'>" + html.escape(match.group(1)) + "</code>")
        pos = match.end()
    tail = html.escape(text[pos:])
    tail = _MD_BOLD.sub(r"<strong>\1</strong>", tail)
    tail = _MD_ITALIC.sub(r"<em>\1</em>", tail)
    parts.append(tail)
    return "".join(parts)


def _render_markdown(body: str) -> str:
    """Lightweight safe Markdown renderer for AI prose: headings, bold/italic, lists, inline code, fenced code."""
    lines = body.split("\n")
    out: list[str] = []
    para: list[str] = []
    list_tag: str | None = None
    list_items: list[str] = []
    quote_lines: list[str] = []
    in_fence = False
    fence_lang = ""
    fence_lines: list[str] = []

    def flush_para() -> None:
        if para:
            out.append("<p class='cx-p'>" + "<br>".join(_md_inline(line) for line in para) + "</p>")
            para.clear()

    def flush_list() -> None:
        nonlocal list_tag
        if list_tag and list_items:
            out.append(f"<{list_tag} class='cx-list'>" + "".join(list_items) + f"</{list_tag}>")
            list_items.clear()
            list_tag = None

    def flush_quote() -> None:
        if quote_lines:
            out.append("<blockquote class='cx-quote'>"
                       + "<br>".join(_md_inline(line) for line in quote_lines) + "</blockquote>")
            quote_lines.clear()

    def flush_all() -> None:
        flush_para()
        flush_list()
        flush_quote()

    for line in lines:
        fence_match = _MD_FENCE.match(line.strip())
        if in_fence:
            if fence_match and not fence_match.group(1):
                label = fence_lang.upper() if fence_lang else "CODE"
                out.append(_code_block("\n".join(fence_lines), label=label))
                in_fence = False
                fence_lang = ""
                fence_lines.clear()
            else:
                fence_lines.append(line)
            continue
        if fence_match:
            flush_all()
            in_fence = True
            fence_lang = fence_match.group(1)
            continue
        stripped = line.strip()
        if not stripped:
            flush_all()
            continue
        if _MD_HR.match(stripped):
            flush_all()
            out.append("<hr class='cx-hr'>")
            continue
        heading = _MD_HEADING.match(stripped)
        if heading:
            flush_all()
            level = len(heading.group(1))
            out.append(f"<div class='cx-h cx-h{level}'>" + _md_inline(heading.group(2).strip()) + "</div>")
            continue
        ul = _MD_UL.match(line)
        if ul:
            flush_para()
            flush_quote()
            if list_tag != "ul":
                flush_list()
                list_tag = "ul"
            list_items.append("<li>" + _md_inline(ul.group(1)) + "</li>")
            continue
        ol = _MD_OL.match(line)
        if ol:
            flush_para()
            flush_quote()
            if list_tag != "ol":
                flush_list()
                list_tag = "ol"
            list_items.append("<li>" + _md_inline(ol.group(1)) + "</li>")
            continue
        quote_match = _MD_QUOTE.match(stripped)
        if quote_match:
            flush_para()
            flush_list()
            quote_lines.append(quote_match.group(1))
            continue
        flush_list()
        flush_quote()
        para.append(line)

    if in_fence:
        label = fence_lang.upper() if fence_lang else "CODE"
        out.append(_code_block("\n".join(fence_lines), label=label))
    flush_all()
    return "<div class='cx-prose cx-md'>" + "".join(out) + "</div>"


def _render_segments(segments: list[tuple[str, str]], *, markdown: bool = False) -> str:
    parts = []
    for kind, body in segments:
        if kind == "code":
            parts.append(_code_block(body))
        elif kind == "text" and markdown:
            parts.append(_render_markdown(body))
        else:
            parts.append("<div class='cx-prose" + (" muted" if kind == "muted" else "") + "'>"
                         + html.escape(body) + "</div>")
    return "".join(parts)


def _segments_size(segments: list[tuple[str, str]]) -> int:
    return sum(len(body) for kind, body in segments if kind != "muted")


def _args_summary(args: Any, limit: int = 110) -> str:
    if isinstance(args, dict):
        parts = []
        for key, value in args.items():
            if isinstance(value, list):
                shown = ", ".join(str(element) for element in value[:3]) + (" …" if len(value) > 3 else "")
            elif isinstance(value, dict):
                shown = "{…}"
            else:
                shown = str(value)
            parts.append(f"{key}={_snippet(shown, 40)}")
        return _snippet(", ".join(parts), limit)
    if args in (None, "", {}):
        return ""
    return _snippet(args if isinstance(args, str) else json.dumps(args, ensure_ascii=False, default=str), limit)


class _ToolRow:
    """One tool invocation: request and result folded into a single expandable line."""

    def __init__(self, name: str, args: Any = None, call_id: str = "") -> None:
        self.name, self.args, self.call_id = name, args, call_id
        self.result: Any = None
        self.has_result = False
        self.stage = ""
        self.meta: list[str] = []
        self.notes: list[str] = []
        self.done = False

    def attach(self, value: Any, *, stage: str = "end", meta: list[str] | None = None,
               name: str = "", note: str = "") -> None:
        self.result, self.has_result, self.stage, self.done = value, True, stage, True
        self.meta += meta or []
        self.name = self.name or name
        if note:
            self.notes.append(note)

    def render(self) -> str:
        from . import pages

        bad = self.stage in {"error", "intercepted"}
        state = "bad" if bad else ("ok" if self.has_result else "pending")
        status = {"error": "失败", "intercepted": "被拦截"}.get(self.stage, "")
        count = _record_count(self.result) if self.has_result and not bad else None
        result_segments = _segments(self.result) if self.has_result else []
        meta = ([status] if status else []) + ([f"{count} 条"] if count is not None else []) + (
            [f"{_segments_size(result_segments):,} 字"] if self.has_result else ["无返回记录"]) + self.meta
        title = pages.tool_zh(self.name) if self.name else "工具调用"
        body = []
        if self.name and title != self.name:
            body.append("<div class='cx-tool-id'>工具标识 <code class='cx-tool-raw'>" + html.escape(self.name) + "</code></div>")
        if self.args not in (None, "", {}):
            args = self.args
            if isinstance(args, str) and _parse_json(args) is not _NO_JSON:
                args = _parse_json(args)
            body.append("<div class='cx-label'>参数</div>" + _render_segments(_segments(args)))
        body.extend("<p class='cx-note'>" + html.escape(note) + "</p>" for note in self.notes)
        body.append("<div class='cx-label'>结果</div>" + (
            _render_segments(result_segments) if self.has_result
            else "<div class='cx-prose muted'>没有采集到该调用的返回。</div>"))
        name_title = (" title='" + html.escape(self.name, quote=True) + "'") if self.name and title != self.name else ""
        return (
            "<details class='cx-tool cx-" + state + "'><summary><span class='cx-dot' aria-hidden='true'></span>"
            "<span class='cx-tool-name'" + name_title + ">" + html.escape(title) + "</span>"
            "<span class='cx-tool-args'>" + html.escape(_args_summary(self.args)) + "</span>"
            "<span class='cx-tool-meta'>" + html.escape(" · ".join(meta)) + "</span></summary>"
            "<div class='cx-tool-body'>" + "".join(body) + "</div></details>"
        )


def _call_parts(call: Any) -> tuple[str, Any, str]:
    if not isinstance(call, dict):
        return "", None, ""
    function = call.get("function") if isinstance(call.get("function"), dict) else {}
    args = call.get("args", call.get("arguments", function.get("arguments")))
    if isinstance(args, str) and _parse_json(args) is not _NO_JSON:
        args = _parse_json(args)
    return str(call.get("name") or function.get("name") or ""), args, str(call.get("id") or "")


def _notes_html(notes: list[str]) -> str:
    return "".join("<p class='cx-note'>" + html.escape(note) + "</p>" for note in notes)


def _system_entry(content: Any, *, dup: bool) -> str:
    segments = _segments(content)
    preview = _snippet(" ".join(body for _, body in segments), 90)
    return ("<details class='cx-sys" + (" conv-dup" if dup else "") + "'><summary><span class='cx-sys-tag'>系统提示词</span>"
            "<span class='cx-peek'>" + html.escape(preview) + "</span><span class='cx-sys-size'>"
            + f"{_segments_size(segments):,} 字" + "</span></summary><div class='cx-sys-body'>"
            + _render_segments(segments) + "</div></details>")


def _human_entry(content: Any, *, dup: bool, notes: list[str]) -> str:
    segments = _segments(content)
    size = _segments_size(segments)
    inner = _render_segments(segments)
    if size > 1200:
        preview = _snippet(" ".join(body for _, body in segments), 80)
        inner = ("<details><summary><span class='cx-peek'>" + html.escape(preview) + "</span>"
                 "<span class='cx-more'>" + f"{size:,} 字" + "</span></summary>" + inner + "</details>")
    return ("<div class='cx-user" + (" conv-dup" if dup else "") + "' title='案件输入'><div class='cx-bubble'>"
            + inner + _notes_html(notes) + "</div></div>")


def _ai_entry(content: Any, *, dup: bool, notes: list[str], bad: bool = False) -> str:
    body = _render_segments(_segments(content), markdown=not bad) if content not in (None, "", []) else ""
    return ("<div class='cx-ai" + (" conv-dup" if dup else "") + (" cx-ai-bad" if bad else "") + "'>"
            "<span class='cx-avatar' aria-hidden='true'>AI</span><div class='cx-ai-body'>" + body
            + _notes_html(notes) + "</div></div>")


def _meta(item: dict[str, Any]) -> list[str]:
    meta = []
    duration = item["duration_ms"]
    if duration is not None:
        meta.append(f"{duration / 1000:.1f}s" if duration >= 1000 else f"{duration:.0f}ms")
    usage = item["token_usage"]
    if usage:
        meta.append(f"↑{usage.get('input_tokens', usage.get('prompt_tokens', 0)):,} "
                    f"↓{usage.get('output_tokens', usage.get('completion_tokens', 0)):,} tokens")
    return meta


def _meta_line(turn: int, parts: list[str], extra: str = "") -> str:
    values = [f"#{turn}"] + parts + ([extra] if extra else [])
    return "<div class='cx-meta'>" + html.escape(" · ".join(values)) + "</div>"


def _reveal(count: int, extra: str = "") -> str:
    return ("<div class='cx-line'><button type='button' class='cx-reveal' data-conv-reveal>↺ 已省略 "
            + str(count) + " 条上文 · <span class='cx-reveal-act'>显示</span></button>"
            + ("<span>" + html.escape(extra) + "</span>" if extra else "") + "</div>")


def _chat_view(items: list[dict[str, Any]]) -> tuple[str, list[tuple[str, str]]]:
    """Coding-agent style transcript: prose for the model, folded rows for tools."""
    seen = _SeenContext()
    groups: list[tuple[str, list[list[Any]]]] = []
    rows: dict[str, _ToolRow] = {}
    waiting: dict[str, list[_ToolRow]] = defaultdict(list)
    turns: dict[str, int] = defaultdict(int)
    pending_meta: list[str] = []

    def add_calls(out: list[Any], phase: str, calls: Any) -> None:
        for call in calls if isinstance(calls, list) else []:
            name, args, call_id = _call_parts(call)
            if call_id and call_id in rows:
                continue
            row = _ToolRow(name, args, call_id)
            if call_id:
                rows[call_id] = row
            waiting[phase].append(row)
            out.append(row)

    def tool_row(out: list[Any], phase: str, call_id: str) -> _ToolRow:
        row = rows.get(call_id) if call_id else None
        if row is None and not call_id:
            row = next((candidate for candidate in waiting[phase] if not candidate.done), None)
        if row is None:
            row = _ToolRow("", None, call_id)
            if call_id:
                rows[call_id] = row
            out.append(row)
        return row

    for index, item in enumerate(items):
        phase = item["phase"]
        if not groups or groups[-1][0] != phase:
            groups.append((phase, [[]]))
        blocks = groups[-1][1]
        out = blocks[-1]
        kind = item["kind"]
        if kind == "model_input":
            previous = items[index - 1] if index else None
            # Legacy runs logged one call twice (structured messages, then a
            # truncated preview); keep them in a single turn.
            same_call = bool(previous and previous["kind"] == "model_input" and previous["phase"] == phase
                             and previous["capture_version"] != 1 and item["capture_version"] != 1)
            if not same_call:
                turns[phase] += 1
                if out:
                    blocks.append([])
                    out = blocks[-1]
            if item["capture_truncated"]:
                out.append("<p class='cx-note'>该次模型输入超过采集上限，正文未保存。</p>")
                continue
            messages = _item_messages(item, "human")
            if not messages:
                out.append("<p class='cx-note'>该次模型输入未记录正文。</p>")
                continue
            duplicates = hidden = 0
            for message in messages:
                dup = seen.add(phase, message)
                role = message["role"]
                duplicates += dup
                hidden += dup and role != "tool"  # tool history is already folded into its row
                notes = ["历史预览，正文在采集时被截断。"] if message.get("truncated") else []
                if message.get("capture_error"):
                    notes.append("该条内容无法序列化，未保存完整正文。")
                if role == "tool":
                    if not dup:
                        row = tool_row(out, phase, str(message.get("tool_call_id") or ""))
                        row.attach(message.get("content"), name=str(message.get("name") or ""),
                                   note=notes[0] if notes else "")
                    continue
                if role == "system":
                    out.append(_system_entry(message.get("content"), dup=dup))
                elif role == "ai":
                    out.append(_ai_entry(message.get("content"), dup=dup, notes=notes))
                    if not dup:
                        add_calls(out, phase, message.get("tool_calls"))
                else:
                    out.append(_human_entry(message.get("content"), dup=dup, notes=notes))
            if hidden:
                gap = (not same_call and duplicates == len(messages)
                       and any(message.get("legacy") for message in messages))
                out.append(_reveal(hidden, "旧版仅采集了前 4000 字，本轮新增内容未保存" if gap else ""))
        elif kind == "model_output":
            meta = pending_meta + _meta(item)
            pending_meta = []
            turn = max(turns[phase], 1)
            if item["status"] == "error":
                out.append(_ai_entry(f"模型调用失败：{item['error_type']}：{item['error_message']}",
                                     dup=False, notes=[], bad=True))
                out.append(_meta_line(turn, meta))
                continue
            messages = _item_messages(item, "ai")
            if not _has_body(messages):
                following = items[index + 1] if index + 1 < len(items) else None
                if (following and following["kind"] == "model_output" and following["phase"] == phase
                        and following["duration_ms"] is None and not following["token_usage"]
                        and _has_body(_item_messages(following, "ai"))):
                    pending_meta = meta
                    continue
                out.append(_meta_line(turn, meta, "输出未采集"))
                continue
            for message in messages:
                seen.add(phase, message)
                if message.get("content") not in (None, "", []):
                    out.append(_ai_entry(message.get("content"), dup=False, notes=[]))
                add_calls(out, phase, message.get("tool_calls"))
            out.append(_meta_line(turn, meta))
        else:
            stage = item["tool_stage"]
            call_id = item["tool_call_id"]
            if stage == "start":
                row = rows.get(call_id)
                if row is None:
                    row = _ToolRow(item["tool_name"], item["tool_input"], call_id)
                    if call_id:
                        rows[call_id] = row
                    out.append(row)
                elif row.args in (None, "", {}):
                    row.args = item["tool_input"]
                continue
            seen.mark_tool(call_id)
            row = tool_row(out, phase, call_id)
            value = item["tool_output"]
            if stage == "error":
                value = f"{item['error_type']}：{item['error_message']}"
            row.attach(value, stage=stage, meta=_meta(item), name=item["tool_name"],
                       note="来自模型输入；该调用可能在工具执行前被拦截。" if stage == "context" else "")

    sections: list[str] = []
    rail_items: list[tuple[str, str]] = []
    turn_idx = 0
    for phase, blocks in groups:
        phase_label = _phase_label(phase)
        block_html: list[str] = []
        phase_turn = 0
        for parts in blocks:
            if not parts:
                continue
            rendered: list[str] = []
            in_tools = False
            for part in parts:
                is_row = isinstance(part, _ToolRow)
                if is_row and not in_tools:
                    rendered.append("<div class='cx-tools'>")
                elif not is_row and in_tools:
                    rendered.append("</div>")
                in_tools = is_row
                rendered.append(part.render() if is_row else part)
            if in_tools:
                rendered.append("</div>")
            turn_idx += 1
            phase_turn += 1
            anchor_id = f"cx-turn-{turn_idx}"
            label = f"#{phase_turn} · {phase_label}"
            rail_items.append((anchor_id, label))
            block_html.append("<div class='cx-block' id='" + anchor_id + "'>" + "".join(rendered) + "</div>")
        if block_html:
            sections.append(
                "<section class='cx-phase' data-item-phase='" + html.escape(phase, quote=True) + "'>"
                "<div class='cx-phase-head'>" + html.escape(phase_label) + "</div>"
                + "".join(block_html) + "</section>")
    return "".join(sections), rail_items


_CHAT_CSS = (
    "<style>.conv-shell{display:flex;align-items:flex-start;gap:18px;max-width:930px;margin:0 auto}"
    ".conv-chat{flex:1;min-width:0;max-width:880px;margin:0 auto;padding:4px 0 48px}"
    ".cx-rail{position:sticky;top:92px;flex:0 0 24px;display:flex;flex-direction:column;align-items:center;"
    "gap:10px;padding:12px 4px;max-height:calc(100vh - 136px);overflow-y:auto;scrollbar-width:none}"
    ".cx-rail::-webkit-scrollbar{display:none}"
    ".cx-rail-dot{width:7px;height:7px;border-radius:999px;border:0;padding:0;background:#cbd5e1;cursor:pointer;"
    "flex:0 0 auto;transition:height .22s cubic-bezier(.4,0,.2,1),background-color .18s ease,transform .15s ease}"
    ".cx-rail-dot:hover{background:#64748b;transform:scale(1.22)}"
    ".cx-rail-dot.is-active{height:22px;background:var(--accent,#0f766e);transform:none}"
    ".cx-rail-dot:focus-visible{outline:2px solid var(--accent,#0f766e);outline-offset:2px}"
    ".cx-rail-tip{position:fixed;z-index:80;transform:translateY(-50%);padding:4px 9px;border-radius:6px;"
    "background:#0f172a;color:#f8fafc;font-size:11.5px;white-space:nowrap;pointer-events:none;opacity:0;"
    "transition:opacity .12s ease;box-shadow:0 4px 12px rgba(15,23,42,.2)}.cx-rail-tip.on{opacity:1}"
    ".cx-back{display:inline-block;margin:0 0 8px;font-size:12.5px}"
    ".cx-empty{color:var(--muted);text-align:center;padding:48px 0}"
    ".cx-phase-head{display:flex;align-items:center;gap:12px;margin:26px 0 4px;font-size:11.5px;font-weight:600;"
    "color:var(--muted);letter-spacing:.06em}.cx-phase-head::before,.cx-phase-head::after{content:'';flex:1;"
    "border-top:1px solid var(--line,#e8eaf0)}.cx-phase:first-child .cx-phase-head{margin-top:4px}"
    ".cx-block{padding:6px 0 10px;scroll-margin-top:84px}.cx-block+.cx-block{border-top:1px dashed #edf0f4}"
    ".cx-block:not(.show-dup) .conv-dup{display:none}"
    ".cx-sys{margin:8px 0;border-radius:8px;background:#f6f5fb}"
    ".cx-sys>summary{display:flex;gap:10px;align-items:center;padding:6px 12px;cursor:pointer;font-size:12px;"
    "min-width:0;list-style:none}.cx-sys>summary::-webkit-details-marker{display:none}"
    ".cx-sys>summary::after{content:'›';color:#94a3b8;font-size:15px;line-height:1;transition:transform .15s}"
    ".cx-sys[open]>summary::after{transform:rotate(90deg)}"
    ".cx-sys-tag{font-weight:600;color:#6d5bd0;white-space:nowrap}"
    ".cx-sys-size{color:var(--muted);white-space:nowrap;margin-left:auto}"
    ".cx-sys-body{padding:0 12px 10px}"
    ".cx-peek{flex:1;min-width:0;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}"
    "details[open]>summary .cx-peek{display:none}"
    ".cx-user{display:flex;justify-content:flex-end;margin:10px 0}"
    ".cx-bubble{max-width:min(82%,700px);min-width:0;background:#e9eef3;border-radius:18px 18px 4px 18px;"
    "padding:9px 14px}.cx-bubble .cx-code{background:#fff}"
    ".cx-bubble>details>summary{display:flex;gap:10px;align-items:center;cursor:pointer;font-size:13px;"
    "min-width:0;list-style:none}.cx-bubble>details>summary::-webkit-details-marker{display:none}"
    ".cx-more{white-space:nowrap;color:var(--accent,#0f766e);font-size:12px;margin-left:auto}"
    ".cx-more::after{content:' ▾'}details[open]>summary .cx-more::after{content:' ▴'}"
    ".cx-ai{display:grid;grid-template-columns:22px minmax(0,1fr);gap:10px;margin:12px 0 4px}"
    ".cx-avatar{display:grid;place-items:center;width:22px;height:22px;border-radius:7px;background:var(--grad,#0f766e);"
    "color:#fff;font-size:9.5px;font-weight:700;margin-top:2px}.cx-ai-bad .cx-prose{color:var(--bad,#dc2626)}"
    ".cx-ai-body>:first-child{margin-top:0}"
    ".cx-prose{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13.5px;line-height:1.75;margin:2px 0}"
    ".cx-prose.cx-md{white-space:normal}"
    ".cx-md .cx-p{margin:0 0 8px}.cx-md .cx-p:last-child{margin-bottom:0}"
    ".cx-md .cx-h{font-weight:700;color:var(--ink,#0f172a);margin:12px 0 5px;line-height:1.4}"
    ".cx-md .cx-h:first-child{margin-top:0}.cx-md .cx-h1{font-size:15.5px}.cx-md .cx-h2{font-size:14.5px}"
    ".cx-md .cx-h3{font-size:14px}.cx-md .cx-h4{font-size:13.5px}"
    ".cx-md .cx-list{margin:4px 0 8px;padding-left:20px}.cx-md .cx-list:last-child{margin-bottom:0}"
    ".cx-md .cx-list li{margin:2px 0}.cx-md .cx-list li::marker{color:#94a3b8}"
    ".cx-md .cx-quote{margin:6px 0;padding:4px 12px;border-left:3px solid #cbd5e1;color:#475569;background:#f8fafc;"
    "border-radius:0 6px 6px 0}.cx-md .cx-hr{border:0;border-top:1px solid var(--line,#e8eaf0);margin:10px 0}"
    ".cx-md strong{font-weight:650;color:var(--ink,#0f172a)}"
    ".cx-icode{font:12px/1.4 " + _MONO + ";background:#f1f5f9;color:#0f172a;padding:1px 5px;border-radius:4px;"
    "border:1px solid #e2e8f0;word-break:break-word}"
    ".cx-code{margin:8px 0;border:1px solid var(--line,#e8eaf0);border-radius:8px;overflow:hidden;background:#fafbfc;min-width:0}"
    ".cx-code-head{display:flex;justify-content:space-between;align-items:center;padding:2px 4px 2px 12px;"
    "border-bottom:1px solid var(--line,#e8eaf0);font-size:11px;color:var(--muted)}"
    ".cx-copy{font:inherit;font-size:11px;border:0;background:transparent;color:var(--muted);cursor:pointer;"
    "padding:3px 8px;border-radius:5px}.cx-copy:hover{background:#eef1f5;color:var(--ink)}"
    ".cx-code pre{margin:0;padding:10px 12px;max-height:360px;overflow:auto;white-space:pre-wrap;"
    "overflow-wrap:anywhere;font:12px/1.6 " + _MONO + ";color:#1e293b;background:transparent}"
    ".cx-tools{margin:6px 0 6px 32px;border:1px solid var(--line,#e8eaf0);border-radius:10px;"
    "background:var(--surface,#fff);overflow:hidden}"
    ".cx-tool+.cx-tool{border-top:1px solid #f0f2f5}"
    ".cx-tool>summary{display:flex;align-items:center;gap:8px;padding:7px 12px;cursor:pointer;font-size:12.5px;"
    "min-width:0;list-style:none}.cx-tool>summary::-webkit-details-marker{display:none}"
    ".cx-tool>summary:hover{background:#f8fafc}"
    ".cx-tool>summary::after{content:'›';color:#94a3b8;font-size:15px;line-height:1;transition:transform .15s}"
    ".cx-tool[open]>summary::after{transform:rotate(90deg)}"
    ".cx-dot{width:7px;height:7px;border-radius:50%;flex:0 0 auto;background:#cbd5e1}"
    ".cx-ok .cx-dot{background:var(--ok,#16a34a)}.cx-bad .cx-dot{background:var(--bad,#dc2626)}"
    ".cx-bad>summary{background:#fff7f7}"
    ".cx-tool-name{font-weight:600;white-space:nowrap}"
    ".cx-tool-id{display:flex;align-items:center;gap:6px;font-size:11px;color:var(--muted);margin:6px 0 2px}"
    ".cx-tool-raw{font:11px " + _MONO + ";color:#64748b;background:#f1f5f9;padding:1px 6px;border-radius:4px}"
    ".cx-tool-args{flex:1;min-width:0;font:11.5px " + _MONO + ";color:#64748b;overflow:hidden;"
    "text-overflow:ellipsis;white-space:nowrap}"
    ".cx-tool-meta{font-size:11.5px;color:var(--muted);white-space:nowrap;font-variant-numeric:tabular-nums}"
    ".cx-tool-body{padding:2px 12px 10px;background:#fcfcfd;border-top:1px solid #f0f2f5}"
    ".cx-label{font-size:11px;font-weight:600;color:var(--muted);margin:8px 0 2px}"
    ".cx-meta{margin:6px 0 2px 32px;font-size:11px;color:#94a3b8;font-variant-numeric:tabular-nums}"
    ".cx-note{margin:4px 0;font-size:12px;color:var(--muted)}"
    ".cx-line{display:flex;flex-wrap:wrap;gap:4px 8px;align-items:center;margin:6px 0;font-size:11.5px;color:#94a3b8}"
    ".cx-reveal{font:inherit;border:0;background:transparent;color:#94a3b8;cursor:pointer;padding:2px 6px;"
    "margin-left:-6px;border-radius:5px}.cx-reveal:hover{background:#eef1f5;color:var(--ink)}"
    ".cx-reveal-act{color:var(--accent,#0f766e)}"
    ".cx-running{display:flex;gap:8px;align-items:center;margin:14px 0 0 32px;font-size:12px;color:var(--muted)}"
    ".cx-running i{width:6px;height:6px;border-radius:50%;background:var(--accent,#0f766e);"
    "animation:cx-pulse 1.2s infinite ease-in-out}@keyframes cx-pulse{0%,100%{opacity:.25}50%{opacity:1}}"
    ".cx-foot{margin:28px 0 0;font-size:11.5px;color:#94a3b8;text-align:center}"
    ".cx-foot>summary{cursor:pointer;display:inline-block;padding:2px 8px;border-radius:5px}"
    ".cx-foot>summary:hover{background:#eef1f5;color:var(--ink)}.cx-foot ul{display:inline-block;text-align:left;"
    "margin:6px auto 0;padding-left:18px}"
    "@media(max-width:700px){.cx-rail{display:none}.cx-bubble{max-width:92%}.cx-tools,.cx-meta,.cx-running{margin-left:0}"
    ".cx-ai{grid-template-columns:minmax(0,1fr)}.cx-avatar{display:none}.cx-tool-args{display:none}}</style>"
)


def _rail_html(rail_items: list[tuple[str, str]]) -> str:
    if not rail_items:
        return ""
    dots = []
    for idx, (anchor_id, label) in enumerate(rail_items):
        cls = "cx-rail-dot is-active" if idx == 0 else "cx-rail-dot"
        escaped_label = html.escape(label, quote=True)
        dots.append(
            "<button type='button' class='" + cls + "' data-cx-target='" + html.escape(anchor_id, quote=True)
            + "' data-cx-tip='" + escaped_label + "' aria-label='" + escaped_label + "'></button>"
        )
    return "<nav class='cx-rail' aria-label='对话进度'>" + "".join(dots) + "</nav>"


def render_conversation_content(run_id: str, projection: dict[str, Any], *, embedded: bool = False) -> str:
    """Render the recorded conversation as a coding-agent style transcript.

    Interaction (copy, revealing omitted context, rail navigation) lives in ``pages.BASE_JS``
    because the run tab injects this fragment with ``innerHTML``.
    """
    items = projection["items"]
    running = any("仍在运行" in reason for reason in projection["limitations"])
    back = "" if embedded else ("<a class='cx-back' href='/workbench/runs/"
                                + html.escape(quote(run_id, safe="")) + "'>← 返回调查</a>")
    if items:
        body, rail_items = _chat_view(items)
    else:
        body, rail_items = "<p class='cx-empty'>暂无模型或工具记录。</p>", []
    if running:
        body += "<div class='cx-running'><i></i>调查进行中…</div>"
    limitations = [reason for reason in projection["limitations"] if "仍在运行" not in reason]
    if projection["status"] == "partial" and limitations:
        # Footnote, not a banner: incomplete capture must stay disclosed without
        # competing with the transcript.
        body += ("<details class='cx-foot'><summary>部分记录 · " + str(len(limitations)) + " 项采集说明</summary><ul>"
                 + "".join("<li>" + html.escape(reason) + "</li>" for reason in limitations) + "</ul></details>")
    rail = _rail_html(rail_items)
    return (_CHAT_CSS + "<div class='conv-root'>" + back + "<div class='conv-shell'>" + rail
            + "<div class='conv-chat'>" + body + "</div></div></div>")


def render_conversation(run_id: str, projection: dict[str, Any]) -> str:
    """Render a readable timeline; every recorded value is HTML escaped."""
    from . import pages

    return pages.shell("对话回放", "workbench", render_conversation_content(run_id, projection),
                       sub="模型与工具调用记录")
