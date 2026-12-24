"""换模型后先跑一遍：连不连得上、会不会调工具、能不能按格式输出。每个模型只发两次很短的请求。"""
from __future__ import annotations

import json
import time
from typing import Any, Callable, Literal

from pydantic import Field

from ..contracts.tool_catalog import TOOL_DEFINITIONS
from ..shared import StrictModel
from ..shared.llm import ParseError, forced_structured, structured_output_method
from .settings import AppSettings, ModelSettings, build_chat_model

ROLES = (("judgment_model", "调查"), ("report_model", "写报告"), ("response_model", "处置建议"),
         ("review_model", "调查梳理"))


class SampleAnswer(StrictModel):
    level: Literal["malicious", "benign", "unclear"]
    reason: str = Field(min_length=1)
    refs: list[str]


def _problem(error: Exception, model: ModelSettings) -> str:
    text = " ".join(str(error).split())[:200]
    key = model.api_key.get_secret_value() if model.api_key else ""
    return f"{type(error).__name__}：{text.replace(key, '***') if key else text}"


def _call_tool(chat: Any) -> str:
    """和正式调查一样，只把工具给它，不强制它调用。"""

    from langchain_core.tools import StructuredTool

    spec = next(item for item in TOOL_DEFINITIONS if item.name == "query_file_activities")
    tool = StructuredTool.from_function(func=lambda **_: "", name=spec.name, description=spec.description,
                                        args_schema=spec.input_model)
    answer = chat.bind_tools([tool]).invoke([
        ("system", "你在做安全调查。需要数据时直接调用工具，不要写计划。"),
        ("user", "查一下主机 host-a 上 /tmp/demo.sh 这个文件的改动。")])
    calls = [call for call in answer.tool_calls if call["name"] == spec.name]
    if not calls:
        return ("没有调用工具，调查跑不起来。用 vLLM 部署时，检查有没有开 --enable-auto-tool-choice，"
                "--tool-call-parser 和模型对不对得上")
    asked = spec.input_model.model_validate(calls[0]["args"])
    return "" if asked.paths == ["/tmp/demo.sh"] else "调了工具，但没有照抄文件路径"


def _follow_format(chat: Any) -> str:
    """和写结论时用同一种输出方式。"""

    if structured_output_method(chat) == "json_mode":
        model = chat.with_structured_output(SampleAnswer, method="json_mode")
    else:
        model = forced_structured(chat, SampleAnswer)
    model.invoke([
        ("system", "只输出符合以下 JSON Schema 的 JSON：" + json.dumps(SampleAnswer.model_json_schema(), ensure_ascii=False)),
        ("user", "记录 r-1：/tmp/demo.sh 把 /etc/shadow 传到了外部地址。这个文件是好是坏？refs 填用到的记录编号。")])
    return ""


def check_models(settings: AppSettings, build: Callable[[ModelSettings], Any] = build_chat_model) -> tuple[str, bool]:
    settings.require_models()
    groups: dict[str, tuple[ModelSettings, list[str]]] = {}
    for field, label in ROLES:
        model = getattr(settings, field)
        same = "|".join(map(str, (model.provider, model.base_url, model.model_name, model.reasoning_effort)))
        groups.setdefault(same, (model, []))[1].append(label)
    lines, passed = [], True
    for model, labels in groups.values():
        lines.append(f"{model.model_name}（{'、'.join(labels)}）")
        chat = build(model)
        for name, step in (("调用工具", _call_tool), ("按格式输出", _follow_format)):
            started = time.perf_counter()
            try:
                problem = step(chat)
            except ParseError:
                problem = "输出不符合要求的格式"
            except Exception as error:
                problem = _problem(error, model)
            passed = passed and not problem
            lines.append(f"  {'没通过' if problem else '通过'} · {name} · {time.perf_counter() - started:.1f} 秒"
                         + (f" · {problem}" if problem else ""))
        lines.append(f"  单次最多输出 {model.max_tokens}，上下文窗口按 {model.context_window_tokens} 算，请核对和模型实际的一致")
    lines += [f"注意：{key} 没有对应的配置项，不起作用" for key in settings.unused_keys]
    lines.append("通过只说明能用，判得准不准要跑评测：uv run python -m threat_agent.bootstrap.eval_cli --name <名字> --against <换之前的名字>"
                 if passed else "有没通过的项，先解决再跑评测")
    return "\n".join(lines), passed
