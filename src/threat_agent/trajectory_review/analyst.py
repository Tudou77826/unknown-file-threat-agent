"""让开发阶段的模型沿事实梳理一次调查，并逐条核对它引用的内容。"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import json
import re
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from .facts import READING_TOOLS
from .models import ASPECTS, Review, StepFact, TrajectoryFacts

_Schema = TypeVar("_Schema", bound=BaseModel)
_Answer = TypeVar("_Answer")
MAX_ATTEMPTS = 3
_THOUGHT_LIMIT = 3000
_STATE_TEXT = {
    "returned": "查到了", "filtered": "同类数据查过，但这条没被查出来",
    "not_queried": "这类数据从来没查过", "withheld": "系统规定不提供给模型（外部评价类），不能算模型漏查",
}
_VERDICT_TEXT = {
    "confirmed_malicious": "确认恶意", "likely_malicious": "高度疑似恶意", "suspicious": "存在可疑行为",
    "insufficient_evidence": "证据不足", "likely_benign": "倾向良性", "benign": "确认良性",
    "malicious": "恶意",
}

SYSTEM_PROMPT = """你在帮开发人员复盘一次安全调查。调查由另一个较小的模型完成：它一轮一轮地选工具查数据库，\
然后写报告，再由审核模型把关：先审结论站不站得住，站不住就补查一轮、重写一次；写错的句子直接改掉。你要沿着步骤讲清楚：每一步本来想查什么、实际怎么查的、查到什么、漏了什么，\
从哪一步开始走偏，以及应该改什么。

读者是没参与过这次调查的开发人员。写法要求：
- 用短句、大白话。直接写“只查了路径等于 X 的进程，所以它启动的 shell 没查出来”，不要写“召回不足”“证据链闭合度低”“归因偏差”。
- 不要写返工次数、耗时占比这类概括数字，它们说明不了问题。
- 读者不一定懂安全术语。不要写“父链”“派生”“跨源”“披露”“定性”“接地”，要写“谁启动了它”“它又启动了什么”“两个来源的记录”“报告里没说明”“下结论”。
- 正文里不要出现 S3、R14 这类编号，编号只填在专门的字段里。说到某条记录时直接说它的内容。

判断要求：
- 只能依据给出的事实。事实里没有的，写进 uncertain，不要猜成结论。
- “走偏的第一步”是指：这一步换个做法，后面的结果很可能就不一样。后面跟着错的步骤标 affected，不要都算成源头。
- 标源头之前先问：把这一步做对，数据库里有没有记录能让结论变得不一样？没有的话就不是源头，origin_step 填 null，开头直接说“数据没有采集到，怎么查都得不出预期结论”。
- 报告被审核退回时，要看被指出的话最早在哪一版出现、为什么会写出来：是证据没查到，还是查到了但写过头，还是审核自己退错了。\
审核意见不一定正确，要和记录对照后再判断；例如审核说两条记录不能确定是同一个文件，就去看它们的原始标识是否相同。
- 数据库里本来就没有的数据，不算模型漏查，要说明是数据没有接入或没有采集到。
- 预期结论只用来判断结果对错。如果现有记录本来就支撑不了预期结论，要直接说出来，用例本身也可能有问题。
- 有同案件的其他调查时，对照它们多查到了什么。

修改建议的要求：
- 写清改哪里、改成什么样，让人能直接动手；不要写“优化提示词”“加强审核”。
- 必须对其他案件也有用，不能把这个案件的文件名、地址、预期结论写进规则。
- verify 写改完后重跑，看哪一步出现什么变化才算有效。
- 工具报错、缺方法这类问题可能在这次运行之后已经修好，建议里要写“先用当前版本确认还会不会报错”。
- 批准清单、部署说明、脚本内容这类记录能说明一件事是不是正常运维。库里有、内容又对得上，却从没查过，就是重要的漏查；\
内容为空或与案件无关的不算。建议里写“查有没有批准或部署说明”，不要写具体文件名。
- 只改写作提醒却没解决前面漏查的，不算解决源头。最重要的放第一条，最多 4 条。没有必要改就给空数组。"""

_OUTPUT_GUIDE = """只输出一个 JSON 对象，不要输出其他文字：
{
 "headline": "一句话说清这次调查在哪里走偏、造成什么结果，40 字以内，不懂安全的人也能看懂",
 "origin_step": "走偏的第一步的编号；没有走偏则为 null",
 "story": ["从走偏处讲到最终结果，3 到 5 条，一条一句，一环扣一环，每条 45 字以内"],
 "steps": [每一步都要有，顺序不变 {
   "step": "S1",
   "status": "origin（走偏的第一步，最多一个，与 origin_step 一致）| missed_chance（本可以补救却没有）| affected（被前面的问题影响）| problem（与源头无关的另一个问题）| ok",
   "wanted": "这一步本来想弄清什么",
   "did": "实际怎么做的",
   "got": "得到了什么",
   "missed": "漏了什么、为什么会漏；没有则空字符串",
   "missed_records": ["漏掉的重要记录编号，只在查询步骤填，只能选该步查询漏掉的，或从来没查过的那类记录"],
   "misread": "模型在这一步理解错了什么；只在这一步有模型写的话、报告写的话或审核意见时填，没有则空字符串",
   "quote": "misread 对应的原话，必须从这一步的“模型写的话”“报告写的话”或“审核意见”里逐字复制，一句即可；misread 为空则为空"
 }],
 "aspects": [以下 7 项都要有 {"aspect": "ASPECT_KEYS", "status": "ok | problem | unknown", "answer": "一两句话", "refs": ["相关的步骤或记录编号"]}],
 "fixes": [{"where": "tool（工具）| skill（调查技能）| knowledge（知识库）| data（数据接入）| report（报告生成）| check（报告审核）| case（用例本身）", "change": "具体怎么改", "why": "对应这次的哪个问题", "verify": "重跑后看什么", "refs": ["编号"]}],
 "uncertain": ["现有事实判断不了的事，以及要看什么才能确定"]
}"""


class ReviewRejected(RuntimeError):
    """模型多次给出与事实对不上的梳理。"""


@dataclass(frozen=True)
class AnalystContext:
    tools: list[str] = field(default_factory=list)
    skills: dict[str, str] = field(default_factory=dict)


def verdict_text(value: str) -> str:
    return _VERDICT_TEXT.get(value, value or "未知")


def _step_lines(step: StepFact) -> list[str]:
    lines = [f"\n[{step.ref}] {step.title}" + (f"，结论：{verdict_text(step.verdict)}" if step.verdict else "")]
    for thought in step.thoughts:
        clipped = thought if len(thought) <= _THOUGHT_LIMIT else thought[:_THOUGHT_LIMIT] + "……（后略）"
        lines.append(f"  模型写的话：{clipped}")
    for call in step.calls:
        line = f"  - {call.title}（{call.tool}）；条件：{'，'.join(call.conditions) or '无，查全部'}"
        if call.error:
            lines.append(f"{line}；调用报错：{call.error}")
            continue
        if call.tool in READING_TOOLS:
            read = f"，内容有 {'、'.join(call.entities)}" if call.entities else ""
            lines.append(f"  - {call.title}（{call.tool}）：{'，'.join(call.conditions)}；读取成功{read}")
            continue
        found = "、".join(call.returned)
        if call.entities:
            found = f"找到 {'、'.join(call.entities)}" + (f"；记录 {found}" if found else "")
        line += f"；返回：{found or '没有相关记录'}"
        if call.missed:
            line += f"；模型没看到的同类记录：{'、'.join(call.missed)}"
            if call.blocked_by:
                line += f"；被挡掉的原因：{'；'.join(call.blocked_by)}"
            if call.hidden:
                line += f"；其中 {'、'.join(call.hidden)} 已经查回来，但排在后面，系统没有给模型看"
        if call.repeats:
            line += f"；与 {call.repeats} 的查询条件或结果相同"
        lines.append(line)
    if step.summary:
        lines.append(f"  报告写的话（总述）：{step.summary}")
    lines.extend(f"  报告写的话：{statement}" for statement in step.statements)
    if step.note:
        lines.append(f"  审核没有成功：{step.note}")
    if step.passed is not None:
        lines.append("  审核通过" if step.passed else "  审核不通过，意见如下")
    for finding in step.findings:
        origin = f"（这句话第 {finding.first_version} 版报告就有）" if finding.first_version else ""
        lines.append(f"  - 被指出的话：{finding.claim}{origin}\n    审核意见：{finding.reason}")
    return lines


def render_facts(facts: TrajectoryFacts, context: AnalystContext) -> str:
    lines = [f"案件：{facts.case_name}"]
    if facts.scenario:
        lines.append(f"用例说明：{facts.scenario}")
    lines.append(f"告警文件：{facts.target_path or '未记录'}")
    result = f"最终结论：{verdict_text(facts.verdict)}"
    if facts.publication == "fallback":
        result += "（报告没有通过审核，被作废后替换成这个结论）"
    lines.append(result)
    if facts.expected:
        lines.append(f"预期结论：{verdict_text(facts.expected)}"
                     + (f"；依据：{facts.expected_basis}" if facts.expected_basis else "")
                     + {True: "；这次判对了", False: "；这次判错了", None: ""}[facts.correct])
    else:
        lines.append("没有预期结论，不知道最终结论对不对。")
    lines.extend(f"注意：{note}" for note in facts.notes)
    lines.append("\n## 调查步骤")
    for step in facts.steps:
        lines.extend(_step_lines(step))
    if facts.database_available:
        lines.append("\n## 数据库里与这台主机有关的记录，以及它们的下落")
        for record in facts.records:
            state = _STATE_TEXT[record.state] + (f"，{record.first_step}" if record.first_step else "")
            lines.append(f"[{record.ref}] {record.at} {record.activity_type}/{record.source}：{record.text}"
                         f"（{state}{'；与告警文件相关' if record.related else ''}）")
    if facts.shared:
        lines.append("\n## 不同来源的记录写着同一个原始标识，可以确定是同一个文件")
        lines.extend(f"- {item.label}：{'、'.join(item.refs)}" for item in facts.shared)
    if facts.peers:
        lines.append("\n## 同一案件的其他调查")
        for peer in facts.peers:
            outcome = {True: "判对", False: "判错", None: "对错未知"}[peer.correct]
            lines.append(f"- {peer.recorded_at[:10]}：{verdict_text(peer.verdict)}，{outcome}；"
                         f"查到而这次没查到的记录：{'、'.join(peer.extra) or '无'}")
    lines.append("\n## 模型能用的工具（当前版本）")
    lines.extend(f"- {tool}" for tool in context.tools)
    for name, content in context.skills.items():
        lines.append(f"\n## 当前的调查技能 {name}\n{content}")
    return "\n".join(lines)


def squeeze(text: str) -> str:
    return re.sub(r"\s+", "", text)


def step_words(step: StepFact) -> str:
    return squeeze("\n".join([*step.thoughts, step.summary, *step.statements,
                               *(finding.claim + finding.reason for finding in step.findings)]))


def _tidy(review: Review, facts: TrajectoryFacts) -> Review:
    """去掉不影响判断的多余填写，不为它们再调一次模型。"""

    steps = {step.ref: step for step in facts.steps}
    for item in review.steps:
        step = steps.get(item.step)
        if step is None:
            continue
        if step.kind != "query":
            item.missed_records = []
        if not item.misread or not step_words(step):
            item.quote = ""
    return review


def check_review(review: Review, facts: TrajectoryFacts) -> list[str]:
    """返回梳理里与事实对不上的地方。"""

    problems = []
    steps = {step.ref: step for step in facts.steps}
    records = {record.ref: record for record in facts.records}
    if [item.step for item in review.steps] != list(steps):
        problems.append(f"steps 必须按顺序包含且只包含：{'、'.join(steps)}")
    origins = [item.step for item in review.steps if item.status == "origin"]
    if origins != ([review.origin_step] if review.origin_step else []):
        problems.append("origin_step 必须与唯一一个 status 为 origin 的步骤一致；没有则为 null 且不标 origin")
    for item in review.steps:
        step = steps.get(item.step)
        if step is None:
            continue
        missed = {ref for call in step.calls for ref in call.missed}
        for ref in item.missed_records:
            record = records.get(ref)
            if record is None:
                problems.append(f"{item.step} 的 missed_records 引用了不存在的 {ref}")
            elif ref not in missed and record.state != "not_queried":
                problems.append(f"{item.step} 的 missed_records 里 {ref} 不是这一步漏掉的（{_STATE_TEXT[record.state]}）")
        if item.misread and not item.quote and step_words(step):
            problems.append(f"{item.step} 写了 misread 但没有给出原话；给不出原话就清空 misread")
        if item.quote and squeeze(item.quote) not in step_words(step):
            problems.append(f"{item.step} 的 quote 在这一步的原文里找不到，必须逐字复制一句，不能拼接或省略")
    if sorted(item.aspect for item in review.aspects) != sorted(ASPECTS):
        problems.append(f"aspects 必须正好包含：{'、'.join(ASPECTS)}")
    for ref in [ref for item in [*review.aspects, *review.fixes] for ref in item.refs]:
        if ref not in steps and ref not in records:
            problems.append(f"refs 引用了不存在的编号 {ref}")
    return problems


def _text_of(message: Any) -> str:
    content = getattr(message, "content", message)
    if isinstance(content, list):
        return "".join(str(part.get("text", "")) if isinstance(part, dict) else str(part) for part in content)
    return str(content or "")


def _receive(model: Any, messages: list[tuple[str, str]]) -> Any:
    """流式接收：梳理一次要写几分钟，一次性等待会被网关按空闲连接断开。"""

    response = None
    for chunk in model.stream(messages):
        response = chunk if response is None else response + chunk
    return response


def parse_json(text: str, schema: type[_Schema]) -> _Schema:
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("输出里没有 JSON 对象")
    return schema.model_validate(json.loads(text[start:end + 1], strict=False))


def ask(model: Any, system: str, request: str, accept: Callable[[str], tuple[_Answer, list[str]]],
        ) -> tuple[_Answer, dict[str, int]]:
    """提问并核对；accept 返回（结果，与事实对不上的地方），有问题就带着原因退回重写。"""

    messages: list[tuple[str, str]] = [("system", system), ("human", request)]
    usage = {"input_tokens": 0, "output_tokens": 0, "attempts": 0}
    problems: list[str] = []
    for _ in range(MAX_ATTEMPTS):
        response = _receive(model, messages)
        usage["attempts"] += 1
        counted = getattr(response, "usage_metadata", None) or {}
        for key in ("input_tokens", "output_tokens"):
            usage[key] += int(counted.get(key) or 0)
        text = _text_of(response)
        try:
            answer, problems = accept(text)
            if not problems:
                return answer, usage
        except ValidationError as error:
            problems = [f"{'.'.join(map(str, item['loc']))}：{item['msg']}" for item in error.errors()[:8]]
        except ValueError as error:
            problems = [f"JSON 无法解析：{error}"]
        messages = [*messages[:2], ("ai", text or "（空）"),
                    ("human", "程序核对发现下面的问题，请改正后重新输出完整 JSON：\n- " + "\n- ".join(problems[:12]))]
    raise ReviewRejected("模型给出的内容与事实对不上：" + "；".join(problems[:3]))


def analyse(facts: TrajectoryFacts, model: Any, context: AnalystContext) -> tuple[Review, dict[str, int]]:
    if not facts.steps:
        raise ReviewRejected("这次运行没有留下可以梳理的步骤")
    guide = _OUTPUT_GUIDE.replace("ASPECT_KEYS", " | ".join(f"{key}（{title}）" for key, title in ASPECTS.items()))

    def accept(text: str) -> tuple[Review, list[str]]:
        review = _tidy(parse_json(text, Review), facts)
        return review, check_review(review, facts)

    return ask(model, SYSTEM_PROMPT, f"{render_facts(facts, context)}\n\n---\n{guide}", accept)
