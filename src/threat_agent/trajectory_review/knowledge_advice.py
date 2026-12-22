"""从一次调查里找出知识库缺什么：缺哪类知识、哪一步需要、条目里该写清什么。"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import Field

from ..shared import StrictModel
from .analyst import AnalystContext, ReviewRejected, ask, parse_json, render_facts, step_words
from .models import TrajectoryFacts

MAX_GAPS = 4
MAX_CONTENTS = 8
_ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

KINDS: dict[str, str] = {
    "meaning": "数据是什么意思：字段、空值、查不到分别说明什么，不说明什么",
    "lookalike": "相似行为怎么区分：正常运维和攻击长得像时，真正的区别在哪、看哪种记录",
    "enough": "什么算证据够了：看到哪些事实就可以下结论，还差什么就不能下",
    "local": "本单位的做法：部署、变更、监控、备份这些事通常怎么做、留下什么记录",
    "technique": "攻击手法：某类攻击一般怎么做、会留下什么痕迹",
}


class KnowledgeGap(StrictModel):
    title: str = Field(min_length=4, max_length=60)
    kind: Literal["meaning", "lookalike", "enough", "local", "technique"]
    # missing=库里没有；weak=给了但写得不管用；not_delivered=库里有，但没给到或给晚了
    problem: Literal["missing", "weak", "not_delivered"]
    existing: list[str] = Field(default_factory=list)
    step: str
    quote: str = Field(min_length=1)
    harm: str = Field(min_length=1)
    contents: list[str] = Field(min_length=2, max_length=5)
    when: str = Field(min_length=1)
    source: Literal["team", "public", "datasource", "site"]


class KnowledgeEffect(StrictModel):
    knowledge_id: str
    effect: Literal["helped", "unused", "irrelevant", "misled"]
    note: str


class KnowledgeAdvice(StrictModel):
    summary: str = Field(min_length=1, max_length=90)
    gaps: list[KnowledgeGap] = Field(default_factory=list, max_length=MAX_GAPS)
    used: list[KnowledgeEffect] = Field(default_factory=list)
    not_knowledge: list[str] = Field(default_factory=list, max_length=4)


class GapMatch(StrictModel):
    gap: int
    # 与已有缺口是同一件事时填它的编号
    same_as: str | None = None
    # 合起来以后的标题；原标题已经够用就照抄
    title: str = ""
    added: list[str] = Field(default_factory=list, max_length=2)


class GapMatches(StrictModel):
    matches: list[GapMatch]


class KnowledgeTopic(StrictModel):
    """多次调查合并后的同一个知识缺口。"""

    topic_id: str
    title: str
    kind: str
    problem: str
    contents: list[str] = Field(default_factory=list)
    when: str = ""
    source: str = "team"
    existing: list[str] = Field(default_factory=list)
    status: Literal["open", "done", "dropped"] = "open"
    decided_at: str = ""


SYSTEM_PROMPT = """你在帮开发人员改进一个安全调查系统的知识库。调查由一个较小的模型完成，知识库是开发阶段预先写好的，\
调查时给模型参考。你要看完这次调查，指出：**如果预先补上哪一类知识，这一类调查会做得更好**。

先想清楚知识库能提供什么。它是调查之前就写好的通用内容，所以只能回答“这类事一般怎么看”，不能回答“这个案件是怎么回事”。
- 不对：“这个脚本是谁放的、有没有批准”“这个地址是谁的”。这是在问案件答案，要靠查记录。
- 对：“自研工具不归软件包管理时，还能凭什么判断来源”“监控程序的定时上报和木马回连，区别在哪”。
title、contents、when 里不能出现本案的文件名、路径、地址。

怎么找缺口：
- 逐步看模型写的话。它凭什么下判断？这个理由本身站得住吗？拿一个站不住的通用道理下判断，就是缺一条能纠正它的知识。
- 看它对数据的理解。把“没有数据”当成“没有发生”，把空值当成否定或肯定，就是缺对数据含义的说明。
- 看它最后承认没弄清的问题。哪些是有了预先写好的知识就能想明白、或者知道该去查什么的？
- 证据已经很充分却不敢下结论，是缺“什么算证据够了”。
- 看给它的知识：有没有用上、是不是不相关、是不是给晚了（写报告前才给，已经来不及影响查什么）。

哪些不算知识问题，写进 not_knowledge，不要写进 gaps：
- 每个案件都该做的查证步骤，是调查技能的问题。
- 想查但工具报错、没有这种查询条件、数据没有采集，是工具或数据的问题。
- 模型自己已经知道、只是没去做的，补知识没有用。

要求：
- 有预期结论就结合对错判断；没有就只看推理是否站得住，不要猜结论对错。
- 判断没问题的调查，gaps 可以为空，不要硬凑。最多 4 条，影响最大的放第一条。
- contents 是给写知识的人列的提纲：写要讲清的问题，不写答案，因为你没法确认答案对不对。每条 35 字以内。
  例如写“不属于任何软件包能说明什么、不能说明什么”，不要写“不属于软件包是正常的”。
- kind 为 lookalike 或 enough 时，正反两面都要列：什么情况可以放心，什么情况仍然是攻击。不能只教模型放行，也不能只教它怀疑。
- 一条缺口只讲一件事，几条之间不要重复。
- 用短句、大白话。读者不一定懂安全术语；正文里不要出现 S3、R14 这类编号。"""

_OUTPUT_GUIDE = """只输出一个 JSON 对象，不要输出其他文字：
{
 "summary": "一句话说清这次在知识上最缺什么、造成了什么；不缺就说不缺。50 字以内，不出现知识编号",
 "gaps": [{
   "title": "缺哪方面的知识，像一条知识的标题，30 字以内；按这一类情况来起，不要只针对这次的文件类型",
   "kind": "KIND_KEYS",
   "problem": "missing（知识库里没有）| weak（给了，但写得不管用）| not_delivered（库里有，但没给到或给晚了）",
   "existing": ["problem 为 weak 或 not_delivered 时，填对应的知识编号；missing 时为空"],
   "step": "最需要这条知识的步骤编号",
   "quote": "这一步里暴露出缺口的原话，从“模型写的话”“报告写的话”里逐字复制一句；也可以从“报告承认没弄清的事”里复制",
   "harm": "缺了它，这次造成了什么后果，60 字以内",
   "contents": ["这条知识要讲清的问题，2 到 5 条"],
   "when": "调查中看到什么迹象时，就该把这条知识给模型",
   "source": "team（开发人员自己就能写）| public（公开资料里有）| datasource（要对照数据源说明）| site（只有本单位才知道）"
 }],
 "used": [给过的每条知识都要有 {"knowledge_id": "编号", "effect": "helped（帮上忙）| unused（相关但没用上）| irrelevant（和这个案件不相关）| misled（帮了倒忙）", "note": "一句话说明"}],
 "not_knowledge": ["这次出了问题、但补知识解决不了的，一句话说明该改哪里；没有则为空"]
}"""


MATCH_PROMPT = """多次调查分别提出了“知识库该补什么”。你要判断新提的缺口和已有的是不是同一条知识，方便归到一起。

判断方法：假设已有的那条已经照它的标题和提纲写好了，新缺口说的问题是不是就解决了？
- 是，就是同一条，same_as 填它的编号。换个说法、换个案件、换个文件类型都算同一条。
- 只是领域相近、都和外连有关、都和批准有关，但写好那条解决不了这个问题，就不是同一条，same_as 填 null。
- 判断的行为或对象不同，就不是同一条：“备份打包到什么程度算正常”和“外连到什么程度算木马”都在问证据够不够，但要分开。
- 拿不准时填 null。合错了，标题和内容会对不上，比分开更难用。
title：same_as 不为 null 时填。原标题能涵盖新缺口就照抄；太窄就稍微放宽，30 字以内，例如“编译产物外连和木马怎么区分”\
放宽成“带外连地址的正常程序和木马怎么区分”。如果要放宽成“各种情况怎么判断”这种大题目，说明不是同一条，same_as 改填 null。
added：已有提纲完全没有问到、但和它的标题是一件事的问题，最多 2 条；意思相近的不要写，没有就给空数组。

只输出一个 JSON 对象：{"matches": [每条新缺口都要有 {"gap": 序号, "same_as": "K1 或 null", "title": "", "added": []}]}"""


def given_ids(facts: TrajectoryFacts) -> list[str]:
    return list(dict.fromkeys(item.knowledge_id for use in facts.knowledge for item in use.items))


def _catalog_lines(facts: TrajectoryFacts, catalog: dict[str, dict[str, str]]) -> list[str]:
    lines = ["\n## 这次给过模型的知识"]
    for use in facts.knowledge:
        moment = f"{use.step} 查的" if use.step else "所有查询结束后、写报告前自动给的"
        lines.append(f"- {moment}" + (f"；检索内容：{use.query}" if use.query else "")
                     + "：" + ("、".join(f"{item.knowledge_id} {item.title}" for item in use.items) or "没有查到"))
    if not facts.knowledge:
        lines.append("- 没有给过")
    given = set(given_ids(facts))
    lines.append("\n## 知识库里现有的内容（攻击技术库另有几百条公开资料，这里只列给过的）")
    lines.extend(f"- {key}《{item['title']}》：{item['summary']}" for key, item in catalog.items()
                 if key in given or item["category"] != "attack_technique")
    return lines


def render_request(facts: TrajectoryFacts, context: AnalystContext, catalog: dict[str, dict[str, str]]) -> str:
    lines = [render_facts(facts, context), *_catalog_lines(facts, catalog)]
    if facts.open_questions:
        lines.append("\n## 报告承认没弄清的事")
        lines.extend(f"- {item}" for item in facts.open_questions)
    guide = _OUTPUT_GUIDE.replace("KIND_KEYS", " | ".join(f"{key}（{text}）" for key, text in KINDS.items()))
    return "\n".join(lines) + f"\n\n---\n{guide}"


def _case_words(facts: TrajectoryFacts) -> set[str]:
    path = facts.target_path
    name = path.rsplit("/", 1)[-1]
    return {word for word in (path, name, facts.case_name) if len(word) >= 4}


def _words(text: str) -> str:
    """核对原话时不计较空白和标点：引号、句号常被换成另一种写法。"""

    return re.sub(r"[\W_]+", "", text)


def check_advice(advice: KnowledgeAdvice, facts: TrajectoryFacts, catalog: dict[str, dict[str, str]]) -> list[str]:
    """返回与事实对不上、或把案件答案当成知识的地方。"""

    problems = []
    steps = {step.ref: step for step in facts.steps}
    questions = _words("\n".join(facts.open_questions))
    given = given_ids(facts)
    case_words = _case_words(facts)
    for index, gap in enumerate(advice.gaps, start=1):
        name = f"第 {index} 条 gap"
        step = steps.get(gap.step)
        if step is None:
            problems.append(f"{name} 的 step 不存在：{gap.step}")
        elif _words(gap.quote) not in _words(step_words(step)) and _words(gap.quote) not in questions:
            problems.append(f"{name} 的 quote 在 {gap.step} 的原文里找不到，必须逐字复制一句，不能拼接或省略")
        if (gap.problem == "missing") == bool(gap.existing):
            problems.append(f"{name} 的 existing 只在 weak、not_delivered 时填，而且必须填")
        for item in gap.existing:
            if item not in catalog and item not in given:
                problems.append(f"{name} 的 existing 引用了不存在的知识 {item}")
        general = "\n".join([gap.title, gap.when, *gap.contents])
        leaked = sorted({word for word in case_words if word in general} | set(_ADDRESS.findall(general)))
        if leaked:
            problems.append(f"{name} 写进了本案的内容（{'、'.join(leaked)}）。知识要对其他案件也有用，请改成通用说法")
    if sorted(item.knowledge_id for item in advice.used) != sorted(given):
        problems.append(f"used 必须正好包含给过的知识，每条一次：{'、'.join(given) or '没有给过，填空数组'}")
    return problems


def _plain(text: str, facts: TrajectoryFacts) -> str:
    """模型偶尔把步骤、记录编号写进正文，换成看得懂的说法。"""

    steps = {step.ref: step.title.split("：")[0] for step in facts.steps}
    records = {record.ref: f"“{record.text}”" for record in facts.records}
    return re.sub(r"\[?\b([SR]\d+)\b\]?", lambda match: steps.get(match[1]) or records.get(match[1]) or match[0], text)


def advise(facts: TrajectoryFacts, model: Any, context: AnalystContext, *, catalog: dict[str, dict[str, str]],
           ) -> tuple[KnowledgeAdvice, dict[str, int]]:
    if not facts.steps:
        raise ReviewRejected("这次调查没有留下可以看的步骤")

    def accept(text: str) -> tuple[KnowledgeAdvice, list[str]]:
        advice = parse_json(text, KnowledgeAdvice)
        advice.summary = _plain(advice.summary, facts)
        advice.not_knowledge = [_plain(item, facts) for item in advice.not_knowledge]
        for gap in advice.gaps:
            gap.harm = _plain(gap.harm, facts)
        for item in advice.used:
            item.note = _plain(item.note, facts)
        return advice, check_advice(advice, facts, catalog)

    return ask(model, SYSTEM_PROMPT, render_request(facts, context, catalog), accept)


def match_gaps(gaps: list[KnowledgeGap], topics: dict[str, KnowledgeTopic], model: Any) -> list[GapMatch]:
    """新缺口与已有的是不是同一件事。单独问一次，比夹在分析里判断得准。"""

    if not gaps or not topics:
        return [GapMatch(gap=index) for index, _ in enumerate(gaps, start=1)]

    def brief(title: str, kind: str, contents: list[str]) -> str:
        return f"{title}（{KINDS[kind].split('：')[0]}）；提纲：{'；'.join(contents)}"

    lines = ["## 已有的缺口", *(f"- {key} {brief(item.title, item.kind, item.contents)}" for key, item in topics.items()),
             "\n## 新缺口", *(f"{index}. {brief(gap.title, gap.kind, gap.contents)}；这次的问题：{gap.harm}"
                            for index, gap in enumerate(gaps, start=1))]

    def accept(text: str) -> tuple[list[GapMatch], list[str]]:
        matches = parse_json(text, GapMatches).matches
        problems = [f"没有编号 {item.same_as}" for item in matches if item.same_as and item.same_as not in topics]
        problems += [f"第 {item.gap} 条填了 same_as，title 要写 4 到 60 个字" for item in matches
                     if item.same_as and not 4 <= len(item.title) <= 60]
        if [item.gap for item in matches] != list(range(1, len(gaps) + 1)):
            problems.append(f"matches 必须按顺序包含 1 到 {len(gaps)}")
        return matches, problems

    return ask(model, MATCH_PROMPT, "\n".join(lines), accept)[0]


def merge_gap(gap: KnowledgeGap, match: GapMatch, topics: dict[str, KnowledgeTopic]) -> str:
    """并入已有缺口或新建一个，返回缺口编号。原来的提纲保留，只补充新问题。"""

    topic = topics.get(match.same_as or "")
    if topic is None:
        number = max((int(key[1:]) for key in topics), default=0) + 1
        topic = KnowledgeTopic(topic_id=f"K{number}", title=gap.title, kind=gap.kind, problem=gap.problem,
                               contents=gap.contents, when=gap.when, source=gap.source)
        topics[topic.topic_id] = topic
    else:
        topic.title = match.title
        topic.contents = list(dict.fromkeys([*topic.contents, *match.added]))[:MAX_CONTENTS]
    topic.existing = list(dict.fromkeys([*topic.existing, *gap.existing]))
    return topic.topic_id
