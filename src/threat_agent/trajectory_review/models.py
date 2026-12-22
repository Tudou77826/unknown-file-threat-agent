"""调查梳理的数据结构。事实部分由程序计算，梳理部分由模型填写后经程序核对。"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from ..shared import StrictModel


class RecordFact(StrictModel):
    """数据库里的一条记录，以及它在这次调查中的下落。"""

    ref: str
    activity_id: str
    at: str
    activity_type: str
    source: str
    text: str
    data: dict = Field(default_factory=dict)
    # returned=查询返回过；filtered=同类查询做过但被条件挡掉；not_queried=这类数据
    # 从未查询；withheld=系统规则规定不提供给模型的外部评价类记录
    state: Literal["returned", "filtered", "not_queried", "withheld"]
    first_step: str | None = None
    # 与告警文件或已查到的记录有共同进程/文件
    related: bool = False


class CallFact(StrictModel):
    event: int
    tool: str
    title: str
    # 实际生效的查询条件，已换成可读文字
    conditions: list[str] = Field(default_factory=list)
    returned_count: int | None = None
    returned: list[str] = Field(default_factory=list)
    # 搜索类工具返回的是实体而不是记录
    entities: list[str] = Field(default_factory=list)
    missed: list[str] = Field(default_factory=list)
    # 其中已经查回来、但排在后面没给模型看的
    hidden: list[str] = Field(default_factory=list)
    # 能确认挡掉记录的条件
    blocked_by: list[str] = Field(default_factory=list)
    # 与之前某次查询条件相同，写那一步的编号
    repeats: str | None = None
    error: str = ""


class ReviewFinding(StrictModel):
    claim: str
    reason: str
    # 被指出的话最早出现在第几版报告；None 表示没有找到
    first_version: int | None = None


class StepFact(StrictModel):
    ref: str
    kind: Literal["query", "report", "check", "publish"]
    title: str
    events: list[int] = Field(default_factory=list)
    seconds: float | None = None
    thoughts: list[str] = Field(default_factory=list)
    calls: list[CallFact] = Field(default_factory=list)
    # 报告步骤
    version: int | None = None
    verdict: str = ""
    summary: str = ""
    statements: list[str] = Field(default_factory=list)
    # 审核步骤
    passed: bool | None = None
    findings: list[ReviewFinding] = Field(default_factory=list)
    note: str = ""


class SharedIdentity(StrictModel):
    """不同来源的记录写着同一个原始标识，说明它们确实指向同一个东西。"""

    label: str
    refs: list[str]


class PeerRun(StrictModel):
    """同一案件的另一次调查，用来对照。"""

    name: str
    verdict: str
    correct: bool | None = None
    recorded_at: str = ""
    # 对方查到、这次没查到的记录
    extra: list[str] = Field(default_factory=list)


class KnowledgeGiven(StrictModel):
    knowledge_id: str
    title: str
    category: str = ""


class KnowledgeUse(StrictModel):
    """一次知识检索：什么时候、为了什么、拿到哪几条。"""

    # 调查途中查的写所在步骤；写报告前自动给的为 None
    step: str | None = None
    query: str = ""
    items: list[KnowledgeGiven] = Field(default_factory=list)


class TrajectoryFacts(StrictModel):
    run_name: str
    case_name: str
    scenario: str = ""
    target_path: str = ""
    recorded_at: str = ""
    verdict: str = ""
    publication: str = ""
    expected: str = ""
    expected_basis: str = ""
    correct: bool | None = None
    steps: list[StepFact] = Field(default_factory=list)
    records: list[RecordFact] = Field(default_factory=list)
    peers: list[PeerRun] = Field(default_factory=list)
    shared: list[SharedIdentity] = Field(default_factory=list)
    knowledge: list[KnowledgeUse] = Field(default_factory=list)
    # 最后一版报告自己承认没弄清的事
    open_questions: list[str] = Field(default_factory=list)
    # 没有可对照的数据库时为 False，页面不得显示“漏了什么”
    database_available: bool = True
    thoughts_recorded: bool = True
    notes: list[str] = Field(default_factory=list)

    def record(self, ref: str) -> RecordFact | None:
        return next((item for item in self.records if item.ref == ref), None)


Aspect = Literal["direction", "coverage", "tool_call", "data", "reading", "report", "check"]
ASPECTS: dict[str, str] = {
    "direction": "调查方向对不对",
    "coverage": "有没有该查没查的",
    "tool_call": "工具用得对不对",
    "data": "数据库里有没有这些数据",
    "reading": "查到的内容理解对了吗",
    "report": "报告写得准不准",
    "check": "报告审核合不合理",
}


class StepReview(StrictModel):
    step: str
    status: Literal["ok", "origin", "missed_chance", "affected", "problem"]
    wanted: str = ""
    did: str = ""
    got: str = ""
    missed: str = ""
    missed_records: list[str] = Field(default_factory=list)
    misread: str = ""
    # misread 对应的模型原话，必须能在该步骤记录中逐字找到
    quote: str = ""


class AspectReview(StrictModel):
    aspect: Aspect
    status: Literal["ok", "problem", "unknown"]
    answer: str
    refs: list[str] = Field(default_factory=list)


class FixReview(StrictModel):
    where: Literal["tool", "skill", "knowledge", "data", "report", "check", "case"]
    change: str
    why: str
    verify: str
    refs: list[str] = Field(default_factory=list)


class Review(StrictModel):
    headline: str
    origin_step: str | None = None
    # 从走偏处到最终结果的前因后果，一条一句
    story: list[str] = Field(min_length=1, max_length=6)
    steps: list[StepReview]
    aspects: list[AspectReview]
    fixes: list[FixReview] = Field(default_factory=list)
    uncertain: list[str] = Field(default_factory=list)
