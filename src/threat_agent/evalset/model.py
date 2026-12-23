"""题目的读取与检查。题目只写机器上发生了什么，不涉及任何日志格式、工具名或表结构。"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
import yaml

LOCAL_TIME = timezone(timedelta(hours=8))
ANSWERS = {"benign": "正常", "unknown": "证据不足", "suspicious": "可疑", "malicious": "恶意"}

# 事实种类 → (数据类别, 除 at 和主语外允许写的字段)
FACT_KINDS: dict[str, tuple[str, set[str]]] = {
    "run": ("进程", {"id", "by", "as", "euid", "program"}),
    "file": ("文件变动", {"did", "by", "sha", "from"}),
    "content": ("文件内容", {"text"}),
    "attrs": ("文件属性", {"owner", "mode", "modified"}),
    "connect": ("网络", {"by", "times", "every"}),
    "service": ("服务", {"did", "runs"}),
    "login": ("登录", {"from", "how", "result"}),
    "package": ("软件包", {"of", "signed"}),
    "record": ("运维记录", {"says"}),
}
CATEGORIES = tuple(category for category, _ in FACT_KINDS.values())
_CHOICES = {("file", "did"): {"create", "write", "rename", "delete"},
            ("service", "did"): {"define", "enable", "start", "stop"},
            ("login", "result"): {"success", "failure"}}
_REQUIRED = {"file": {"did"}, "content": {"text"}, "service": {"did"}, "record": {"says"},
             "login": {"result"}, "package": {"of"}}
_OFFSET = re.compile(r"([+-]?)(\d+)([smhd])")
_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_PLACEHOLDER = re.compile(r"<<([^<>]+)>>")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Fact(_Strict):
    """一条事实。subject 是主语：命令、路径、地址、服务名、账号、软件包名或记录名。"""

    kind: str
    at: datetime
    subject: str
    detail: dict[str, Any] = Field(default_factory=dict)

    @property
    def category(self) -> str:
        return FACT_KINDS[self.kind][0]


class KeyFact(_Strict):
    """答对这道题要看到的事实。text 是任何数据格式里都会原样出现的片段，满足其一即可。"""

    fact: str = Field(min_length=1)
    text: list[str] = Field(min_length=1)


class Target(_Strict):
    path: str
    type: str
    sha256: str


class PortableCase(_Strict):
    case_id: str
    group: str
    group_title: str
    group_size: int = 1
    title: str
    asks: str
    attack: list[str]
    split: str
    host: str
    alert_at: datetime
    target: Target
    facts: list[Fact]
    answer: list[str] = Field(min_length=1)
    why: str
    trap: str = ""
    key: list[KeyFact] = Field(default_factory=list)
    without: dict[str, list[str]] = Field(default_factory=dict)
    missing: list[str] = Field(default_factory=list, description="这次考试里拿不到的数据类别")

    @field_validator("answer")
    @classmethod
    def _known_answer(cls, value: list[str]) -> list[str]:
        if unknown := set(value) - set(ANSWERS):
            raise ValueError(f"不认识的答案 {sorted(unknown)}，只能用 {sorted(ANSWERS)}")
        return value

    @model_validator(mode="after")
    def _references(self) -> "PortableCase":
        started: dict[str, datetime] = {}
        for fact in self.facts:
            if fact.kind == "run" and (name := fact.detail.get("id")):
                if name in started:
                    raise ValueError(f"{self.case_id}：进程代号 {name} 重复")
                started[name] = fact.at
        for fact in self.facts:
            parent = fact.detail.get("by")
            if parent is not None and (parent not in started or started[parent] > fact.at):
                raise ValueError(f"{self.case_id}：“{fact.subject}”写的 by: {parent} 不存在或启动得更晚")
        return self

    def lacking(self, categories: list[str]) -> "PortableCase":
        """去掉拿不到的数据类别，并换成缺了它之后的正确答案。"""

        if unknown := set(categories) - set(CATEGORIES):
            raise ValueError(f"不认识的数据类别 {sorted(unknown)}，只能用 {'、'.join(CATEGORIES)}")
        answer = self.answer
        for category in categories:
            answer = self.without.get(category, answer)
        facts = [fact for fact in self.facts if fact.category not in categories]
        known = {fact.detail["id"] for fact in facts if fact.kind == "run" and fact.detail.get("id")}
        facts = [fact if fact.detail.get("by") in known or "by" not in fact.detail else fact.model_copy(
            update={"detail": {k: v for k, v in fact.detail.items() if k != "by"}}) for fact in facts]
        visible = "\n".join(fact_text(fact) for fact in facts)
        return self.model_copy(update={
            "facts": facts, "answer": answer, "missing": list(categories),
            "key": [item for item in self.key if any(text in visible for text in item.text)],
        })


def fact_text(fact: Fact) -> str:
    return "\n".join([fact.subject, *(str(value) for value in fact.detail.values())])


@dataclass
class _Context:
    group: str
    clock: datetime
    values: dict[str, str] = field(default_factory=dict)

    def sha(self, label: str) -> str:
        return hashlib.sha256(f"{self.group}/{label}".encode()).hexdigest()

    def fill(self, value: Any) -> Any:
        if not isinstance(value, str):
            return value

        def one(match: re.Match[str]) -> str:
            name = match.group(1)
            if name.startswith("sha:"):
                return self.sha(name[4:])
            if name not in self.values:
                raise ValueError(f"{self.group}：<<{name}>> 没有给值")
            return str(self.values[name])

        return _PLACEHOLDER.sub(one, value)

    def time(self, value: str) -> datetime:
        match = _OFFSET.fullmatch(str(value))
        if match is None:
            raise ValueError(f"{self.group}：时间 {value!r} 要写成 30s、5m、2h、-1d 这样")
        seconds = int(match.group(2)) * _SECONDS[match.group(3)]
        return self.clock + timedelta(seconds=-seconds if match.group(1) == "-" else seconds)

    def fact(self, raw: dict[str, Any]) -> Fact:
        raw = dict(raw)
        moment = self.time(raw.pop("at"))
        kinds = [key for key in raw if key in FACT_KINDS]
        if len(kinds) != 1:
            raise ValueError(f"{self.group}：每条事实只能是一种，这条写了 {kinds or list(raw)}")
        kind = kinds[0]
        subject = str(self.fill(raw.pop(kind)))
        if extra := set(raw) - FACT_KINDS[kind][1]:
            raise ValueError(f"{self.group}：{kind} 不能写 {sorted(extra)}")
        if lost := _REQUIRED.get(kind, set()) - set(raw):
            raise ValueError(f"{self.group}：{kind} 缺少 {sorted(lost)}")
        for name, value in raw.items():
            allowed = _CHOICES.get((kind, name))
            if allowed and value not in allowed:
                raise ValueError(f"{self.group}：{kind} 的 {name} 只能是 {sorted(allowed)}")
        detail = {name: self.fill(value) for name, value in raw.items()}
        if "sha" in detail:
            detail["sha"] = self.sha(str(detail["sha"]))
        return Fact(kind=kind, at=moment, subject=subject, detail=detail)


def _answers(value: Any) -> list[str]:
    return [value] if isinstance(value, str) else list(value)


_GROUP_KEYS = {"title", "asks", "attack", "split", "host", "clock", "target", "common", "cases"}
_CASE_KEYS = {"title", "answer", "why", "trap", "key", "facts", "with", "without", "target", "attack"}


def load_group(path: Path, background: list[dict[str, Any]] | None = None) -> list[PortableCase]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    group = path.stem
    if extra := set(raw) - _GROUP_KEYS:
        raise ValueError(f"{group}：不认识的字段 {sorted(extra)}")
    clock = datetime.strptime(raw["clock"], "%Y-%m-%d %H:%M").replace(tzinfo=LOCAL_TIME)
    cases = []
    for letter, item in raw["cases"].items():
        if extra := set(item) - _CASE_KEYS:
            raise ValueError(f"{group}-{letter}：不认识的字段 {sorted(extra)}")
        context = _Context(group, clock, item.get("with") or {})
        target = {"sha": "target", **raw["target"], **(item.get("target") or {})}
        facts = [context.fact(fact) for fact in
                 [*(background or []), *(raw.get("common") or []), *(item.get("facts") or [])]]
        facts.sort(key=lambda fact: fact.at)
        own = [context.fact(fact) for fact in [*(raw.get("common") or []), *(item.get("facts") or [])]]
        cases.append(PortableCase(
            case_id=f"{group}-{letter}", group=group, group_title=raw["title"], group_size=len(raw["cases"]), title=item["title"],
            asks=raw["asks"], attack=item.get("attack", raw["attack"]), split=raw["split"], host=raw["host"],
            alert_at=max([fact.at for fact in own] or [clock]) + timedelta(minutes=2),
            target=Target(path=target["path"], type=target["type"], sha256=context.sha(target["sha"])),
            facts=facts, answer=_answers(item["answer"]), why=item["why"], trap=item.get("trap", ""),
            key=[KeyFact(fact=entry["fact"], text=[str(context.fill(text)) for text in _answers(entry["text"])])
                 for entry in item.get("key") or []],
            without={name: _answers(value) for name, value in (item.get("without") or {}).items()},
        ))
    return cases


def load_evalset(root: Path, *, split: str = "all") -> list[PortableCase]:
    """读取整套题。split：dev 平时调试用，holdout 只在验收时用，all 全部。"""

    if split not in {"dev", "holdout", "all"}:
        raise ValueError("split 只能是 dev、holdout 或 all")
    background = yaml.safe_load((root / "background.yaml").read_text(encoding="utf-8"))["facts"]
    cases = [case for path in sorted((root / "groups").glob("*.yaml")) for case in load_group(path, background)]
    return [case for case in cases if split in {"all", case.split}]
