"""从 corpora/knowledge 读自己写的知识：一类一个 YAML 文件，加一条就是在文件里加一段。

写法见 corpora/knowledge/README.md。写错了启动就报错，并指出是哪个文件的哪一条。
"""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any, get_args

from pydantic import Field, ValidationError
import yaml

from ...contracts import KnowledgeSourceCategory
from ...shared import StrictModel
from ..ports.supplier_retrieval import (
    SupplierItem, SupplierRetrievalPort, SupplierRetrievalRequest, SupplierSourceOutcome, SupplierSourceQuery,
)
from .attack_corpus import _THRESHOLD_MEDIUM, _relevance, _tokens, _weighted_overlap

DEFAULT_KNOWLEDGE_DIR = Path(__file__).resolve().parents[4] / "corpora" / "knowledge"
CATEGORIES = tuple(name for name in get_args(KnowledgeSourceCategory) if name != "attack_technique")


class KnowledgeEntry(StrictModel):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    title: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    keywords: list[str] = Field(min_length=1)
    content: str = Field(min_length=1, max_length=1600)
    updated: str = Field(min_length=1)
    source: str = ""


def load_knowledge(directory: Path = DEFAULT_KNOWLEDGE_DIR) -> dict[str, list[KnowledgeEntry]]:
    if unknown := sorted({path.stem for path in directory.glob("*.y*ml")} - set(CATEGORIES)):
        raise ValueError(f"{directory} 里有认不出的文件：{'、'.join(unknown)}。文件名只能是 {'、'.join(CATEGORIES)}")
    found: dict[str, list[KnowledgeEntry]] = {}
    seen: set[str] = set()
    for category in CATEGORIES:
        path = directory / f"{category}.yaml"
        rows = (yaml.safe_load(path.read_text(encoding="utf-8")) or []) if path.is_file() else []
        if not isinstance(rows, list):
            raise ValueError(f"{path.name} 要写成一条一条的列表，每条以 “- id:” 开头")
        found[category] = []
        for number, row in enumerate(rows, start=1):
            try:
                entry = KnowledgeEntry.model_validate(row)
            except ValidationError as error:
                first = error.errors()[0]
                where = ".".join(map(str, first["loc"]))
                raise ValueError(f"{path.name} 第 {number} 条的 {where} 不对：{first['msg']}") from None
            if entry.id in seen:
                raise ValueError(f"{path.name} 第 {number} 条的编号 {entry.id} 已经用过了")
            seen.add(entry.id)
            found[category].append(entry)
    return found


class LocalKnowledgeSupplier(SupplierRetrievalPort):
    supplier_id = "local-knowledge"

    def __init__(self, directory: Path = DEFAULT_KNOWLEDGE_DIR):
        self.entries = load_knowledge(directory)

    def retrieve_sources(self, request: SupplierRetrievalRequest) -> list[SupplierSourceOutcome]:
        return [self._retrieve(query) for query in request.sources]

    def _retrieve(self, query: SupplierSourceQuery) -> SupplierSourceOutcome:
        wanted = _tokens(query.query_text)
        scored = []
        for entry in self.entries.get(query.source_category, []):
            words = _tokens(" ".join([entry.title, entry.summary, *entry.keywords]))
            overlap, _ = _weighted_overlap(words, wanted)
            score = overlap / max(1.0, math.sqrt(len(words)))
            if score >= _THRESHOLD_MEDIUM:  # 和 ATT&CK 一样宁缺毋滥，不拿不相干的凑数
                scored.append((score, entry))
        scored.sort(key=lambda item: (-item[0], item[1].id))
        items = [SupplierItem(
            knowledge_id=entry.id, version=entry.updated, chunk_id="c1", title=entry.title, summary=entry.summary,
            content=entry.content, source_uri=entry.source or f"corpora/knowledge/{query.source_category}.yaml",
            relevance=_relevance(score),
        ) for score, entry in scored[:int(query.options.get("top_k", 3))]]
        return SupplierSourceOutcome(
            source_category=query.source_category, status="available" if items else "empty", items=items,
            diagnostics={"supplier_id": self.supplier_id},
        )

    def catalog(self) -> dict[str, Any]:
        return {"supplier_id": self.supplier_id, "categories": [
            {"category": category, "items": [
                {"knowledge_id": entry.id, "version": entry.updated, "title": entry.title, "summary": entry.summary,
                 "restricted_to_tenant": None} for entry in entries]}
            for category, entries in self.entries.items()]}
