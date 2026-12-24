"""自己补的知识：写对了就能查到，写错了要说清楚哪里错。"""
from __future__ import annotations

import pytest

from threat_agent.knowledge.adapters.local_files import LocalKnowledgeSupplier, load_knowledge
from threat_agent.knowledge.ports.supplier_retrieval import SupplierRetrievalRequest, SupplierSourceQuery

ENTRY = """- id: exp-1
  title: 备份脚本会成批读数据
  summary: 看有没有传出本机来区分
  keywords: [备份, tar, export]
  content: 核对启动者和包的去向
  updated: "2026-12"
"""


def _ask(supplier, text, category="analyst_judgment_experience"):
    return supplier.retrieve_sources(SupplierRetrievalRequest(
        query_id="q", tenant_id="t", case_id="c", actor_id="a", timeout_seconds=1,
        sources=[SupplierSourceQuery(source_category=category, query_text=text)]))[0]


def test_shipped_files_are_readable():
    assert set(load_knowledge()) == {
        "analyst_judgment_experience", "telemetry_field_manual", "org_sop", "responder_experience"}


def test_an_added_entry_is_found_only_when_relevant(tmp_path):
    (tmp_path / "analyst_judgment_experience.yaml").write_text(ENTRY, encoding="utf-8")
    supplier = LocalKnowledgeSupplier(tmp_path)
    hit = _ask(supplier, "已验证行为: process活动（command_line=tar czf /backup/a.tgz /opt/udm/export）")
    assert hit.status == "available" and hit.items[0].knowledge_id == "exp-1" and hit.items[0].content
    assert _ask(supplier, "authentication活动").status == "empty"
    assert _ask(supplier, "tar export", "org_sop").status == "empty"
    assert supplier.catalog()["categories"][0]["items"][0]["title"] == "备份脚本会成批读数据"


@pytest.mark.parametrize("text, said", [
    (ENTRY.replace("  keywords: [备份, tar, export]\n", ""), "第 1 条的 keywords"),
    (ENTRY.replace("title:", "titel:"), "第 1 条"),
    (ENTRY + ENTRY, "已经用过"),
    ("id: exp-1\n", "列表"),
])
def test_mistakes_name_the_file_and_entry(tmp_path, text, said):
    (tmp_path / "org_sop.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=said) as error:
        LocalKnowledgeSupplier(tmp_path)
    assert "org_sop.yaml" in str(error.value)


def test_a_misnamed_file_is_rejected(tmp_path):
    (tmp_path / "sop.yaml").write_text(ENTRY, encoding="utf-8")
    with pytest.raises(ValueError, match="sop"):
        LocalKnowledgeSupplier(tmp_path)
