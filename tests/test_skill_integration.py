from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from threat_agent.bootstrap.middleware_bindings import BriefToolResultReducer
from threat_agent.bootstrap.settings import PROJECT_ROOT
from threat_agent.bootstrap.skill_tools import (
    build_skill_tools,
    build_skills_overview,
    discover_skills,
    format_skills_catalog_prompt,
)
from threat_agent.bootstrap.evalset_tasks import _PAPER_SYSTEM
from threat_agent.judgment.application.report_review import VERDICT_STANDARD
from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api.routes import create_app


def test_discover_repo_linux_unknown_file_skill():
    skills = discover_skills(PROJECT_ROOT / "investigation_skills")
    names = [s.name for s in skills]
    assert "linux-unknown-file" in names
    entry = next(s for s in skills if s.name == "linux-unknown-file")
    assert "query_process_activities" in entry.body
    assert "ScopeRequest" not in entry.body
    prompt = format_skills_catalog_prompt(skills)
    assert "linux-unknown-file" in prompt
    assert "load_skill" in prompt


def test_only_the_shared_standard_decides_the_level():
    """技能只讲怎么查。技能里再写一套定级条件，会和结论标准打架，改标准时还容易漏改。"""

    words = ("确认恶意", "疑似恶意", "倾向良性", "确认良性", "证据不足", "malicious", "suspicious", "benign")
    for skill in discover_skills(PROJECT_ROOT / "investigation_skills"):
        assert not [word for word in words if word in skill.body], f"{skill.name} 里写了定级条件，请改 VERDICT_STANDARD"
    assert VERDICT_STANDARD in _PAPER_SYSTEM


def test_load_skill_tool_emits_event_and_guards_references(tmp_path: Path):
    skill_dir = tmp_path / "demo-skill"
    (skill_dir / "references").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo-skill\ndescription: Demo triage method\nlicense: MIT\n---\n\n# Demo Body\nCheck processes.",
        encoding="utf-8",
    )
    (skill_dir / "references" / "extra.md").write_text("Extra checklist", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("do-not-read", encoding="utf-8")

    emitted: list[tuple[str, str, dict]] = []
    tools, skills = build_skill_tools(
        tmp_path,
        emit=lambda kind, msg, details=None: emitted.append((kind, msg, details or {})),
    )
    assert len(tools) == 1
    assert [s.name for s in skills] == ["demo-skill"]
    tool = tools[0]

    res = tool.invoke({"skill_name": "demo-skill"})
    assert res["skill_name"] == "demo-skill"
    assert "# Demo Body" in res["content"]
    assert res["available_references"] == ["references/extra.md"]
    assert emitted[-1][0] == "skill"
    assert emitted[-1][2]["status"] == "loaded"
    from hashlib import sha256
    # Skill versions include the frontmatter. Only the body is returned as model instructions.
    source = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
    assert emitted[-1][2]["content_sha256"] == sha256(source.encode("utf-8")).hexdigest()
    assert res["content"] == "# Demo Body\nCheck processes."

    ref_res = tool.invoke({"skill_name": "demo-skill", "reference_path": "references/extra.md"})
    assert ref_res["content"] == "Extra checklist"
    assert emitted[-1][2]["content_sha256"] == sha256(ref_res["content"].encode()).hexdigest()

    traversal = tool.invoke({"skill_name": "demo-skill", "reference_path": "../secret.txt"})
    assert traversal["error"] == "reference_not_found"

    missing = tool.invoke({"skill_name": "no-such-skill"})
    assert missing["error"] == "skill_not_found"
    assert missing["available_skills"] == ["demo-skill"]

    # Reducer must leave load_skill payload intact so full instructions reach the model.
    reducer = BriefToolResultReducer()
    assert reducer.reduce("load_skill", res) == res


def test_workbench_skills_api_and_page():
    overview = build_skills_overview(PROJECT_ROOT / "investigation_skills")
    app = create_app(InMemoryCaseReadStore(), skills_overview=overview)
    client = TestClient(app)

    api_res = client.get("/api/skills")
    assert api_res.status_code == 200
    body = api_res.json()
    assert body["count"] >= 1
    assert any(item["name"] == "linux-unknown-file" for item in body["skills"])

    page_res = client.get("/workbench/skills")
    assert page_res.status_code == 200
    assert "linux-unknown-file" in page_res.text
    if body["count"] == 1:
        assert "<article class='card skill-document'>" in page_res.text
    else:
        assert "<article class='card skill-document'>" not in page_res.text
        assert '?skill=linux-unknown-file' in page_res.text
    detail = client.get("/workbench/skills", params={"skill": "linux-unknown-file"})
    assert "<article class='card skill-document'>" in detail.text
    assert "返回技能总览" in detail.text
    assert "load_skill" in detail.text
