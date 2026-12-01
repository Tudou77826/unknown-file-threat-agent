from __future__ import annotations

import json
from pathlib import Path

import pytest

from threat_agent.bootstrap.evolution_cli import main as evolution_cli_main
from threat_agent.bootstrap.skill_evolution import EvolutionError, SkillEvolutionStore


def _seed_live_skills(tmp_path: Path) -> Path:
    live = tmp_path / "investigation_skills"
    skill_dir = live / "linux-unknown-file"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: linux-unknown-file\ndescription: 基础调查手册\n---\n\n# 初始步骤\n\n1. 查进程。\n",
        encoding="utf-8",
    )
    return live


def test_draft_edit_diff_promote_and_rollback_preserve_live_integrity(tmp_path: Path):
    live = _seed_live_skills(tmp_path)
    store = SkillEvolutionStore(live_skills_dir=live, evolution_root=tmp_path / "evolution")
    original_text = (live / "linux-unknown-file" / "SKILL.md").read_text(encoding="utf-8")

    # 1. Create isolated draft
    manifest = store.create_candidate(
        candidate_id="cand-001",
        rationale="补充进程父子链核查",
        source_traces=["run-123"],
    )
    assert manifest["status"] == "draft"
    assert manifest["source_traces"] == ["run-123"]

    # 2. Edit draft — live directory remains untouched
    updated_text = (
        "---\nname: linux-unknown-file\ndescription: 基础调查手册（增强进程链）\n---\n\n"
        "# 初始步骤\n\n1. 查进程与父子链。\n"
    )
    store.put_skill("cand-001", "linux-unknown-file", updated_text)
    store.put_reference("cand-001", "linux-unknown-file", "checklist.md", "# 核查清单\n- 检查父进程\n")

    assert (live / "linux-unknown-file" / "SKILL.md").read_text(encoding="utf-8") == original_text
    assert not (live / "linux-unknown-file" / "references").exists()

    patch = store.get_diff("cand-001")
    assert "查进程与父子链" in patch
    assert "references/checklist.md" in patch

    check = store.validate_candidate("cand-001")
    assert check["valid"] is True and check["skill_count"] == 1

    # 3. Promote — backs up live skills and applies draft
    promoted = store.promote_candidate("cand-001", approved_by="alice", note="盲测通过")
    assert promoted["status"] == "promoted"
    assert promoted["promotion"]["approved_by"] == "alice"
    assert (live / "linux-unknown-file" / "SKILL.md").read_text(encoding="utf-8") == updated_text
    assert (live / "linux-unknown-file" / "references" / "checklist.md").is_file()

    # 4. Rollback — restores exact pre-promotion live state
    rolled = store.rollback_candidate("cand-001", reason="线上复核发现副作用")
    assert rolled["status"] == "rolled_back"
    assert (live / "linux-unknown-file" / "SKILL.md").read_text(encoding="utf-8") == original_text
    assert not (live / "linux-unknown-file" / "references").exists()


def test_static_gates_reject_unsafe_paths_and_malformed_skills(tmp_path: Path):
    live = _seed_live_skills(tmp_path)
    store = SkillEvolutionStore(live_skills_dir=live, evolution_root=tmp_path / "evolution")
    store.create_candidate(candidate_id="cand-bad")

    # Path traversal in skill name
    with pytest.raises(EvolutionError):
        store.put_skill("cand-bad", "../escape", "---\nname: x\ndescription: d\n---\nbody")

    # Missing frontmatter
    with pytest.raises(EvolutionError):
        store.put_skill("cand-bad", "linux-unknown-file", "# No frontmatter\nbody")

    # Frontmatter name mismatch
    with pytest.raises(EvolutionError):
        store.put_skill("cand-bad", "linux-unknown-file", "---\nname: other\ndescription: d\n---\nbody")

    # Disallowed script suffix in references (Tier 2 not yet opened)
    with pytest.raises(EvolutionError):
        store.put_reference("cand-bad", "linux-unknown-file", "evil.py", "print(1)")

    # Path traversal in reference path
    with pytest.raises(EvolutionError):
        store.put_reference("cand-bad", "linux-unknown-file", "../outside.md", "hi")

    # Empty-diff promote must be rejected
    with pytest.raises(EvolutionError):
        store.promote_candidate("cand-bad")


def test_proposals_and_evolution_cli_end_to_end(tmp_path: Path, capsys):
    live = _seed_live_skills(tmp_path)
    evo_root = tmp_path / "evolution"
    common = ["--live-skills-dir", str(live), "--evolution-root", str(evo_root)]

    # Tier 3/4 proposal flow (AI suggests, human decides)
    assert evolution_cli_main([
        *common, "propose",
        "--category", "context_policy",
        "--title", "裁剪器保留父进程字段",
        "--desc", "在 bb7 案例中 ReducerMiddleware 裁掉了 parent_cmdline",
        "--suggested-change", "在 tool_observation.py 摘要白名单加入 parent_cmdline",
        "--trace", "bb7-vendor-agent#1",
    ]) == 0
    created_prop = json.loads(capsys.readouterr().out)
    pid = created_prop["proposal_id"]
    assert created_prop["status"] == "open"
    assert created_prop["category"] == "context_policy"

    assert evolution_cli_main([*common, "proposals", "--status", "open"]) == 0
    listed = json.loads(capsys.readouterr().out)["proposals"]
    assert len(listed) == 1 and listed[0]["proposal_id"] == pid

    assert evolution_cli_main([
        *common, "decide-proposal", pid, "--status", "accepted", "--note", "下个迭代由我修改"
    ]) == 0
    decided = json.loads(capsys.readouterr().out)
    assert decided["status"] == "accepted"

    # Tier 1 CLI draft + diff + validate + reject
    draft_file = tmp_path / "draft_skill.md"
    draft_file.write_text(
        "---\nname: linux-unknown-file\ndescription: 新版手册\n---\n\n# 步骤\n\n1. 先核查执行。\n",
        encoding="utf-8",
    )
    assert evolution_cli_main([*common, "create", "--id", "cand-cli", "--rationale", "测试"]) == 0
    capsys.readouterr()
    assert evolution_cli_main([*common, "put-skill", "cand-cli", "linux-unknown-file", "--file", str(draft_file)]) == 0
    capsys.readouterr()
    assert evolution_cli_main([*common, "validate", "cand-cli"]) == 0
    val_out = json.loads(capsys.readouterr().out)
    assert val_out["valid"] is True
    assert evolution_cli_main([*common, "diff", "cand-cli"]) == 0
    assert "先核查执行" in capsys.readouterr().out
    assert evolution_cli_main([*common, "reject", "cand-cli", "--reason", "仅冒烟测试"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "rejected"
