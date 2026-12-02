"""Agent Skills discovery and progressive-disclosure ``load_skill`` tool.

Follows the standard Agent Skills layout (``<skills_dir>/<name>/SKILL.md`` with
YAML frontmatter + Markdown body, plus optional ``references/`` files):

- At agent startup, only a lightweight catalog (``name`` + ``description``) is
  injected into the system prompt;
- During investigation, the model invokes ``load_skill`` on demand to pull the
  full methodology into context, emitting an observable ``skill`` event;
- Skills provide investigation methodology only — they never bypass boundary,
  budget, or report-grounding gates and never serve as case evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable

from langchain_core.tools import StructuredTool
from pydantic import Field

from ..shared import StrictModel

LOAD_SKILL_TOOL = "load_skill"

LOAD_SKILL_DESCRIPTION = (
    "按需加载指定调查技能（SKILL.md）的完整方法论与核查清单，或读取该技能目录下的参考文档。"
    "技能只提供调查步骤与反证核查思路，不产生案件事实，也不能作为报告证据引用。"
)


@dataclass(frozen=True)
class SkillEntry:
    name: str
    description: str
    body: str
    raw_content: str
    skill_dir: Path
    relative_path: str
    license: str = ""
    references: tuple[str, ...] = field(default_factory=tuple)

    @property
    def char_count(self) -> int:
        return len(self.body)


class LoadSkillInput(StrictModel):
    skill_name: str = Field(
        min_length=1,
        description="要加载的调查技能名称（来自可用技能目录中的 name）",
    )
    reference_path: str | None = Field(
        default=None,
        description="可选：读取该技能 references/ 目录下的参考文档相对路径（如 references/checklist.md）",
    )


def _parse_frontmatter(raw: str) -> tuple[dict[str, str], str]:
    """Parse minimal ``---`` YAML frontmatter without external YAML dependency."""

    text = raw.lstrip("\ufeff")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text.strip()
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, text.strip()
    meta: dict[str, str] = {}
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        val = value.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        meta[key.strip().lower()] = val
    body = "\n".join(lines[end_idx + 1 :]).strip()
    return meta, body


def discover_skills(skills_dir: Path) -> list[SkillEntry]:
    """Scan ``<skills_dir>/*/SKILL.md`` and return valid skill entries."""

    root = Path(skills_dir)
    if not root.exists() or not root.is_dir():
        return []
    entries: list[SkillEntry] = []
    for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if not child.is_dir():
            continue
        skill_file = child / "SKILL.md"
        if not skill_file.is_file():
            continue
        try:
            raw = skill_file.read_text(encoding="utf-8")
        except OSError:
            continue
        meta, body = _parse_frontmatter(raw)
        name = meta.get("name") or child.name
        description = meta.get("description") or f"{name} 调查技能"
        refs_dir = child / "references"
        refs: list[str] = []
        if refs_dir.is_dir():
            for ref_file in sorted(refs_dir.rglob("*")):
                if ref_file.is_file() and ref_file.suffix.lower() in {".md", ".txt"}:
                    refs.append(ref_file.relative_to(child).as_posix())
        entries.append(
            SkillEntry(
                name=name,
                description=description,
                body=body,
                raw_content=raw,
                skill_dir=child.resolve(),
                relative_path=f"{child.name}/SKILL.md",
                license=meta.get("license", ""),
                references=tuple(refs),
            )
        )
    return entries


def format_skills_catalog_prompt(skills: list[SkillEntry]) -> str:
    """Build the lightweight skill catalog section injected into system_prompt."""

    if not skills:
        return ""
    lines = [
        "可用调查技能（按需加载）：以下技能提供场景化的调查步骤与反证核查清单。",
        "遇到匹配的场景时，先调用 load_skill(skill_name=...) 读取完整指导；技能不是案件证据，不得作为报告事实引用。",
    ]
    for item in skills:
        ref_note = f"（含 {len(item.references)} 份参考文档）" if item.references else ""
        lines.append(f"- `{item.name}`：{item.description}{ref_note}")
    return "\n".join(lines)


def _safe_reference_file(entry: SkillEntry, reference_path: str) -> Path | None:
    rel = Path(reference_path)
    if rel.is_absolute() or ".." in rel.parts:
        return None
    candidate = (entry.skill_dir / rel).resolve()
    refs_root = (entry.skill_dir / "references").resolve()
    try:
        candidate.relative_to(refs_root)
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


def build_skill_tools(
    skills_dir: Path,
    *,
    emit: Callable[[str, str, dict[str, Any] | None], None] | None = None,
) -> tuple[list[StructuredTool], list[SkillEntry]]:
    """Build the ``load_skill`` tool and return ``(tools, discovered_skills)``."""

    skills = discover_skills(skills_dir)
    if not skills:
        return [], []
    by_name = {item.name: item for item in skills}
    sink = emit or (lambda _kind, _message, _details=None: None)

    def _load(skill_name: str, reference_path: str | None = None) -> dict[str, Any]:
        entry = by_name.get(skill_name.strip())
        if entry is None:
            sink(
                "skill",
                f"技能不存在：{skill_name}",
                {
                    "node": "execute",
                    "tool_name": LOAD_SKILL_TOOL,
                    "skill_name": skill_name,
                    "status": "not_found",
                    "available_skills": sorted(by_name),
                },
            )
            return {
                "error": "skill_not_found",
                "message": f"未找到技能 {skill_name!r}",
                "available_skills": sorted(by_name),
            }

        if reference_path:
            ref_file = _safe_reference_file(entry, reference_path)
            if ref_file is None:
                return {
                    "error": "reference_not_found",
                    "message": f"技能 {entry.name} 下不存在可读取的参考文档 {reference_path!r}",
                    "available_references": list(entry.references),
                }
            content = ref_file.read_text(encoding="utf-8")
            sink(
                "skill",
                f"加载技能参考文档：{entry.name} / {reference_path}",
                {
                    "node": "execute",
                    "tool_name": LOAD_SKILL_TOOL,
                    "skill_name": entry.name,
                    "description": entry.description,
                    "reference_path": reference_path,
                    "status": "loaded",
                    "content_sha256": sha256(content.encode("utf-8")).hexdigest(),
                    "char_count": len(content),
                    "content_preview": content[:800],
                },
            )
            return {
                "skill_name": entry.name,
                "reference_path": reference_path,
                "content": content,
            }

        sink(
            "skill",
            f"加载调查技能：{entry.name}",
            {
                "node": "execute",
                "tool_name": LOAD_SKILL_TOOL,
                "skill_name": entry.name,
                "description": entry.description,
                "relative_path": entry.relative_path,
                "status": "loaded",
                "content_sha256": sha256(entry.raw_content.encode("utf-8")).hexdigest(),
                "char_count": entry.char_count,
                "available_references": list(entry.references),
                "content_preview": entry.body[:800],
            },
        )
        return {
            "skill_name": entry.name,
            "description": entry.description,
            "available_references": list(entry.references),
            "content": entry.body,
        }

    def invalid_arguments(error) -> str:
        return json.dumps(
            {
                "error": "tool_input_rejected",
                "message": "load_skill 参数不符合要求",
                "available_skills": sorted(by_name),
                "detail": str(error)[:300],
            },
            ensure_ascii=False,
        )

    tool = StructuredTool.from_function(
        func=_load,
        name=LOAD_SKILL_TOOL,
        description=LOAD_SKILL_DESCRIPTION,
        args_schema=LoadSkillInput,
        handle_validation_error=invalid_arguments,
    )
    return [tool], skills


def build_skills_overview(skills_dir: Path) -> dict[str, Any]:
    """Read-only overview payload for the workbench ``/workbench/skills`` surface."""

    skills = discover_skills(skills_dir)
    return {
        "skills_dir": str(Path(skills_dir)),
        "count": len(skills),
        "skills": [
            {
                "name": item.name,
                "description": item.description,
                "license": item.license,
                "relative_path": item.relative_path,
                "char_count": item.char_count,
                "references": list(item.references),
                "body": item.body,
            }
            for item in skills
        ],
    }
