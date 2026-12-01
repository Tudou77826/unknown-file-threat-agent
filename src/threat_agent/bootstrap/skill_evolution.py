"""Self-editing infrastructure: isolated Skill drafts, diff/validation, promote/rollback,
and read-only improvement proposals for non-mutable surfaces.

Surface boundaries:
- Tier 1 (directly editable in isolated candidate drafts): ``investigation_skills/``
  markdown manuals (``SKILL.md`` and ``references/*.md|*.txt``).
- Tier 2 (reserved for future read-only analysis scripts under ``<skill>/scripts/``).
- Tier 3/4 (system prompts, tool descriptions, context/reduction policies, data gaps):
  never mutated directly by AI; recorded as human-reviewed proposals under
  ``outputs/evolution/proposals/``.
"""
from __future__ import annotations

from datetime import datetime, timezone
import difflib
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
from typing import Any
from uuid import uuid4

from .skill_tools import _parse_frontmatter, discover_skills

SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
MAX_FILE_CHARS = 32_000
ALLOWED_REF_SUFFIXES = {".md", ".txt"}
PROPOSAL_CATEGORIES = ("system_prompt", "tool_description", "context_policy", "data_gap", "other")
PROPOSAL_STATUSES = ("open", "accepted", "dismissed")


class EvolutionError(ValueError):
    """Raised when an evolution edit, validation, promote, or rollback violates policy."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_skills_tree(skills_dir: Path) -> dict[str, str]:
    """Deterministic map of relative POSIX file path -> SHA256 hex for all files under a skills tree."""
    root = Path(skills_dir)
    if not root.exists():
        return {}
    digests: dict[str, str] = {}
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(root).as_posix()
        digests[rel] = sha256(file_path.read_bytes()).hexdigest()
    return digests


def _tree_digest(file_hashes: dict[str, str]) -> str:
    canonical = json.dumps(sorted(file_hashes.items()), ensure_ascii=False)
    return sha256(canonical.encode("utf-8")).hexdigest()


def _validate_skill_name(skill_name: str) -> str:
    cleaned = skill_name.strip()
    if not SKILL_NAME_RE.match(cleaned):
        raise EvolutionError(
            f"非法技能名 {skill_name!r}：仅允许小写字母、数字、连字符和下划线，且以字母或数字开头。"
        )
    return cleaned


def _validate_reference_rel_path(rel_path: str) -> Path:
    raw = Path(rel_path.strip())
    if not rel_path.strip() or raw.is_absolute() or ".." in raw.parts:
        raise EvolutionError(f"非法参考文档路径 {rel_path!r}：不允许绝对路径或 '..'。")
    parts = raw.parts
    if parts[0] != "references":
        raw = Path("references") / raw
    if len(raw.parts) < 2:
        raise EvolutionError(f"参考文档路径必须位于 references/ 目录下：{rel_path!r}")
    if raw.suffix.lower() not in ALLOWED_REF_SUFFIXES:
        raise EvolutionError(
            f"参考文档仅允许 {sorted(ALLOWED_REF_SUFFIXES)} 后缀，收到：{raw.suffix!r}"
        )
    return raw


def validate_skill_markdown(skill_name: str, content: str) -> list[str]:
    """Return a list of validation errors for a SKILL.md document (empty list = valid)."""
    errors: list[str] = []
    if not isinstance(content, str) or not content.strip():
        return ["SKILL.md 内容不能为空。"]
    if len(content) > MAX_FILE_CHARS:
        errors.append(f"SKILL.md 超过字符上限（{len(content)} > {MAX_FILE_CHARS}）。")
    meta, body = _parse_frontmatter(content)
    if not meta:
        errors.append("SKILL.md 缺少合法的 YAML frontmatter（需以 --- 包裹）。")
    else:
        meta_name = (meta.get("name") or "").strip()
        if not meta_name:
            errors.append("YAML frontmatter 缺少必填字段 name。")
        elif meta_name != skill_name:
            errors.append(f"YAML frontmatter 的 name ({meta_name!r}) 与技能目录名 ({skill_name!r}) 不一致。")
        if not (meta.get("description") or "").strip():
            errors.append("YAML frontmatter 缺少必填字段 description。")
    if not body.strip():
        errors.append("SKILL.md 正文不能为空。")
    return errors


def validate_reference_content(content: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(content, str) or not content.strip():
        return ["参考文档内容不能为空。"]
    if len(content) > MAX_FILE_CHARS:
        errors.append(f"参考文档超过字符上限（{len(content)} > {MAX_FILE_CHARS}）。")
    return errors


def _sync_directory(src: Path, dst: Path) -> None:
    """Replace dst contents with a clean copy of src."""
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def _compute_unified_diff(base_dir: Path, draft_dir: Path) -> tuple[str, list[dict[str, Any]]]:
    base_hashes = _hash_skills_tree(base_dir)
    draft_hashes = _hash_skills_tree(draft_dir)
    all_files = sorted(set(base_hashes) | set(draft_hashes))

    patch_chunks: list[str] = []
    changes: list[dict[str, Any]] = []
    for rel in all_files:
        old_hash = base_hashes.get(rel)
        new_hash = draft_hashes.get(rel)
        if old_hash == new_hash:
            continue
        old_lines = (
            (base_dir / rel).read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            if old_hash is not None
            else []
        )
        new_lines = (
            (draft_dir / rel).read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            if new_hash is not None
            else []
        )
        status = "added" if old_hash is None else ("deleted" if new_hash is None else "modified")
        changes.append({
            "path": rel,
            "change_type": status,
            "before_sha256": old_hash,
            "after_sha256": new_hash,
        })
        diff_lines = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        if diff_lines:
            patch_chunks.append("".join(diff_lines))
    return "\n".join(patch_chunks), changes


class SkillEvolutionStore:
    """Manages isolated Skill candidate drafts, promote/rollback, and Tier 3/4 proposals."""

    def __init__(self, *, live_skills_dir: Path, evolution_root: Path):
        self.live_skills_dir = Path(live_skills_dir).resolve()
        self.evolution_root = Path(evolution_root).resolve()
        self.candidates_dir = self.evolution_root / "candidates"
        self.proposals_dir = self.evolution_root / "proposals"

    # -- candidate paths & manifest helpers ----------------------------------

    def candidate_dir(self, candidate_id: str) -> Path:
        cleaned = _validate_skill_name(candidate_id)
        return self.candidates_dir / cleaned

    def candidate_skills_dir(self, candidate_id: str) -> Path:
        path = self.candidate_dir(candidate_id) / "skills"
        if not path.is_dir():
            raise EvolutionError(f"候选草稿不存在：{candidate_id}")
        return path

    def _manifest_path(self, candidate_id: str) -> Path:
        return self.candidate_dir(candidate_id) / "manifest.json"

    def get_candidate(self, candidate_id: str) -> dict[str, Any]:
        manifest_path = self._manifest_path(candidate_id)
        if not manifest_path.is_file():
            raise EvolutionError(f"候选草稿不存在：{candidate_id}")
        return json.loads(manifest_path.read_text(encoding="utf-8"))

    def _save_manifest(self, candidate_id: str, manifest: dict[str, Any]) -> None:
        manifest["updated_at"] = _now_iso()
        self._manifest_path(candidate_id).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    def _refresh_diff(self, candidate_id: str, manifest: dict[str, Any]) -> str:
        cdir = self.candidate_dir(candidate_id)
        patch, changes = _compute_unified_diff(cdir / "base_skills", cdir / "skills")
        (cdir / "diff.patch").write_text(patch, encoding="utf-8")
        draft_hashes = _hash_skills_tree(cdir / "skills")
        manifest["draft_tree_sha256"] = _tree_digest(draft_hashes)
        manifest["changes"] = changes
        self._save_manifest(candidate_id, manifest)
        return patch

    # -- Tier 1: isolated Skill draft lifecycle ------------------------------

    def create_candidate(
        self,
        *,
        candidate_id: str | None = None,
        parent_id: str | None = None,
        rationale: str = "",
        source_traces: list[str] | None = None,
        author: str = "agent",
    ) -> dict[str, Any]:
        cid = _validate_skill_name(
            candidate_id or f"cand-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid4().hex[:6]}"
        )
        cdir = self.candidate_dir(cid)
        if cdir.exists():
            raise EvolutionError(f"候选草稿已存在：{cid}")

        if parent_id:
            source_dir = self.candidate_skills_dir(parent_id)
        else:
            if not self.live_skills_dir.is_dir():
                raise EvolutionError(f"正式技能目录不存在：{self.live_skills_dir}")
            source_dir = self.live_skills_dir

        cdir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source_dir, cdir / "base_skills")
        shutil.copytree(source_dir, cdir / "skills")

        base_hashes = _hash_skills_tree(cdir / "base_skills")
        base_digest = _tree_digest(base_hashes)
        manifest = {
            "schema_version": 1,
            "candidate_id": cid,
            "parent_id": parent_id,
            "status": "draft",
            "author": author,
            "rationale": rationale,
            "source_traces": list(source_traces or []),
            "editable_surfaces": ["skills_markdown"],
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
            "base_tree_sha256": base_digest,
            "draft_tree_sha256": base_digest,
            "changes": [],
            "eval_runs": [],
            "promotion": None,
            "rollback": None,
            "rejection": None,
        }
        (cdir / "diff.patch").write_text("", encoding="utf-8")
        self._save_manifest(cid, manifest)
        return manifest

    def _require_draft(self, candidate_id: str) -> dict[str, Any]:
        manifest = self.get_candidate(candidate_id)
        if manifest.get("status") != "draft":
            raise EvolutionError(
                f"候选草稿 {candidate_id} 当前状态为 {manifest.get('status')!r}，仅 draft 状态允许编辑。"
            )
        return manifest

    def put_skill(self, candidate_id: str, skill_name: str, content: str) -> dict[str, Any]:
        manifest = self._require_draft(candidate_id)
        name = _validate_skill_name(skill_name)
        errors = validate_skill_markdown(name, content)
        if errors:
            raise EvolutionError("SKILL.md 静态校验失败：" + "；".join(errors))
        skill_dir = self.candidate_skills_dir(candidate_id) / name
        skill_dir.mkdir(parents=True, exist_ok=True)
        (skill_dir / "SKILL.md").write_text(content, encoding="utf-8")
        self._refresh_diff(candidate_id, manifest)
        return manifest

    def put_reference(
        self, candidate_id: str, skill_name: str, rel_path: str, content: str
    ) -> dict[str, Any]:
        manifest = self._require_draft(candidate_id)
        name = _validate_skill_name(skill_name)
        skill_dir = self.candidate_skills_dir(candidate_id) / name
        if not (skill_dir / "SKILL.md").is_file():
            raise EvolutionError(f"技能 {name!r} 在草稿中不存在，请先创建其 SKILL.md。")
        safe_rel = _validate_reference_rel_path(rel_path)
        errors = validate_reference_content(content)
        if errors:
            raise EvolutionError("参考文档静态校验失败：" + "；".join(errors))
        target = (skill_dir / safe_rel).resolve()
        refs_root = (skill_dir / "references").resolve()
        try:
            target.relative_to(refs_root)
        except ValueError as err:
            raise EvolutionError(f"参考文档路径越界：{rel_path!r}") from err
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self._refresh_diff(candidate_id, manifest)
        return manifest

    def delete_skill(self, candidate_id: str, skill_name: str) -> dict[str, Any]:
        manifest = self._require_draft(candidate_id)
        name = _validate_skill_name(skill_name)
        skill_dir = self.candidate_skills_dir(candidate_id) / name
        if not skill_dir.exists():
            raise EvolutionError(f"技能 {name!r} 在草稿 {candidate_id} 中不存在。")
        shutil.rmtree(skill_dir)
        self._refresh_diff(candidate_id, manifest)
        return manifest

    def get_diff(self, candidate_id: str) -> str:
        manifest = self.get_candidate(candidate_id)
        return self._refresh_diff(candidate_id, manifest)

    def validate_candidate(self, candidate_id: str) -> dict[str, Any]:
        manifest = self.get_candidate(candidate_id)
        skills_dir = self.candidate_skills_dir(candidate_id)
        errors: list[str] = []

        for child in sorted(skills_dir.iterdir(), key=lambda p: p.name.lower()):
            if not child.is_dir():
                errors.append(f"技能根目录下出现非目录文件：{child.name}")
                continue
            if not SKILL_NAME_RE.match(child.name):
                errors.append(f"技能目录名不合法：{child.name}")
                continue
            skill_md = child / "SKILL.md"
            if not skill_md.is_file():
                errors.append(f"技能 {child.name} 缺少 SKILL.md。")
                continue
            content = skill_md.read_text(encoding="utf-8")
            for err in validate_skill_markdown(child.name, content):
                errors.append(f"{child.name}: {err}")
            for extra in sorted(child.rglob("*")):
                if not extra.is_file():
                    continue
                rel = extra.relative_to(child).as_posix()
                if rel == "SKILL.md":
                    continue
                if rel.startswith("references/") and extra.suffix.lower() in ALLOWED_REF_SUFFIXES:
                    for err in validate_reference_content(extra.read_text(encoding="utf-8")):
                        errors.append(f"{child.name}/{rel}: {err}")
                else:
                    errors.append(
                        f"{child.name}/{rel}: 第一期仅允许编辑 SKILL.md 与 references/*.md|*.txt。"
                    )

        discovered = discover_skills(skills_dir)
        if not discovered:
            errors.append("草稿目录中没有任何可被 discover_skills 加载的有效技能。")

        return {
            "candidate_id": candidate_id,
            "valid": not errors,
            "errors": errors,
            "skill_count": len(discovered),
            "skills": [item.name for item in discovered],
            "change_count": len(manifest.get("changes") or []),
        }

    def record_eval_run(
        self, candidate_id: str, *, eval_name: str, report_path: str | None = None
    ) -> dict[str, Any]:
        manifest = self.get_candidate(candidate_id)
        manifest.setdefault("eval_runs", []).append({
            "eval_name": eval_name,
            "report_path": report_path,
            "recorded_at": _now_iso(),
        })
        self._save_manifest(candidate_id, manifest)
        return manifest

    def promote_candidate(
        self, candidate_id: str, *, approved_by: str = "human", note: str = ""
    ) -> dict[str, Any]:
        manifest = self._require_draft(candidate_id)
        check = self.validate_candidate(candidate_id)
        if not check["valid"]:
            raise EvolutionError("候选草稿未通过体检，拒绝转正：" + "；".join(check["errors"]))
        self._refresh_diff(candidate_id, manifest)
        if not manifest.get("changes"):
            raise EvolutionError(f"候选草稿 {candidate_id} 相对父版本没有任何改动，无需转正。")

        cdir = self.candidate_dir(candidate_id)
        rollback_dir = cdir / "rollback_snapshot"
        live_before_hashes = _hash_skills_tree(self.live_skills_dir)
        _sync_directory(self.live_skills_dir, rollback_dir)
        _sync_directory(cdir / "skills", self.live_skills_dir)

        manifest["status"] = "promoted"
        manifest["promotion"] = {
            "approved_by": approved_by,
            "note": note,
            "promoted_at": _now_iso(),
            "live_before_sha256": _tree_digest(live_before_hashes),
            "live_after_sha256": _tree_digest(_hash_skills_tree(self.live_skills_dir)),
            "rollback_snapshot": str(rollback_dir),
        }
        self._save_manifest(candidate_id, manifest)
        return manifest

    def rollback_candidate(self, candidate_id: str, *, reason: str = "") -> dict[str, Any]:
        manifest = self.get_candidate(candidate_id)
        if manifest.get("status") != "promoted":
            raise EvolutionError(
                f"候选草稿 {candidate_id} 状态为 {manifest.get('status')!r}，仅已转正（promoted）版本可撤回。"
            )
        rollback_dir = self.candidate_dir(candidate_id) / "rollback_snapshot"
        if not rollback_dir.is_dir():
            raise EvolutionError(f"缺少回滚快照目录：{rollback_dir}")

        _sync_directory(rollback_dir, self.live_skills_dir)
        manifest["status"] = "rolled_back"
        manifest["rollback"] = {
            "reason": reason,
            "rolled_back_at": _now_iso(),
            "restored_sha256": _tree_digest(_hash_skills_tree(self.live_skills_dir)),
        }
        self._save_manifest(candidate_id, manifest)
        return manifest

    def reject_candidate(self, candidate_id: str, *, reason: str = "") -> dict[str, Any]:
        manifest = self._require_draft(candidate_id)
        manifest["status"] = "rejected"
        manifest["rejection"] = {"reason": reason, "rejected_at": _now_iso()}
        self._save_manifest(candidate_id, manifest)
        return manifest

    def list_candidates(self) -> list[dict[str, Any]]:
        if not self.candidates_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for child in sorted(self.candidates_dir.iterdir(), key=lambda p: p.name, reverse=True):
            manifest_path = child / "manifest.json"
            if manifest_path.is_file():
                items.append(json.loads(manifest_path.read_text(encoding="utf-8")))
        return items

    # -- Tier 3/4: human-reviewed proposals (never auto-applied) -------------

    def create_proposal(
        self,
        *,
        category: str,
        title: str,
        description: str,
        suggested_change: str = "",
        source_traces: list[str] | None = None,
        author: str = "agent",
    ) -> dict[str, Any]:
        if category not in PROPOSAL_CATEGORIES:
            raise EvolutionError(
                f"不支持的建议分类 {category!r}，可选：{PROPOSAL_CATEGORIES}"
            )
        if not title.strip() or not description.strip():
            raise EvolutionError("建议的 title 和 description 不能为空。")
        self.proposals_dir.mkdir(parents=True, exist_ok=True)
        pid = f"prop-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid4().hex[:6]}"
        record = {
            "schema_version": 1,
            "proposal_id": pid,
            "category": category,
            "title": title.strip(),
            "description": description.strip(),
            "suggested_change": suggested_change.strip(),
            "source_traces": list(source_traces or []),
            "author": author,
            "status": "open",
            "decision_note": "",
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
        }
        (self.proposals_dir / f"{pid}.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return record

    def list_proposals(self, *, status: str | None = None) -> list[dict[str, Any]]:
        if not self.proposals_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for path in sorted(self.proposals_dir.glob("*.json"), reverse=True):
            data = json.loads(path.read_text(encoding="utf-8"))
            if status and data.get("status") != status:
                continue
            items.append(data)
        return items

    def decide_proposal(
        self, proposal_id: str, *, status: str, decision_note: str = ""
    ) -> dict[str, Any]:
        if status not in PROPOSAL_STATUSES:
            raise EvolutionError(f"不支持的建议状态 {status!r}，可选：{PROPOSAL_STATUSES}")
        path = self.proposals_dir / f"{proposal_id}.json"
        if not path.is_file():
            raise EvolutionError(f"建议单不存在：{proposal_id}")
        record = json.loads(path.read_text(encoding="utf-8"))
        record["status"] = status
        record["decision_note"] = decision_note
        record["updated_at"] = _now_iso()
        path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return record
