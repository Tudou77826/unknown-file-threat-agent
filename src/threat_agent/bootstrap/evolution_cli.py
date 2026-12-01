"""CLI for Skill draft self-editing, human promote/rollback, and Tier 3/4 proposals.

Examples:
    python -m threat_agent.bootstrap.evolution_cli create --rationale "补充进程关联核查" --trace run-1
    python -m threat_agent.bootstrap.evolution_cli put-skill <cand_id> linux-unknown-file --file draft.md
    python -m threat_agent.bootstrap.evolution_cli diff <cand_id>
    python -m threat_agent.bootstrap.evolution_cli validate <cand_id>
    python -m threat_agent.bootstrap.evolution_cli promote <cand_id> --note "盲测通过"
    python -m threat_agent.bootstrap.evolution_cli rollback <cand_id> --reason "发现误报回退"
    python -m threat_agent.bootstrap.evolution_cli propose --category context_policy --title "保留父进程字段" --desc "..."
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .settings import PROJECT_ROOT
from .skill_evolution import (
    PROPOSAL_CATEGORIES,
    PROPOSAL_STATUSES,
    EvolutionError,
    SkillEvolutionStore,
)


def _default_store(args) -> SkillEvolutionStore:
    live = args.live_skills_dir or (PROJECT_ROOT / "investigation_skills")
    root = args.evolution_root or (PROJECT_ROOT / "outputs" / "evolution")
    return SkillEvolutionStore(live_skills_dir=live, evolution_root=root)


def _read_content(text: str | None, file_path: Path | None) -> str:
    if file_path is not None:
        return file_path.read_text(encoding="utf-8")
    if text is not None:
        return text
    return sys.stdin.read()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-skills-dir", type=Path, default=None, help="Override live investigation_skills dir")
    parser.add_argument("--evolution-root", type=Path, default=None, help="Override outputs/evolution root")
    sub = parser.add_subparsers(dest="command", required=True)

    # -- candidate commands --------------------------------------------------
    p_create = sub.add_parser("create", help="Create an isolated Skill draft copied from live or parent")
    p_create.add_argument("--id", dest="candidate_id", default=None)
    p_create.add_argument("--parent", dest="parent_id", default=None)
    p_create.add_argument("--rationale", default="")
    p_create.add_argument("--trace", dest="source_traces", action="append", default=[])
    p_create.add_argument("--author", default="agent")

    p_put = sub.add_parser("put-skill", help="Create or update a SKILL.md inside a draft")
    p_put.add_argument("candidate_id")
    p_put.add_argument("skill_name")
    p_put.add_argument("--file", type=Path, default=None)
    p_put.add_argument("--content", default=None)

    p_ref = sub.add_parser("put-ref", help="Create or update a references/*.md|*.txt file inside a draft")
    p_ref.add_argument("candidate_id")
    p_ref.add_argument("skill_name")
    p_ref.add_argument("rel_path")
    p_ref.add_argument("--file", type=Path, default=None)
    p_ref.add_argument("--content", default=None)

    p_del = sub.add_parser("delete-skill", help="Remove a skill directory from a draft")
    p_del.add_argument("candidate_id")
    p_del.add_argument("skill_name")

    p_diff = sub.add_parser("diff", help="Show unified diff of a draft against its base")
    p_diff.add_argument("candidate_id")

    p_val = sub.add_parser("validate", help="Run static validation on a draft")
    p_val.add_argument("candidate_id")

    sub.add_parser("list", help="List all Skill drafts and their status")

    p_prom = sub.add_parser("promote", help="Human approval: backup live skills and promote draft")
    p_prom.add_argument("candidate_id")
    p_prom.add_argument("--approved-by", default="human")
    p_prom.add_argument("--note", default="")

    p_roll = sub.add_parser("rollback", help="Restore live skills from a promoted candidate's backup snapshot")
    p_roll.add_argument("candidate_id")
    p_roll.add_argument("--reason", default="")

    p_rej = sub.add_parser("reject", help="Mark a draft as rejected")
    p_rej.add_argument("candidate_id")
    p_rej.add_argument("--reason", default="")

    # -- Tier 3/4 proposal commands (human-reviewed, never auto-applied) -----
    p_prop = sub.add_parser("propose", help="Record an AI improvement suggestion for non-mutable surfaces (Tier 3/4)")
    p_prop.add_argument("--category", choices=PROPOSAL_CATEGORIES, required=True)
    p_prop.add_argument("--title", required=True)
    p_prop.add_argument("--desc", required=True)
    p_prop.add_argument("--suggested-change", default="")
    p_prop.add_argument("--trace", dest="source_traces", action="append", default=[])
    p_prop.add_argument("--author", default="agent")

    p_props = sub.add_parser("proposals", help="List Tier 3/4 improvement proposals")
    p_props.add_argument("--status", choices=PROPOSAL_STATUSES, default=None)

    p_dec = sub.add_parser("decide-proposal", help="Human decision on a Tier 3/4 proposal")
    p_dec.add_argument("proposal_id")
    p_dec.add_argument("--status", choices=PROPOSAL_STATUSES, required=True)
    p_dec.add_argument("--note", default="")

    args = parser.parse_args(argv)
    store = _default_store(args)

    try:
        if args.command == "create":
            result = store.create_candidate(
                candidate_id=args.candidate_id,
                parent_id=args.parent_id,
                rationale=args.rationale,
                source_traces=args.source_traces,
                author=args.author,
            )
        elif args.command == "put-skill":
            content = _read_content(args.content, args.file)
            result = store.put_skill(args.candidate_id, args.skill_name, content)
        elif args.command == "put-ref":
            content = _read_content(args.content, args.file)
            result = store.put_reference(args.candidate_id, args.skill_name, args.rel_path, content)
        elif args.command == "delete-skill":
            result = store.delete_skill(args.candidate_id, args.skill_name)
        elif args.command == "diff":
            patch = store.get_diff(args.candidate_id)
            print(patch if patch else "(no changes)")
            return 0
        elif args.command == "validate":
            result = store.validate_candidate(args.candidate_id)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["valid"] else 1
        elif args.command == "list":
            result = {"candidates": store.list_candidates()}
        elif args.command == "promote":
            result = store.promote_candidate(
                args.candidate_id, approved_by=args.approved_by, note=args.note
            )
        elif args.command == "rollback":
            result = store.rollback_candidate(args.candidate_id, reason=args.reason)
        elif args.command == "reject":
            result = store.reject_candidate(args.candidate_id, reason=args.reason)
        elif args.command == "propose":
            result = store.create_proposal(
                category=args.category,
                title=args.title,
                description=args.desc,
                suggested_change=args.suggested_change,
                source_traces=args.source_traces,
                author=args.author,
            )
        elif args.command == "proposals":
            result = {"proposals": store.list_proposals(status=args.status)}
        elif args.command == "decide-proposal":
            result = store.decide_proposal(
                args.proposal_id, status=args.status, decision_note=args.note
            )
        else:
            parser.error(f"Unknown command: {args.command}")
            return 2
    except EvolutionError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
