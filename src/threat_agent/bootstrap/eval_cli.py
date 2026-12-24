"""F16 步骤 03 — 评测 CLI：跑批 → 回填产物清单 → 离线打分 → 报表。

用法：
    python -m threat_agent.bootstrap.eval_cli --name m1                  # 通用题，上机；考完自动和上次比
    python -m threat_agent.bootstrap.eval_cli --paper --name p1          # 通用题，笔试
    python -m threat_agent.bootstrap.eval_cli --smoke --name try         # 只跑一题
    python -m threat_agent.bootstrap.eval_cli --score-only --name m1     # 不重跑，只重新打分
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..agent_eval.core import Case, RunRecord
from ..agent_eval.rate_limit import RateLimitConfig, RateLimiter
from ..agent_eval.reporter import render_markdown, summarize
from ..agent_eval.runner import Runner, RunnerConfig
from ..agent_eval.scoring import ScoreRunner
from ..bootstrap.eval_compare import compare_with, render_comparison
from ..bootstrap.eval_scorers import default_scorers
from ..bootstrap.eval_tasks import (
    SecAgentEvalTask,
    build_eval_cases,
    build_validation_cases,
)
from ..bootstrap.evalset_tasks import (
    PaperTask, PortableLiveTask, build_portable_cases, portable_scorers, summarize_portable,
)
from ..bootstrap.settings import AppSettings
from ..evalset import render_summary

PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _fill_artifacts(results) -> None:
    """把 artifacts 目录清单回填进 RunRecord（内核只负责执行与落盘）。"""

    for result in results:
        artifacts_dir = Path(result.workdir) / "artifacts"
        if artifacts_dir.exists():
            result.record.artifacts = {
                path.stem: path.name
                for path in sorted(artifacts_dir.iterdir())
                if path.is_file()
            }
        (Path(result.workdir) / "run_record.json").write_text(
            result.record.model_dump_json(), encoding="utf-8"
        )


def _load_cases(output_dir: Path, fresh_cases: list[Case]) -> dict[str, Case]:
    """score-only 依赖运行时落盘的 cases.json（含 ground_truth）。"""

    path = output_dir / "cases.json"
    if path.exists():
        payload = json.loads(path.read_text(encoding="utf-8"))
        return {item["case_id"]: Case.model_validate(item) for item in payload}
    return {case.case_id: case for case in fresh_cases}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="baseline", help="输出目录名（outputs/eval/<name>）")
    parser.add_argument("--epochs", type=int, default=1)
    parser.add_argument("--workers", type=int, default=None, help="同时跑几题；通用题默认 8，其他默认 2")
    parser.add_argument("--timeout", type=float, default=900.0)
    parser.add_argument("--rpm", type=int, default=60, help="0=不限")
    parser.add_argument("--fresh", action="store_true")
    parser.add_argument("--smoke", action="store_true", help="只跑 1 个代表案例（L3 恶意）")
    parser.add_argument("--suite", choices=["demo", "validation", "portable"], default="portable",
                        help="portable=通用题，判断改动好坏用这套（evalset/）；"
                             "demo=同一案件给不同多少的数据；validation=按攻击手法编的案件")
    portable = parser.add_argument_group("通用题（--suite portable）")
    portable.add_argument("--paper", action="store_true", help="笔试：事实直接给模型看，不用工具，一题一次调用")
    portable.add_argument("--strong", action="store_true", help="笔试时改用 REVIEW_MODEL_NAME，用来检查题目本身")
    portable.add_argument("--split", choices=["dev", "holdout", "all"], default="dev",
                          help="dev=平时调试；holdout=只在验收时跑")
    portable.add_argument("--without", default="网络", help="拿不到的数据类别，逗号分隔；默认没有网络，写空表示都有")
    portable.add_argument("--only", default="", help="只跑这些题或题组，逗号分隔")
    portable.add_argument("--adapter", default=None, help="把题目写进你的数据源的函数，写成 模块:函数")
    portable.add_argument("--against", default="", help="和哪次成绩比，写评测名称；不写就找最近一次考法和题目都一样的")
    parser.add_argument("--score-only", action="store_true", help="跳过执行，仅对已有 run 重打分")
    skill_group = parser.add_mutually_exclusive_group()
    skill_group.add_argument("--skills-dir", type=Path, default=None, help="指定调查技能目录（用于对照实验）")
    skill_group.add_argument("--candidate", default=None, help="指定 outputs/evolution 下的候选草稿 ID")
    args = parser.parse_args(argv)

    evolution_store = None
    resolved_skills_dir: Path | None = args.skills_dir
    if args.candidate:
        from .skill_evolution import SkillEvolutionStore

        evolution_store = SkillEvolutionStore(
            live_skills_dir=PROJECT_ROOT / "investigation_skills",
            evolution_root=PROJECT_ROOT / "outputs" / "evolution",
        )
        check = evolution_store.validate_candidate(args.candidate)
        if not check["valid"]:
            print("候选草稿未通过体检：" + "；".join(check["errors"]), file=sys.stderr)
            return 1
        resolved_skills_dir = evolution_store.candidate_skills_dir(args.candidate)

    output_dir = PROJECT_ROOT / "outputs" / "eval" / args.name
    if args.score_only and (output_dir / "report.json").is_file():
        # 重新打分要用当初那一套的打分办法
        meta = json.loads((output_dir / "report.json").read_text(encoding="utf-8")).get("meta") or {}
        args.suite = meta.get("suite") or args.suite
    settings = AppSettings.load(cli_overrides={})
    validation_roots = None
    if args.suite == "portable":
        cases = build_portable_cases(
            split=args.split, only=[item for item in args.only.split(",") if item],
            without=[item for item in args.without.split(",") if item])
    elif args.suite == "validation":
        validation_roots = [PROJECT_ROOT / "validation_cases", PROJECT_ROOT / "validation_cases_staging"]
        cases = build_validation_cases(validation_roots)
    else:
        cases = build_eval_cases(PROJECT_ROOT / "demo_data")
    if args.smoke:
        cases = [
            case
            for case in cases
            if case.case_id.endswith("-l3") and "adversarial" not in case.tags
        ][:1] or cases[:1]  # validation 套件无 -l3 后缀，退回首个案例

    if not args.score_only:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "cases.json").write_text(
            json.dumps([case.model_dump(mode="json") for case in cases], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        if args.suite == "portable":
            task = (PaperTask(settings=settings, skills_dir=resolved_skills_dir, strong=args.strong) if args.paper
                    else PortableLiveTask(settings=settings, skills_dir=resolved_skills_dir, adapter=args.adapter))
        else:
            task = SecAgentEvalTask(
                settings=settings,
                project_root=PROJECT_ROOT,
                reference_dir=output_dir / "reference",
                validation_roots=validation_roots,
                skills_dir=resolved_skills_dir,
            )
            # 并发 worker 是多进程：线程锁挡不住并发导入。派发前同步建好参考库，
            # 避免首案撞上"导入进行中"的半成品（Unknown data profile 竞态实证）。
            task._reference_store()
        limiter = RateLimiter(RateLimitConfig(rpm=args.rpm, tpm=0)) if args.rpm else None

        def _on_event(event: dict) -> None:
            print(
                f"[{event.get('type')}] {event.get('run_id', '')} "
                f"{event.get('status', '') or str(event.get('error', ''))[:120]}",
                flush=True,
            )
            # run_record 只留错误首行；完整 traceback 落盘到固定文件，
            # 否则崩溃类错误（如此前的 datetime 序列化）只能靠复现定位。
            if event.get("type") == "case_error":
                with (output_dir / "case_errors.jsonl").open("a", encoding="utf-8") as sink:
                    sink.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")

        runner = Runner(
            task,
            output_dir=output_dir,
            config=RunnerConfig(
                workers=args.workers or (8 if args.suite == "portable" else 2),
                epochs=args.epochs,
                fresh=args.fresh,
                timeout_seconds=args.timeout,
            ),
            limiter=limiter,
            on_event=_on_event,
        )
        results = runner.run_suite(cases)
        _fill_artifacts(results)
        records = [result.record for result in results]
    else:
        records = []
        runs_dir = output_dir / "runs"
        if runs_dir.exists():
            for record_path in sorted(runs_dir.glob("*/run_record.json")):
                records.append(
                    RunRecord.model_validate_json(record_path.read_text(encoding="utf-8"))
                )

    case_by_id = _load_cases(output_dir, cases)
    portable_run = args.suite == "portable"
    score_runner = ScoreRunner(portable_scorers(output_dir) if portable_run else default_scorers(output_dir))
    pairs = [
        (record, case_by_id[record.case_ref])
        for record in records
        if record.case_ref in case_by_id
    ]
    scores = score_runner.score_all(
        pairs,
        workdir_of=lambda run_id: output_dir / "runs" / run_id.replace("#", "_") / "artifacts",
    )
    report = summarize(records, case_by_id, scores)
    # 报告版本化：预期判定的任何调整必须更换 --name 出新报告并在 meta 注明原因；
    # 旧报告原样保留，不追溯重算（工程师复核裁决）。
    report["meta"] = {
        "generated_at": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
        "suite": args.suite,
        "smoke": args.smoke or (args.score_only and len(case_by_id) == 1),
        "model": (settings.review_model if portable_run and args.strong else settings.judgment_model).model_name,
        "candidate_id": args.candidate,
        "skills_dir": str(resolved_skills_dir) if resolved_skills_dir else None,
        "expectations_note": "预期判定版本随套件文件；如调整见 .sdd 对应记录",
    }
    markdown = render_markdown(report, title=f"SecAgent Eval — {args.name}")
    if portable_run:
        paper = args.paper or any((output_dir / "runs").glob("*/artifacts/paper.json"))
        report["meta"] |= {"mode": "paper" if paper else "live", "without": args.without}
        report["portable"] = summarize_portable(pairs, output_dir)
        markdown = f"# {'笔试' if paper else '上机'}结果 {args.name}\n\n{render_summary(report['portable'])}\n\n{markdown}"
        print(render_summary(report["portable"]))
        try:
            compared = compare_with(output_dir.parent, args.name, report, args.against)
        except ValueError as error:
            compared = None
            print(f"没有和上次比：{error}", file=sys.stderr)
        if compared:
            words = render_comparison(compared)
            markdown = f"{words}\n\n{markdown}"
            print(f"\n{words}")
    (output_dir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    (output_dir / "report.md").write_text(markdown, encoding="utf-8")
    if evolution_store is not None and args.candidate:
        evolution_store.record_eval_run(
            args.candidate,
            eval_name=args.name,
            report_path=str(output_dir / "report.json"),
        )
    print(f"report: {output_dir / 'report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
