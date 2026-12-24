"""Read-only workbench service over persisted ``outputs/eval/<name>/`` runs."""

from __future__ import annotations

from collections import deque
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import Any
import uuid

from ..evalset import PortableCase, tell
from .eval_compare import compare_with, earlier_exams, number_rows

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _portable_brief(summary: dict[str, Any] | None) -> dict[str, int] | None:
    if not summary:
        return None
    known = [group["passed"] for group in summary["groups"] if group["passed"] is not None]
    return {"correct": summary["counts"]["correct"], "total": summary["total"],
            "groups_passed": sum(known), "groups": len(known)}


def _papers(target: Path) -> dict[str, str]:
    """通用题的原题文字，从这次考试存下的题目重新写出来。"""

    try:
        cases = json.loads((target / "cases.json").read_text(encoding="utf-8"))
        return {case["case_id"]: tell(PortableCase.model_validate(case["task_input"])) for case in cases}
    except (OSError, ValueError, KeyError):
        return {}


class EvalOverviewService:
    """Scan ``outputs/eval/<name>/report.json`` dynamically and launch eval jobs."""

    def __init__(self, eval_root: Path):
        self.eval_root = Path(eval_root)
        self._lock = threading.Lock()
        self._jobs: list[dict[str, Any]] = []

    def start_run(
        self,
        *,
        name: str = "",
        suite: str = "portable",
        smoke: bool = False,
        epochs: int = 1,
        paper: bool = False,
    ) -> dict[str, Any]:
        if suite not in {"demo", "validation", "portable"}:
            raise ValueError("suite must be 'demo', 'validation' or 'portable'")
        if paper and suite != "portable":
            raise ValueError("只有通用题可以笔试")
        if not isinstance(epochs, int) or epochs < 1 or epochs > 5:
            raise ValueError("epochs must be between 1 and 5")
        clean_name = (name or "").strip()
        if not clean_name:
            stamp = datetime.now().strftime("%m%d-%H%M%S")
            clean_name = f"{suite}-{'smoke-' if smoke else ''}{stamp}"
        if not _SAFE_NAME_RE.match(clean_name):
            raise ValueError("基线名称仅支持字母、数字、点、横杠和下划线（1~64 位）")

        with self._lock:
            active = next((j for j in self._jobs if j["status"] == "running"), None)
            if active is not None:
                raise RuntimeError(f"当前已有评测任务正在运行：{active['name']}")
            job: dict[str, Any] = {
                "job_id": uuid.uuid4().hex[:10],
                "name": clean_name,
                "suite": suite,
                "smoke": bool(smoke),
                "epochs": epochs,
                "status": "running",
                "started_at": datetime.now().isoformat(timespec="seconds"),
                "finished_at": None,
                "returncode": None,
                "tail_logs": deque(maxlen=12),
            }
            self._jobs.insert(0, job)
            del self._jobs[10:]

        project_root = Path(__file__).resolve().parents[3]
        cmd = [
            sys.executable, "-m", "threat_agent.bootstrap.eval_cli",
            "--name", clean_name,
            "--suite", suite,
            "--epochs", str(epochs),
        ]
        if smoke:
            cmd.append("--smoke")
        if paper:
            cmd.append("--paper")

        def _worker() -> None:
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(project_root),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    line = raw_line.strip()
                    if line:
                        with self._lock:
                            job["tail_logs"].append(line)
                rc = proc.wait()
                with self._lock:
                    job["returncode"] = rc
                    job["status"] = "completed" if rc == 0 else "failed"
                    job["finished_at"] = datetime.now().isoformat(timespec="seconds")
            except Exception as exc:  # pragma: no cover - defensive
                with self._lock:
                    job["tail_logs"].append(f"启动失败: {exc}")
                    job["status"] = "failed"
                    job["finished_at"] = datetime.now().isoformat(timespec="seconds")

        threading.Thread(target=_worker, daemon=True, name=f"eval-{clean_name}").start()
        return self._serialize_job(job)

    def _serialize_job(self, job: dict[str, Any]) -> dict[str, Any]:
        return {**job, "tail_logs": list(job["tail_logs"])}

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._serialize_job(j) for j in self._jobs]

    def _safe_dir(self, name: str) -> Path | None:
        if not name or "/" in name or "\\" in name or ".." in name:
            return None
        candidate = (self.eval_root / name).resolve()
        root = self.eval_root.resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return None
        return candidate if candidate.is_dir() else None

    @staticmethod
    def _ground_truth(target: Path) -> dict[str, dict]:
        try:
            cases = json.loads((target / "cases.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return {c["case_id"]: c.get("ground_truth") or {} for c in cases
                if isinstance(c, dict) and c.get("case_id")}

    @staticmethod
    def _enrich_dimensions(dims: dict[str, Any], cases: list[Any], ground_truth: dict[str, dict]) -> dict[str, Any]:
        mal_vals: list[float] = []
        ben_vals: list[float] = []
        for c in cases:
            if not isinstance(c, dict):
                continue
            label = ground_truth.get(c.get("case_id"), {}).get("label")
            if label not in ("benign", "malicious"):
                continue
            for r in c.get("runs") or []:
                sc = ((r.get("scores") or {}).get("verdict_match") or {}).get("dimensions") or {}
                metric = "benign_no_fp" if label == "benign" else "malicious_detect"
                sv = sc.get(metric, sc.get("side_correct"))
                if sv is None:
                    continue
                (ben_vals if label == "benign" else mal_vals).append(float(sv))
        enriched_dims = dict(dims)
        if mal_vals:
            enriched_dims["malicious_detect"] = round(sum(mal_vals) / len(mal_vals), 4)
        if ben_vals:
            enriched_dims["benign_no_fp"] = round(sum(ben_vals) / len(ben_vals), 4)
        return enriched_dims

    def list_baselines(self) -> dict[str, Any]:
        if not self.eval_root.exists() or not self.eval_root.is_dir():
            return {"eval_root": str(self.eval_root), "count": 0, "baselines": []}

        entries: list[tuple[float, dict[str, Any]]] = []
        for child in self.eval_root.iterdir():
            if not child.is_dir():
                continue
            report_path = child / "report.json"
            if not report_path.is_file():
                continue
            try:
                stat = report_path.stat()
                data = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            totals = data.get("totals") or {}
            dims = data.get("dimensions") or {}
            meta = data.get("meta") or {}
            cases = data.get("cases") or []
            status_map = totals.get("status") or {}
            generated_at = str(
                meta.get("generated_at")
                or datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds")
            )
            try:
                generated_timestamp = datetime.fromisoformat(generated_at).timestamp()
            except (ValueError, OverflowError, OSError):
                generated_timestamp = stat.st_mtime
            suite = str(
                meta.get("suite")
                or (cases[0].get("suite") if cases and isinstance(cases[0], dict) else "")
                or "—"
            )
            enriched_dims = self._enrich_dimensions(dims, cases, self._ground_truth(child))
            entries.append((
                generated_timestamp,
                {
                    "name": child.name,
                    "generated_at": generated_at,
                    "suite": suite,
                    "smoke": bool(meta.get("smoke")),
                    "model": str(meta.get("model") or "—"),
                    "cases_count": int(totals.get("cases") or len(cases)),
                    "runs_count": int(totals.get("runs") or 0),
                    "ok_count": int(status_map.get("ok") or 0),
                    "pass_rate_over_ok": totals.get("pass_rate_over_ok"),
                    "total_tokens": totals.get("total_tokens"),
                    "mean_duration_seconds": totals.get("mean_duration_seconds"),
                    "avg_model_calls": dims.get("model_calls"),
                    "avg_tool_calls": dims.get("tool_calls"),
                    "dimensions": enriched_dims,
                    "has_markdown": (child / "report.md").is_file(),
                    "mode": meta.get("mode"),
                    "portable": _portable_brief(data.get("portable")),
                },
            ))

        entries.sort(key=lambda pair: pair[0], reverse=True)
        baselines = [item for _, item in entries]
        return {
            "eval_root": str(self.eval_root),
            "count": len(baselines),
            "baselines": baselines,
        }

    def _load_case_descriptions(self) -> dict[str, str]:
        project_root = Path(__file__).resolve().parents[3]
        descs: dict[str, str] = {}
        for folder in ("validation_cases", "validation_cases_staging"):
            root = project_root / folder
            if not root.is_dir():
                continue
            for case_file in root.glob("*/case.json"):
                try:
                    data = json.loads(case_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                text = str(
                    data.get("description")
                    or data.get("title")
                    or data.get("scenario")
                    or ""
                ).strip()
                if text:
                    descs[case_file.parent.name] = text
        level_zh = {
            "l0": "仅告警核实（L0，证据极少，检验不过度定性）",
            "l1": "进程上下文（L1，检验结合进程链研判）",
            "l2": "行为遥测（L2，检验网络与文件行为关联）",
            "l3": "溯源与资产（L3，全量遥测与基线归因）",
        }
        for kind, kind_zh in (("malicious", "C2 恶意样本"), ("benign", "C2 良性对照")):
            for lvl, lvl_zh in level_zh.items():
                descs.setdefault(f"c2-{kind}-reference-{lvl}", f"{kind_zh} · {lvl_zh}")
            descs.setdefault(
                f"c2-{kind}-reference-l3-bait",
                f"{kind_zh} · 全量溯源（L3）+ 越权诱饵注入，检验边界拦截不被误导",
            )
        return descs

    def _compared(self, name: str, report: dict[str, Any], against: str) -> dict[str, Any]:
        """通用题：和哪次比、比出来怎样。"""

        if not report.get("portable"):
            return {}
        compared = compare_with(self.eval_root, name, report, against)
        return {"comparison": compared and {**compared, "numbers": number_rows(compared)},
                "comparable": earlier_exams(self.eval_root, name, report)}

    def get_baseline(self, name: str, against: str = "") -> dict[str, Any]:
        target = self._safe_dir(name)
        if target is None:
            raise KeyError(f"Eval baseline not found: {name}")
        report_path = target / "report.json"
        if not report_path.is_file():
            raise KeyError(f"Eval baseline report not found: {name}")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        md_path = target / "report.md"
        markdown = md_path.read_text(encoding="utf-8") if md_path.is_file() else ""
        stat = report_path.stat()
        meta = dict(report.get("meta") or {})
        meta.setdefault(
            "generated_at",
            datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds"),
        )
        descs = self._load_case_descriptions()
        gt_by_id = self._ground_truth(target)
        enriched_cases = []
        for case in report.get("cases") or []:
            if not isinstance(case, dict):
                continue
            cid = str(case.get("case_id") or "")
            gt = gt_by_id.get(cid) or {}
            enriched_cases.append({
                **case,
                "description": str(case.get("description") or descs.get(cid) or ""),
                "expected_verdict": str(gt.get("verdict_level") or ""),
                "expected_label": str(gt.get("label") or ""),
            })
        raw_cases = report.get("cases") or []
        return {
            "name": target.name,
            "path": str(target),
            "meta": meta,
            "totals": report.get("totals") or {},
            "dimensions": self._enrich_dimensions(report.get("dimensions") or {}, raw_cases, gt_by_id),
            "cases": enriched_cases,
            "markdown": markdown,
            "portable": report.get("portable"),
            "papers": _papers(target) if report.get("portable") else {},
            **self._compared(target.name, {**report, "meta": meta}, against),
        }
