"""把评测产物和工作台运行接到调查梳理上：找记录、存结果、后台执行。"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import threading
from typing import Any

from ..case_management.application.intake import pick
from ..data_foundation.adapters import SQLiteActivityStore
from ..data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from ..data_foundation.ports import InvestigationDataPort
from ..judgment.application.tool_registry import BUILTINS, ToolRegistry
from ..trajectory_review import (
    AnalystContext, Review, TrajectoryFacts, analyse, build_facts, load_sqlite_records,
)
from ..trajectory_review.facts import seen_activity_ids
from ..trajectory_review.models import PeerRun
from .comparison_records import ARTIFACT_TYPE, collect_comparison, comparison_notes, stored_records
from .evalset_adapter import LEVELS
from .settings import AppSettings, build_review_model

_SAFE_PART = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,120}$")
_SIDE = {"confirmed_malicious": "malicious", "likely_malicious": "malicious", "suspicious": "malicious",
         "likely_benign": "benign", "benign": "benign"}
MAX_PEERS = 3

Event = tuple[int, str, str, dict[str, Any]]


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _eval_events(path: Path) -> list[Event]:
    events: list[Event] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for index, line in enumerate(lines, start=1):
        try:
            raw = json.loads(line)
        except ValueError:
            continue
        details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
        events.append((int(raw.get("sequence") or index), str(raw.get("kind") or ""),
                       str(raw.get("message") or ""), details))
    return events


class TrajectoryReviewService:
    """事实随时重算；模型写的梳理落盘保存，页面只读，不重复消耗额度。"""

    def __init__(
        self,
        *,
        eval_root: Path,
        output_root: Path,
        case_roots: list[Path],
        skills_root: Path,
        runs: Any = None,
        open_data: Callable[[], AbstractContextManager[InvestigationDataPort]] | None = None,
        live_comparison: bool = False,
        model_factory: Callable[[], Any] | None = None,
        model_name: str = "",
        registry: ToolRegistry = BUILTINS,
    ) -> None:
        self.eval_root = Path(eval_root)
        self.output_root = Path(output_root)
        self.case_roots = [Path(root) for root in case_roots]
        self.skills_root = Path(skills_root)
        self.runs = runs
        self.registry = registry
        self.open_data = open_data
        # 本地库查得快，早先没留对照数据的调查可以在打开页面时现查
        self.live_comparison = live_comparison
        self._live: dict[str, dict[str, Any] | None] = {}
        self._comparing: set[str] = set()
        self.model_factory = model_factory
        self.model_name = model_name
        self._jobs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    # -- 定位 ------------------------------------------------------------

    def _eval_dir(self, baseline: str, run: str) -> Path:
        if not (_SAFE_PART.match(baseline) and _SAFE_PART.match(run)):
            raise KeyError("没有这次调查")
        path = self.eval_root / baseline / "runs" / run
        if not (path / "artifacts" / "events.jsonl").is_file():
            raise KeyError("没有这次调查")
        return path

    def _case(self, case_id: str) -> dict[str, Any]:
        for root in self.case_roots:
            data = _read_json(root / case_id / "case.json") if _SAFE_PART.match(case_id) else None
            if isinstance(data, dict):
                return data
        return {}

    def _expected(self, baseline: str, case_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """这次评测存下的（标准答案，题目）。"""

        cases = _read_json(self.eval_root / baseline / "cases.json") or []
        return next(((item.get("ground_truth") or {}, item.get("task_input") or {}) for item in cases
                     if isinstance(item, dict) and item.get("case_id") == case_id), ({}, {}))

    def _correct(self, truth: dict[str, Any], verdict: str) -> bool | None:
        if truth.get("answer"):
            return LEVELS.get(verdict) in truth["answer"]
        label = str(truth.get("label") or "")
        return (_SIDE.get(verdict) == label) if label else None

    # -- 事实 ------------------------------------------------------------

    def eval_facts(self, baseline: str, run: str) -> TrajectoryFacts:
        directory = self._eval_dir(baseline, run)
        artifacts = directory / "artifacts"
        record = _read_json(directory / "run_record.json") or {}
        case_id = str(record.get("case_ref") or run.rsplit("_", 2)[0])
        judgment = _read_json(artifacts / "judgment.json") or {}
        alert = _read_json(artifacts / "case_input.json") or {}
        case, (truth, paper) = self._case(case_id), self._expected(baseline, case_id)
        verdict = str((judgment.get("verdict") or {}).get("level") or "")
        label = str(truth.get("label") or "")
        basis = case.get("ground_truth") or {}
        return build_facts(
            _eval_events(artifacts / "events.jsonl"),
            load_sqlite_records(artifacts / "activities.sqlite"),
            run_name=f"{baseline}/{run}",
            case_name=case_id,
            scenario=str(case.get("scenario") or paper.get("title") or ""),
            target_path=str(alert.get("File_path") or ""),
            recorded_at=str(judgment.get("created_at") or "")[:19],
            verdict=verdict,
            publication=str(judgment.get("publication_status") or ""),
            expected=str(truth.get("verdict_level") or label),
            expected_basis="；".join(dict.fromkeys(filter(None, (
                *((basis.get(part) or {}).get("basis") for part in ("behavior", "file")), truth.get("why"))))),
            correct=self._correct(truth, verdict),
            peers=self._peers(baseline, run, case_id, truth),
        )

    def _peers(self, baseline: str, run: str, case_id: str, truth: dict[str, Any]) -> list[tuple[PeerRun, set[str]]]:
        found = []
        for directory in self.eval_root.glob(f"*/runs/{case_id}_*"):
            name = directory.parents[1].name
            if (name, directory.name) == (baseline, run) or name.startswith("_"):
                continue
            record = _read_json(directory / "run_record.json") or {}
            judgment = _read_json(directory / "artifacts" / "judgment.json")
            if record.get("case_ref") != case_id or not judgment:
                continue
            verdict = str((judgment.get("verdict") or {}).get("level") or "")
            found.append((directory, PeerRun(
                name=f"{name}/{directory.name}", verdict=verdict,
                correct=self._correct(truth, verdict),
                recorded_at=str(judgment.get("created_at") or "")[:19])))
        found.sort(key=lambda item: item[1].recorded_at, reverse=True)
        found.sort(key=lambda item: item[1].correct is not True)
        return [(peer, seen_activity_ids(_eval_events(directory / "artifacts" / "events.jsonl")))
                for directory, peer in found[:MAX_PEERS]]

    def compare(self, run_id: str) -> None:
        """调查结束后调用：趁数据还没变，把当时能查到的全部记录留一份。"""

        with self._lock:
            self._comparing.add(run_id)
        try:
            comparison = self._collect(self.runs.get_investigation(run_id))
            if comparison is not None:
                self.runs.put_artifact(run_id, ARTIFACT_TYPE, comparison)
        finally:
            with self._lock:
                self._comparing.discard(run_id)

    def _collect(self, item: Any) -> dict[str, Any] | None:
        if item is None or self.open_data is None:
            return None
        with self.open_data() as data:
            return collect_comparison(data, [event.details or {} for event in item.events],
                                      tenant_id=item.run.tenant_id, case_id=item.run.case_id,
                                      run_id=item.run.run_id)

    def _comparison(self, item: Any) -> tuple[dict[str, Any] | None, list[str]]:
        run_id = item.run.run_id
        saved = self.runs.get_artifact(run_id, ARTIFACT_TYPE)
        if saved is not None:
            return saved, comparison_notes(saved)
        with self._lock:
            if run_id in self._comparing:
                return None, ["正在和数据库对照，几秒后自动显示漏查的记录。"]
        # 早期只给了部分数据的调查不能拿现在的全量库对照，否则会把“没给”说成“漏查”
        partly = bool(item.reference_dataset_id) and not item.profile_id.startswith("l3")
        if not self.live_comparison or partly:
            return None, ["当时没有留下对照数据，看不出有没有漏查。"]
        if run_id not in self._live:
            self._live[run_id] = self._collect(item)
        live = self._live[run_id]
        seen = seen_activity_ids((event.sequence, str((event.details or {}).get("kind")), "", event.details or {})
                                 for event in item.events)
        # 当时一条都没查到，可能是那时库里还没有数据，不能拿现在的库说它漏查
        if live is None or not seen & {record["activity_id"] for record in live["records"]}:
            return None, ["当时没有留下对照数据，看不出有没有漏查。"]
        return live, [*comparison_notes(live), "当时没有留下对照数据，这里对照的是现在的数据库。"]

    def _target_path(self, run_id: str) -> str:
        alert = self.runs.get_artifact(run_id, "alert_payload")
        if alert:
            return str(pick(alert, "path", ""))
        demo = self.runs.get_artifact(run_id, "demo_result") or {}
        return next((str((entity.get("attributes") or {}).get("path") or "")
                     for entity in (demo.get("case") or {}).get("entities") or []
                     if entity.get("entity_type") == "file"), "")

    def run_facts(self, run_id: str) -> TrajectoryFacts:
        item = self.runs.get_investigation(run_id) if self.runs is not None else None
        if item is None:
            raise KeyError("没有这次调查")
        comparison, notes = self._comparison(item)
        report = item.investigation_report
        return build_facts(
            [(event.sequence, str((event.details or {}).get("kind") or event.event_type),
              str((event.details or {}).get("message") or ""), event.details or {}) for event in item.events],
            stored_records(comparison) if comparison else [],
            run_name=run_id, case_name=item.reference_dataset_id or item.run.case_id,
            target_path=self._target_path(run_id),
            recorded_at=item.run.started_at.isoformat()[:19] if item.run.started_at else "",
            verdict=report.verdict.level.value if report else "",
            publication=report.publication_status if report else "",
            times={event.sequence: event.created_at for event in item.events}, notes=notes,
        )

    def facts(self, source: str) -> TrajectoryFacts:
        """source: ``eval:<基线>/<运行>`` 或 ``run:<运行号>``。"""

        kind, _, name = source.partition(":")
        if kind == "eval" and name.count("/") == 1:
            return self.eval_facts(*name.split("/"))
        if kind == "run" and _SAFE_PART.match(name):
            return self.run_facts(name)
        raise KeyError("没有这次调查")

    # -- 梳理结果 ----------------------------------------------------------

    def _path(self, source: str) -> Path:
        return self.output_root / f"{re.sub(r'[^A-Za-z0-9._-]+', '__', source)}.json"

    def saved(self, source: str) -> dict[str, Any] | None:
        data = _read_json(self._path(source))
        if not isinstance(data, dict):
            return None
        try:
            Review.model_validate(data.get("review"))
        except ValueError:
            return None
        return data

    def context(self) -> AnalystContext:
        tools = []
        for item in self.registry.definitions:
            fields = [key for key in item.input_model.model_fields if key not in {"limit", "cursor"}]
            tools.append(f"{item.name}：{item.description} 可用条件：{', '.join(fields)}")
        skills = {path.parent.name: path.read_text(encoding="utf-8")
                  for path in sorted(self.skills_root.glob("*/SKILL.md"))}
        return AnalystContext(tools=tools, skills=skills)

    def review(self, source: str) -> dict[str, Any]:
        if self.model_factory is None:
            raise RuntimeError("还没有配置用于梳理的模型")
        facts = self.facts(source)
        review, usage = analyse(facts, self.model_factory(), self.context())
        payload = {
            "source": source, "model": self.model_name,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "usage": usage, "review": review.model_dump(mode="json"),
        }
        target = self._path(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        temporary.replace(target)
        return payload

    def start(self, source: str) -> dict[str, Any]:
        self.facts(source)
        if self.model_factory is None:
            raise RuntimeError("还没有配置用于梳理的模型")
        with self._lock:
            job = self._jobs.get(source)
            if job and job["status"] == "running":
                return dict(job)
            job = {"status": "running", "error": ""}
            self._jobs[source] = job

        def work() -> None:
            try:
                self.review(source)
                outcome = {"status": "completed", "error": ""}
            except Exception as error:  # 后台线程：失败原因要回到页面上
                outcome = {"status": "failed", "error": str(error)[:300]}
            with self._lock:
                job.update(outcome)

        threading.Thread(target=work, daemon=True, name="trajectory-review").start()
        return {"status": "running", "error": ""}

    def job(self, source: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(source)
            state = dict(job) if job else {"status": "completed" if self.saved(source) else "none", "error": ""}
            return {**state, "comparing": source.removeprefix("run:") in self._comparing}

    # -- 页面用 ------------------------------------------------------------

    def view(self, source: str) -> dict[str, Any]:
        facts, saved = self.facts(source), self.saved(source)
        # 步骤划分变过以后，旧的梳理会对错位置，不再显示，由人决定要不要重新梳理
        if saved and [item["step"] for item in saved["review"]["steps"]] != [step.ref for step in facts.steps]:
            saved = None
        return {
            "source": source, "facts": facts.model_dump(mode="json"), "saved": saved,
            "job": self.job(source), "can_review": self.model_factory is not None, "model_name": self.model_name,
        }

    def headlines(self, baseline: str) -> dict[str, str]:
        """某个评测基线里已经梳理过的运行：运行目录名 → 一句话结论。"""

        if not _SAFE_PART.match(baseline):
            return {}
        prefix = f"eval__{baseline}__"
        found = {}
        for path in self.output_root.glob(f"{prefix}*.json"):
            data = _read_json(path)
            if isinstance(data, dict) and (data.get("review") or {}).get("headline"):
                found[path.stem.removeprefix(prefix)] = data["review"]["headline"]
        return found


def build_trajectory_review_service(settings: AppSettings, run_service: Any, *, project_root: Path,
                                    investigation_data: InvestigationDataPort | None = None,
                                    registry: ToolRegistry = BUILTINS,
                                    ) -> TrajectoryReviewService:
    """用调查所用的同一个数据接口，对照出漏查的记录。"""

    @contextmanager
    def local_data() -> Iterator[InvestigationDataPort]:
        store = SQLiteActivityStore(settings.workbench.alert_activity_store_path, check_same_thread=False)
        try:
            yield SQLiteUnifiedInvestigationDataAdapter(store)
        finally:
            store.close()

    model = settings.review_model
    ready = model.api_key is not None and bool(model.model_name)
    return TrajectoryReviewService(
        eval_root=project_root / "outputs" / "eval",
        output_root=project_root / "outputs" / "trajectory-review",
        case_roots=[project_root / "validation_cases", project_root / "validation_cases_staging"],
        skills_root=project_root / "investigation_skills",
        runs=run_service,
        open_data=local_data if investigation_data is None else lambda: nullcontext(investigation_data),
        live_comparison=investigation_data is None,
        model_factory=(lambda: build_review_model(settings)) if ready else None,
        model_name=model.model_name or "",
        registry=registry,
    )
