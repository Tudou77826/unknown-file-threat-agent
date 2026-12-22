"""每次调查后找出知识库缺什么，并把多次调查里的同一个缺口归到一起。"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
import threading
from typing import Any

from ..trajectory_review.knowledge_advice import GapMatch
from ..trajectory_review import KnowledgeAdvice, KnowledgeTopic, TrajectoryFacts, advise, match_gaps, merge_gap
from .settings import PROJECT_ROOT, AppSettings, build_review_model
from .trajectory_review import TrajectoryReviewService, build_trajectory_review_service

logger = logging.getLogger(__name__)
_TOPICS = "topics.json"
BATCH_WORKERS = 4


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")[:19]


def _write(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    temporary.replace(path)


def _read(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def flatten_catalog(catalog: dict[str, Any] | None) -> dict[str, dict[str, str]]:
    """知识目录摊平成 编号 → 标题、摘要、分类；演练样本和受限条目不参与。"""

    return {
        str(item["knowledge_id"]): {"title": str(item.get("title") or ""), "summary": str(item.get("summary") or ""),
                                    "category": str(category.get("category") or "")}
        for category in (catalog or {}).get("categories") or [] for item in category.get("items") or []
        if "poison" not in str(item["knowledge_id"]) and not item.get("restricted_to_tenant")
    }


class KnowledgeAdviceService:
    def __init__(self, *, reviews: TrajectoryReviewService, output_root: Path,
                 catalog: Callable[[], dict[str, Any] | None] = lambda: None,
                 model_factory: Callable[[], Any] | None = None, model_name: str = "", auto: bool = False) -> None:
        self.reviews = reviews
        self.output_root = Path(output_root)
        self.catalog = catalog
        self.model_factory = model_factory
        self.model_name = model_name
        # 只有单独配置了更强的模型（开发环境）才在每次调查后自动执行
        self.auto = auto and model_factory is not None
        self._jobs: dict[str, dict[str, str]] = {}
        self._lock = threading.Lock()
        # 分析可以同时做，归并要排队：后一次要看到前一次提出的缺口，才能归到一起
        self._turn = threading.Lock()

    # -- 存取 --------------------------------------------------------------

    def _path(self, source: str) -> Path:
        return self.output_root / f"{re.sub(r'[^A-Za-z0-9._-]+', '__', source)}.json"

    def topics(self) -> dict[str, KnowledgeTopic]:
        saved = _read(self.output_root / _TOPICS) or {}
        return {key: KnowledgeTopic.model_validate(item) for key, item in saved.items()}

    def _save_topics(self, topics: dict[str, KnowledgeTopic]) -> None:
        _write(self.output_root / _TOPICS, {key: item.model_dump(mode="json") for key, item in topics.items()})

    def saved(self, source: str) -> dict[str, Any] | None:
        data = _read(self._path(source))
        return data if isinstance(data, dict) and data.get("source") == source else None

    def _all(self) -> list[dict[str, Any]]:
        found = [_read(path) for path in self.output_root.glob("*.json") if path.name != _TOPICS]
        return sorted((item for item in found if isinstance(item, dict) and item.get("advice")),
                      key=lambda item: item["recorded_at"], reverse=True)

    # -- 分析一次调查 --------------------------------------------------------

    def advise(self, source: str, facts: TrajectoryFacts | None = None) -> dict[str, Any]:
        if self.model_factory is None:
            raise RuntimeError("还没有配置用于分析的模型")
        facts = facts or self.reviews.facts(source)
        advice, usage = advise(facts, self.model_factory(), self.reviews.context(),
                               catalog=flatten_catalog(self.catalog()))
        with self._turn:
            matches = match_gaps(advice.gaps, self.topics(), self.model_factory())
            return self._save(source, facts, advice, matches, usage)

    def _save(self, source: str, facts: TrajectoryFacts, advice: KnowledgeAdvice, matches: list[GapMatch],
              usage: dict[str, int]) -> dict[str, Any]:
        with self._lock:
            topics = self.topics()  # 分析期间可能有人改了状态，重新读一次再合并
            body = advice.model_dump(mode="json")
            titles = {step.ref: step.title.split("：")[0] for step in facts.steps}
            for gap, match, item in zip(advice.gaps, matches, body["gaps"], strict=True):
                item["topic"] = merge_gap(gap, match, topics)
                item["step_title"] = titles[gap.step]
            given = {item.knowledge_id: item.title for use in facts.knowledge for item in use.items}
            for item in body["used"]:
                item["title"] = given[item["knowledge_id"]]
            payload = {
                "source": source, "model": self.model_name, "created_at": _now(), "usage": usage,
                "case_name": facts.case_name, "recorded_at": facts.recorded_at or _now(),
                "verdict": facts.verdict, "correct": facts.correct, "advice": body,
            }
            self._save_topics(topics)
            _write(self._path(source), payload)
        return payload

    def start(self, source: str) -> dict[str, str]:
        if self.model_factory is None:
            raise RuntimeError("还没有配置用于分析的模型")
        with self._lock:
            job = self._jobs.get(source)
            if job and job["status"] == "running":
                return dict(job)
        facts = self.reviews.facts(source)
        job = {"status": "running", "error": ""}
        with self._lock:
            self._jobs[source] = job

        def work() -> None:
            try:
                self.advise(source, facts)
                outcome = {"status": "completed", "error": ""}
            except Exception as error:  # 后台线程：失败原因要回到页面上
                logger.warning("没有得出知识建议：%s：%s", source, error)
                outcome = {"status": "failed", "error": str(error)[:300]}
            with self._lock:
                job.update(outcome)

        threading.Thread(target=work, daemon=True, name="knowledge-advice").start()
        return {"status": "running", "error": ""}

    def job(self, source: str) -> dict[str, str]:
        with self._lock:
            job = self._jobs.get(source)
            return dict(job) if job else {"status": "completed" if self.saved(source) else "none", "error": ""}

    def after_run(self, run_id: str) -> None:
        """调查结束后自动执行；没有得出结论的调查不分析。"""

        if self.auto and self.reviews.facts(f"run:{run_id}").verdict:
            self.start(f"run:{run_id}")

    # -- 页面用 --------------------------------------------------------------

    def view(self, source: str) -> dict[str, Any]:
        return {"source": source, "saved": self.saved(source), "job": self.job(source),
                "can_run": self.model_factory is not None, "model_name": self.model_name, "auto": self.auto}

    def overview(self) -> dict[str, Any]:
        """所有调查合起来看：每个缺口在哪些调查里出现过，现有知识管不管用。"""

        runs = self._all()
        seen: dict[str, list[dict[str, Any]]] = {}
        effects: dict[str, dict[str, Any]] = {}
        for run in runs:
            about = {key: run[key] for key in ("source", "case_name", "recorded_at", "verdict", "correct")}
            for gap in run["advice"]["gaps"]:
                seen.setdefault(gap["topic"], []).append(
                    {**about, **{key: gap[key] for key in ("step", "step_title", "quote", "harm")}})
            for item in run["advice"]["used"]:
                row = effects.setdefault(item["knowledge_id"], {
                    "knowledge_id": item["knowledge_id"], "title": item["title"], "total": 0,
                    "helped": 0, "unused": 0, "irrelevant": 0, "misled": 0})
                row["total"] += 1
                row[item["effect"]] += 1
        topics = []
        for key, topic in self.topics().items():
            found = seen.get(key, [])
            if found or topic.status != "open":
                topics.append({**topic.model_dump(mode="json"), "seen": found,
                               "cases": len({item["case_name"] for item in found}),
                               # 标记“已补”之后跑的调查里又出现，说明补得不管用
                               "again": sum(item["recorded_at"] > topic.decided_at for item in found)
                               if topic.status == "done" else 0})
        topics.sort(key=lambda item: (item["status"] != "open" and not item["again"], -item["cases"],
                                      -len(item["seen"]), int(item["topic_id"][1:])))
        return {"topics": topics, "runs": len(runs), "auto": self.auto, "model_name": self.model_name,
                "effects": sorted(effects.values(), key=lambda item: (-item["total"], item["knowledge_id"]))}

    def decide(self, topic_id: str, status: str) -> None:
        with self._lock:
            topics = self.topics()
            topic = topics[topic_id]
            # 重新校验：状态只能是约定的几种
            topics[topic_id] = KnowledgeTopic.model_validate(
                {**topic.model_dump(), "status": status, "decided_at": "" if status == "open" else _now()})
            self._save_topics(topics)


def build_knowledge_advice_service(settings: AppSettings, reviews: TrajectoryReviewService, *,
                                   project_root: Path) -> KnowledgeAdviceService:
    from .demo import build_knowledge_service

    model = settings.review_model
    ready = model.api_key is not None and bool(model.model_name)
    return KnowledgeAdviceService(
        reviews=reviews, output_root=project_root / "outputs" / "knowledge-advice",
        catalog=build_knowledge_service(settings).catalog,
        model_factory=(lambda: build_review_model(settings)) if ready else None,
        model_name=model.model_name or "", auto=model.model_name != settings.judgment_model.model_name,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="分析一批评测调查，找出知识库缺什么")
    parser.add_argument("baseline", help="outputs/eval 下的评测名称")
    parser.add_argument("--only", default="", help="只分析名称以此开头的调查，多个用逗号分开")
    args = parser.parse_args()
    settings = AppSettings.load()
    reviews = build_trajectory_review_service(settings, None, project_root=PROJECT_ROOT)
    service = build_knowledge_advice_service(settings, reviews, project_root=PROJECT_ROOT)
    wanted = tuple(filter(None, args.only.split(",")))
    names = [path.name for path in sorted((reviews.eval_root / args.baseline / "runs").glob("*"))
             if (not wanted or path.name.startswith(wanted)) and not service.saved(f"eval:{args.baseline}/{path.name}")]

    def one(name: str) -> None:
        try:
            print(f"{name}：{service.advise(f'eval:{args.baseline}/{name}')['advice']['summary']}", flush=True)
        except Exception as error:  # noqa: BLE001 — 一次失败不影响其余
            print(f"{name}：没有成功，{error}", flush=True)

    with ThreadPoolExecutor(BATCH_WORKERS) as pool:
        list(pool.map(one, names))


if __name__ == "__main__":
    main()
