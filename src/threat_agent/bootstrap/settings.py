from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping, Literal

import httpx
from dotenv import dotenv_values
from langchain_openai import ChatOpenAI
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from ..knowledge.adapters.attack_corpus import DEFAULT_ATTACK_CORPUS_PATH


PROJECT_ROOT = Path(__file__).resolve().parents[3]


class FrozenSettings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ApplicationSettings(FrozenSettings):
    default_tenant: str = "default"
    # r8 实验开关：记忆契约提示段（归档启用问题解决前可关闭以隔离其影响）
    memory_contract_prompt: bool = True
    # 报告管线：assembled=一次判断调用+代码装配+分级修复（默认）；
    # legacy=整份 ReportDraft 生成+整份重写。REPORT_PIPELINE=legacy 即时回退。
    report_pipeline: Literal["assembled", "legacy"] = "assembled"


class CheckpointSettings(FrozenSettings):
    # Feature 17: sqlite is the runtime default so runs survive restarts and
    # stay debuggable via checkpoint history; memory remains for tests.
    backend: Literal["memory", "sqlite"] = "sqlite"
    path: Path = PROJECT_ROOT / "outputs" / "checkpoint.sqlite"


class GraphSettings(FrozenSettings):
    recursion_limit: int = Field(default=1000, ge=10, le=10000)


class JudgmentBudgetSettings(FrozenSettings):
    max_iterations: int = Field(default=30, ge=1, le=500)
    max_tool_calls: int = Field(default=60, ge=1, le=1000)
    # Planner model usage only; None leaves the token budget disabled.
    max_total_tokens: int | None = Field(default=None, ge=1)
    max_report_rejudgments: int = Field(default=2, ge=0, le=20)


class ResponseBudgetSettings(FrozenSettings):
    max_iterations: int = Field(default=3, ge=1, le=20)


class KnowledgeSettings(FrozenSettings):
    """知识能力运行面配置（管理面首期形态）：供应方适配器选择、参考适配器
    档位与超时。Agent 运行中不可修改；检索参数类配置属于后续管理面需求。

    adapter=attack（Feature 18）：ATT&CK 文件语料供应方接管 attack_technique
    源，语料由 scripts/build_attack_corpus.py 离线构建，运行时零网络零 LLM。"""

    adapter: Literal["null", "reference", "attack"] = "null"
    reference_profile: Literal["standard", "alternate"] = "standard"
    attack_corpus_path: Path = DEFAULT_ATTACK_CORPUS_PATH
    timeout_seconds: float = Field(default=10.0, gt=0, le=300)


class EvidenceQuerySettings(FrozenSettings):
    default_limit: int = Field(default=1000, ge=1, le=5000)
    max_limit: int = Field(default=5000, ge=1, le=5000)


class ArchiveSettings(FrozenSettings):
    """上下文归档护栏（设计稿《上下文归档与召回》4.6）：区间过短时归档无
    收益，确定性拒绝，挡掉逐轮细碎归档。"""

    min_span_rounds: int = Field(default=2, ge=1, le=100)
    min_span_tokens: int = Field(default=1000, ge=0, le=1_000_000)


class RecallSettings(FrozenSettings):
    """召回入口上限与探查预算（设计稿 4.6）。探查模型默认同判定模型，
    仅覆盖输出上限（答案 ≤ probe_answer_max_tokens）。"""

    max_archives: int = Field(default=2, ge=1, le=10)
    max_ids: int = Field(default=3, ge=1, le=50)
    probe_model_name: str | None = None
    probe_max_calls: int = Field(default=6, ge=0, le=100)
    probe_max_opens: int = Field(default=4, ge=1, le=20)
    probe_max_steps: int = Field(default=8, ge=1, le=50)
    probe_answer_max_tokens: int = Field(default=800, ge=100, le=8192)


class ModelSettings(FrozenSettings):
    api_key: SecretStr | None = None
    base_url: str = "https://api.siliconflow.cn/v1"
    # Wire protocol flavor: openai-compatible chat completions vs anthropic
    # messages. Selects the LangChain client in build_chat_model.
    provider: Literal["openai", "anthropic"] = "openai"
    model_name: str | None = None
    max_tokens: int = Field(default=512, ge=1, le=32768)
    context_window_tokens: int = Field(default=100000, ge=1024, le=1000000)
    timeout_seconds: float = Field(default=240, gt=0, le=1800)
    max_retries: int = Field(default=2, ge=0, le=10)
    temperature: float = Field(default=0, ge=0, le=2)
    # When True the model client ignores HTTP(S)_PROXY/ALL_PROXY environment
    # variables and always connects directly — for machines whose system proxy
    # cannot reach the model endpoint.
    disable_proxy: bool = False
    # When True the model client skips TLS certificate verification — for
    # intranet endpoints fronted by self-signed certificates.
    disable_tls_verify: bool = False
    # OpenAI-style reasoning-effort switch, forwarded as ``extra_body``. For
    # always-thinking models served behind OpenAI-compatible proxies this is
    # the only working throttle: measured on glm-5.3-flash a rich planning
    # call drops from ~72s (≈2500 hidden reasoning tokens) to ~10s (0) at
    # ``low``. None keeps the endpoint default.
    reasoning_effort: Literal["low", "medium", "high"] | None = None


class DemoSettings(FrozenSettings):
    data_store_path: Path = PROJECT_ROOT / "outputs" / "demo-reference.sqlite"
    runtime_store_path: Path = PROJECT_ROOT / "outputs" / "investigation-runtime.sqlite"
    dataset_version: str = "2026.08.1"
    data_profile: str = "l3-attribution-and-assets"
    random_seed: int = 20260811


class PresentationSettings(FrozenSettings):
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)


class ObservabilitySettings(FrozenSettings):
    """Feature 17: one-way trace sidecar. ``langfuse`` degrades to no-op when
    the package is missing or the sink fails; investigation never blocks."""

    backend: Literal["none", "langfuse"] = "none"


class WorkbenchSettings(FrozenSettings):
    data_provider: str = Field(default="local", pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
    provider_config: Path | None = None
    tool_packs: tuple[str, ...] = ()
    debug_enabled: bool = True
    # Data plane for real alert intake (Feature 17 M2). The intake channel is
    # engine-ready here; swapping in production telemetry is Feature 01 scope.
    alert_activity_store_path: Path = PROJECT_ROOT / "outputs" / "alert-activities.sqlite"


class IntakeSettings(FrozenSettings):
    """Automatic alert intake (Feature 20 connector). Off by default: every
    accepted alert starts a full LLM investigation, so enabling it is a cost
    decision made explicitly by the deployment."""

    enabled: bool = False
    interval_seconds: int = 300
    max_runs_per_poll: int = 5
    alert_limit: int = 50
    state_path: Path = PROJECT_ROOT / "outputs" / "intake-state.sqlite"
    # Optional source filters; an empty list selects alerts from all hosts.
    host_ids: list[str] = []


class AppSettings(FrozenSettings):
    application: ApplicationSettings
    checkpoint: CheckpointSettings
    graph: GraphSettings
    judgment_budget: JudgmentBudgetSettings
    response_budget: ResponseBudgetSettings
    knowledge: KnowledgeSettings
    evidence_query: EvidenceQuerySettings
    archive: ArchiveSettings
    recall: RecallSettings
    judgment_model: ModelSettings
    response_model: ModelSettings
    report_model: ModelSettings
    review_model: ModelSettings
    demo: DemoSettings
    presentation: PresentationSettings
    observability: ObservabilitySettings
    workbench: WorkbenchSettings
    intake: IntakeSettings

    @classmethod
    def load(
        cls,
        *,
        cli_overrides: Mapping[str, Any] | None = None,
        environ: Mapping[str, str] | None = None,
        env_file: Path | None = None,
    ) -> "AppSettings":
        """Load settings with CLI > process environment > root .env precedence."""

        values: dict[str, Any] = {
            key: value
            for key, value in dotenv_values(env_file or PROJECT_ROOT / ".env").items()
            if value is not None
        }
        values.update(dict(environ if environ is not None else os.environ))
        values.update({key: value for key, value in (cli_overrides or {}).items() if value is not None})

        def get(name: str, default: Any = None, *legacy: str) -> Any:
            for key in (name, *legacy):
                if key in values and values[key] not in (None, ""):
                    return values[key]
            return default

        def path(name: str, default: Path | None = None) -> Path | None:
            raw = get(name, default)
            if raw in (None, ""):
                return None
            resolved = Path(str(raw))
            return resolved if resolved.is_absolute() else PROJECT_ROOT / resolved

        provider = str(get("SECAGENT_DATA_PROVIDER", "local"))
        state_dir = PROJECT_ROOT / "outputs"
        if provider != "local":
            state_dir = state_dir / "providers" / provider
        common_api_key = get("THREAT_AGENT_API_KEY", None, "SILICONFLOW_API_KEY")
        common_base_url = get("THREAT_AGENT_API_BASE", "https://api.siliconflow.cn/v1")
        common_provider = get("THREAT_AGENT_MODEL_PROVIDER", "openai")
        common_model_name = get("MODEL_NAME")
        common_context_window = get("MODEL_CONTEXT_WINDOW_TOKENS", 100000)
        common_reasoning_effort = get("MODEL_REASONING_EFFORT", None)
        disable_proxy = get("MODEL_DISABLE_PROXY", False)
        disable_tls_verify = get("MODEL_DISABLE_TLS_VERIFY", False)

        def model(role: str) -> ModelSettings:
            prefix = role.upper()
            return ModelSettings(
                api_key=get(f"{prefix}_MODEL_API_KEY", common_api_key),
                base_url=get(f"{prefix}_MODEL_API_BASE", common_base_url),
                provider=get(f"{prefix}_MODEL_PROVIDER", common_provider),
                model_name=get(f"{prefix}_MODEL_NAME", common_model_name),
                max_tokens=get(f"{prefix}_MODEL_MAX_TOKENS", 512),
                context_window_tokens=get(
                    f"{prefix}_MODEL_CONTEXT_WINDOW_TOKENS", common_context_window
                ),
                timeout_seconds=get(
                    f"{prefix}_MODEL_TIMEOUT_SECONDS",
                    get(f"{prefix}_MODEL_TIMEOUT", 240),
                ),
                max_retries=get(f"{prefix}_MODEL_MAX_RETRIES", 2),
                temperature=get(f"{prefix}_MODEL_TEMPERATURE", 0),
                reasoning_effort=get(
                    f"{prefix}_MODEL_REASONING_EFFORT", common_reasoning_effort
                ),
                disable_proxy=disable_proxy,
                disable_tls_verify=disable_tls_verify,
            )

        judgment_model = model("judgment")
        response_model = model("response")
        # Report generation reuses the judgment model identity, but is a heavy
        # single-shot JSON output that deserves its own (larger) timeout and
        # token budget. Only identity fields inherit from judgment.
        report_model = ModelSettings(
            api_key=judgment_model.api_key,
            base_url=judgment_model.base_url,
            provider=judgment_model.provider,
            model_name=judgment_model.model_name,
            max_tokens=get("REPORT_MODEL_MAX_TOKENS", 8192),
            context_window_tokens=get(
                "REPORT_MODEL_CONTEXT_WINDOW_TOKENS", common_context_window
            ),
            timeout_seconds=get(
                "REPORT_MODEL_TIMEOUT_SECONDS",
                get("REPORT_MODEL_TIMEOUT", 300),
            ),
            max_retries=get("REPORT_MODEL_MAX_RETRIES", judgment_model.max_retries),
            temperature=get("REPORT_MODEL_TEMPERATURE", 0),
            reasoning_effort=get("REPORT_MODEL_REASONING_EFFORT", common_reasoning_effort),
            disable_proxy=judgment_model.disable_proxy,
            disable_tls_verify=judgment_model.disable_tls_verify,
        )

        # 调查梳理只在开发阶段由人点按钮触发，可以用比调查更强的模型；
        # 不单独配置时沿用调查模型。
        review_model = ModelSettings(
            api_key=get("REVIEW_MODEL_API_KEY", judgment_model.api_key),
            base_url=get("REVIEW_MODEL_API_BASE", judgment_model.base_url),
            provider=get("REVIEW_MODEL_PROVIDER", judgment_model.provider),
            model_name=get("REVIEW_MODEL_NAME", judgment_model.model_name),
            max_tokens=get("REVIEW_MODEL_MAX_TOKENS", 32768),
            context_window_tokens=judgment_model.context_window_tokens,
            timeout_seconds=get("REVIEW_MODEL_TIMEOUT_SECONDS", 900),
            max_retries=get("REVIEW_MODEL_MAX_RETRIES", 1),
            temperature=0,
            reasoning_effort=get("REVIEW_MODEL_REASONING_EFFORT", common_reasoning_effort),
            disable_proxy=judgment_model.disable_proxy,
            disable_tls_verify=judgment_model.disable_tls_verify,
        )

        settings = cls(
            application=ApplicationSettings(
                default_tenant=get("THREAT_AGENT_DEFAULT_TENANT", "default"),
                memory_contract_prompt=get("MEMORY_CONTRACT_PROMPT", True),
                report_pipeline=get("REPORT_PIPELINE", "assembled"),
            ),
            checkpoint=CheckpointSettings(
                backend=get("THREAT_AGENT_CHECKPOINT_BACKEND", "sqlite"),
                path=path(
                    "THREAT_AGENT_CHECKPOINT_PATH",
                    state_dir / "checkpoint.sqlite",
                ),
            ),
            graph=GraphSettings(
                recursion_limit=get("THREAT_AGENT_GRAPH_RECURSION_LIMIT", 1000)
            ),
            judgment_budget=JudgmentBudgetSettings(
                max_iterations=get("JUDGMENT_MAX_ITERATIONS", 30),
                max_tool_calls=get("JUDGMENT_MAX_TOOL_CALLS", 60),
                max_total_tokens=get("JUDGMENT_MAX_TOTAL_TOKENS"),
                max_report_rejudgments=get(
                    "JUDGMENT_MAX_REPORT_REJUDGMENTS",
                    get("JUDGMENT_MAX_VERDICT_REPAIRS", 2),
                ),
            ),
            response_budget=ResponseBudgetSettings(
                max_iterations=get("RESPONSE_MAX_ITERATIONS", 3)
            ),
            knowledge=KnowledgeSettings(
                adapter=get("KNOWLEDGE_ADAPTER", "null"),
                reference_profile=get("KNOWLEDGE_REFERENCE_PROFILE", "standard"),
                attack_corpus_path=path("KNOWLEDGE_ATTACK_CORPUS", DEFAULT_ATTACK_CORPUS_PATH),
                timeout_seconds=get("KNOWLEDGE_TIMEOUT_SECONDS", 10.0),
            ),
            evidence_query=EvidenceQuerySettings(
                default_limit=get("EVIDENCE_QUERY_DEFAULT_LIMIT", 1000),
                max_limit=get("EVIDENCE_QUERY_MAX_LIMIT", 5000),
            ),
            archive=ArchiveSettings(
                min_span_rounds=get("ARCHIVE_MIN_SPAN_ROUNDS", 2),
                min_span_tokens=get("ARCHIVE_MIN_SPAN_TOKENS", 1000),
            ),
            recall=RecallSettings(
                max_archives=get("RECALL_MAX_ARCHIVES", 2),
                max_ids=get("RECALL_MAX_IDS", 3),
                probe_model_name=get("RECALL_PROBE_MODEL"),
                probe_max_calls=get("RECALL_PROBE_MAX_CALLS", 6),
                probe_max_opens=get("RECALL_PROBE_MAX_OPENS", 4),
                probe_max_steps=get("RECALL_PROBE_MAX_STEPS", 8),
                probe_answer_max_tokens=get("RECALL_PROBE_ANSWER_MAX_TOKENS", 800),
            ),
            judgment_model=judgment_model,
            response_model=response_model,
            report_model=report_model,
            review_model=review_model,
            demo=DemoSettings(
                data_store_path=path(
                    "DEMO_DATA_STORE_PATH", PROJECT_ROOT / "outputs" / "demo-reference.sqlite"
                ),
                runtime_store_path=path(
                    "DEMO_RUNTIME_STORE_PATH", state_dir / "investigation-runtime.sqlite"
                ),
                dataset_version=get("DEMO_DATASET_VERSION", "2026.08.1"),
                data_profile=get("DEMO_DATA_PROFILE", "l3-attribution-and-assets"),
                random_seed=get("DEMO_RANDOM_SEED", 20260811),
            ),
            presentation=PresentationSettings(
                host=get("THREAT_AGENT_API_HOST", "127.0.0.1"),
                port=get("THREAT_AGENT_API_PORT", 8000),
            ),
            observability=ObservabilitySettings(
                backend=get("OBSERVABILITY_BACKEND", "none"),
            ),
            workbench=WorkbenchSettings(
                data_provider=provider,
                provider_config=path("SECAGENT_PROVIDER_CONFIG"),
                tool_packs=tuple(x.strip() for x in str(get("SECAGENT_TOOL_PACKS", "")).split(",") if x.strip()),
                debug_enabled=get("WORKBENCH_DEBUG_ENABLED", True),
                alert_activity_store_path=path(
                    "WORKBENCH_ALERT_ACTIVITY_STORE_PATH",
                    PROJECT_ROOT / "outputs" / "alert-activities.sqlite",
                ),
            ),
            intake=IntakeSettings(
                enabled=get("THREAT_AGENT_INTAKE_ENABLED", False),
                interval_seconds=int(get("THREAT_AGENT_INTAKE_INTERVAL_SECONDS", 300)),
                max_runs_per_poll=int(get("THREAT_AGENT_INTAKE_MAX_RUNS_PER_POLL", 5)),
                alert_limit=int(get("THREAT_AGENT_INTAKE_ALERT_LIMIT", 50)),
                state_path=path(
                    "THREAT_AGENT_INTAKE_STATE_PATH",
                    state_dir / "intake-state.sqlite",
                ),
                host_ids=[
                    item.strip()
                    for item in str(get("THREAT_AGENT_INTAKE_HOSTS", "")).split(",")
                    if item.strip()
                ],
            ),
        )
        if settings.evidence_query.default_limit > settings.evidence_query.max_limit:
            raise ValueError("EVIDENCE_QUERY_DEFAULT_LIMIT cannot exceed EVIDENCE_QUERY_MAX_LIMIT")
        if settings.checkpoint.backend == "sqlite" and settings.checkpoint.path is None:
            raise ValueError("SQLite checkpoint backend requires THREAT_AGENT_CHECKPOINT_PATH")
        return settings

    def require_models(self) -> None:
        for role, model in (
            ("judgment", self.judgment_model),
            ("response", self.response_model),
        ):
            if model.api_key is None or not model.base_url or not model.model_name:
                raise RuntimeError(f"LLM mode requires API key, base URL and model name for {role}")


def build_chat_model(settings: ModelSettings):
    if settings.api_key is None or not settings.model_name:
        raise RuntimeError("Chat model configuration is incomplete")
    # trust_env=False makes the client ignore HTTP(S)_PROXY/ALL_PROXY so the
    # connection to the model endpoint is always direct; verify=False skips
    # TLS certificate verification (self-signed intranet endpoints). Timeout
    # and retries stay in effect: both are applied per-request by the SDK.
    needs_client = settings.disable_proxy or settings.disable_tls_verify
    http_client = (
        httpx.Client(
            trust_env=not settings.disable_proxy,
            verify=not settings.disable_tls_verify,
        )
        if needs_client
        else None
    )
    if settings.provider == "anthropic":
        from langchain_anthropic import ChatAnthropic

        kwargs = dict(
            model=settings.model_name,
            api_key=settings.api_key.get_secret_value(),
            base_url=settings.base_url,
            max_tokens=settings.max_tokens,
            temperature=settings.temperature,
            timeout=settings.timeout_seconds,
            max_retries=settings.max_retries,
        )
        if http_client is not None:
            kwargs["http_client"] = http_client
        # Structured output forces a tool choice, which thinking-mode rejects;
        # the investigation loop needs deterministic JSON, not reasoning.
        kwargs["thinking"] = {"type": "disabled"}
        return ChatAnthropic(**kwargs)
    http_async_client = (
        httpx.AsyncClient(
            trust_env=not settings.disable_proxy,
            verify=not settings.disable_tls_verify,
        )
        if needs_client
        else None
    )
    openai_kwargs = dict(
        model=settings.model_name,
        api_key=settings.api_key.get_secret_value(),
        base_url=settings.base_url,
        temperature=settings.temperature,
        max_tokens=settings.max_tokens,
        timeout=settings.timeout_seconds,
        max_retries=settings.max_retries,
        http_client=http_client,
        http_async_client=http_async_client,
    )
    if settings.reasoning_effort is not None:
        # Forwarded verbatim in the request body; OpenAI-compatible proxies of
        # always-thinking models use it as the only thinking throttle.
        openai_kwargs["extra_body"] = {"reasoning_effort": settings.reasoning_effort}
    return ChatOpenAI(**openai_kwargs)


def build_judgment_model(settings: AppSettings | None = None):
    loaded = settings or AppSettings.load()
    return build_chat_model(loaded.judgment_model)


def build_response_model(settings: AppSettings | None = None):
    loaded = settings or AppSettings.load()
    return build_chat_model(loaded.response_model)


def build_report_model(settings: AppSettings | None = None):
    loaded = settings or AppSettings.load()
    return build_chat_model(loaded.report_model)


def build_review_model(settings: AppSettings | None = None):
    loaded = settings or AppSettings.load()
    return build_chat_model(loaded.review_model)


def format_effective_settings(settings: AppSettings) -> str:
    """One-screen masked summary of the effective configuration.

    Values are compared against the pure built-in defaults; a trailing ``*``
    marks anything overridden via environment or .env, so "which value is
    actually in effect" is answerable at a glance. API keys are never shown.
    """

    defaults = AppSettings.load(
        environ={}, env_file=PROJECT_ROOT / "__no_such_env_file__"
    )

    def mark(label: str, value, default) -> str:
        suffix = "*" if value != default else ""
        return f"{label}={value}{suffix}"

    def key_mark(settings_obj, defaults_obj) -> str:
        state = "set" if settings_obj.api_key is not None else "unset"
        default_state = "set" if defaults_obj.api_key is not None else "unset"
        return f"key=<{state}>" + ("*" if state != default_state else "")

    jm, rm, dm = settings.judgment_model, settings.response_model, defaults.judgment_model
    lines = [
        "── 生效配置（* = 被 .env/环境变量覆盖，其余为默认值；密钥已脱敏）──",
        "[模型] "
        + "  ".join(filter(None, [
            mark("judgment", jm.model_name, dm.model_name),
            mark("response", rm.model_name, defaults.response_model.model_name),
            mark("base", jm.base_url, dm.base_url),
            key_mark(jm, dm),
            mark("window", jm.context_window_tokens, dm.context_window_tokens),
            mark("judgment_tokens", jm.max_tokens, dm.max_tokens),
            mark("response_tokens", rm.max_tokens, defaults.response_model.max_tokens),
            mark("no_proxy", jm.disable_proxy, dm.disable_proxy),
        ])),
        "[超时] "
        + "  ".join([
            mark("judgment", f"{jm.timeout_seconds:.0f}s", f"{dm.timeout_seconds:.0f}s"),
            mark("response", f"{rm.timeout_seconds:.0f}s", f"{defaults.response_model.timeout_seconds:.0f}s"),
            mark("report", f"{settings.report_model.timeout_seconds:.0f}s", f"{defaults.report_model.timeout_seconds:.0f}s"),
            mark("judgment_retry", jm.max_retries, dm.max_retries),
            mark("response_retry", rm.max_retries, defaults.response_model.max_retries),
        ]),
        "[预算] "
        + "  ".join([
            mark("iterations", settings.judgment_budget.max_iterations, defaults.judgment_budget.max_iterations),
            mark("tool_calls", settings.judgment_budget.max_tool_calls, defaults.judgment_budget.max_tool_calls),
            mark("planner_total_tokens", settings.judgment_budget.max_total_tokens, defaults.judgment_budget.max_total_tokens),
            mark("rejudgments", settings.judgment_budget.max_report_rejudgments, defaults.judgment_budget.max_report_rejudgments),
        ]),
        "[边界] "
        + "  ".join([
            mark("tenant", settings.application.default_tenant, defaults.application.default_tenant),
        ]),
        "[知识] "
        + "  ".join([
            mark("adapter", settings.knowledge.adapter, defaults.knowledge.adapter),
            mark("profile", settings.knowledge.reference_profile, defaults.knowledge.reference_profile),
            mark("timeout", f"{settings.knowledge.timeout_seconds:g}s", f"{defaults.knowledge.timeout_seconds:g}s"),
        ]),
        "[数据] "
        + "  ".join([
            mark("provider", settings.workbench.data_provider, "local"),
            mark("tool_packs", ",".join(settings.workbench.tool_packs) or "-", "-"),
        ]),
        "[演示] "
        + "  ".join([
            mark("dataset", settings.demo.dataset_version, defaults.demo.dataset_version),
            mark("profile", settings.demo.data_profile, defaults.demo.data_profile),
            mark("store", str(settings.demo.data_store_path), str(defaults.demo.data_store_path)),
        ]),
        "[服务] "
        + "  ".join([
            mark("host", settings.presentation.host, defaults.presentation.host),
            mark("port", settings.presentation.port, defaults.presentation.port),
        ]),
    ]
    return "\n".join(lines)
