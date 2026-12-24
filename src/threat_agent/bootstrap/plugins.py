"""Load only the named, installed packages. No directory scans or global registration."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from importlib import metadata

from ..judgment.application.tool_registry import ToolRegistry
from ..plugins.v1 import (
    API_VERSION, AlertBrowser, AlertQuery, DataProvider, PluginContext, ProviderData, Scope,
)


def _load(group: str, name: str, context: PluginContext):
    matches = tuple(metadata.entry_points(group=group, name=name))
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one installed {group} entry named {name!r}, found {len(matches)}")
    try:
        return matches[0].load()(context)
    except Exception:
        # Driver messages may contain DSNs and credentials.
        raise RuntimeError(f"Could not initialize {group} entry {name!r}") from None


@contextmanager
def installed_plugins(settings):
    config = settings.workbench
    context = PluginContext(settings.application.default_tenant, config.provider_config)
    if config.provider_config and not config.provider_config.is_file():
        raise ValueError("SECAGENT_PROVIDER_CONFIG does not point to a file")
    with ExitStack() as stack:
        provider = None
        tools = []
        if config.data_provider != "local":
            provider = _load("secagent.providers.v1", config.data_provider, context)
            if not isinstance(provider, DataProvider):
                raise TypeError("The provider factory must return a v1 DataProvider")
            if provider.close is not None:
                if not callable(provider.close):
                    raise TypeError("Provider close must be callable")
                stack.callback(provider.close)
            if provider.api_version != API_VERSION:
                raise ValueError(f"Unsupported provider API version: {provider.api_version}")
            if not isinstance(provider.data, ProviderData):
                raise TypeError("Missing investigation reads. Use SituationalAwarenessDataAdapter for partial sources")
            if not isinstance(provider.browser, AlertBrowser):
                raise TypeError("Missing provider browsing operations")
            tools.extend(provider.tools)
        for pack in config.tool_packs:
            tools.extend(_load("secagent.tools.v1", pack, context))
        yield provider, ToolRegistry(tools)


def check_provider(settings) -> str:
    """Probe read contracts without creating a case, polling or invoking a model."""
    from .external_events import ExternalEvents
    from .provider_check import describe

    with installed_plugins(settings) as (provider, registry):
        if provider is None:
            raise ValueError("Set SECAGENT_DATA_PROVIDER to an installed external provider")
        name = settings.workbench.data_provider
        events = ExternalEvents(name, settings.application.default_tenant, provider.data, provider.browser, None)
        cards, _ = events.read_cards(None, 1)
        sources = events.sources()
        summary = f"v1 · {name} · 业务工具 {len(registry.extensions)} 个 · 活动类型 {len(sources)} 个"
        if not cards:
            # 不知道该查哪台主机，逐类检查做不了
            return summary + " · 未返回告警，未验证详情和建案映射"
        page = provider.data.query_alerts(AlertQuery(
            tenant_id=settings.application.default_tenant, scope=Scope(host_ids=[]), limit=5))
        detail = "\n" + describe(provider.data, settings.application.default_tenant, page.records)
        card = cards[0]
        events.sources(card["event_id"])
        events.activities(card["event_id"], None, "", 1, 1)
        if card["blocked_reason"]:
            return summary + " · 详情读取通过 · " + card["blocked_reason"] + detail
        events.scene_alert(card["event_id"], card["alert_id"])
        return summary + " · 告警读取、详情、活动分页及建案映射通过" + detail
