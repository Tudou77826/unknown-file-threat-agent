"""Feature 17 workbench pages: design system, shared JS base, all templates.

Self-contained (no CDN, works air-gapped). Templates use __PLACEHOLDER__
tokens; routes.py substitutes rendered fragments. Shared JS provides
toast/confirm-modal/safeFetch/i18n/relative-time so no page relies on native
browser dialogs or naked fetch calls.
"""

from __future__ import annotations

import html as _html
import json as _json
import re as _re
from urllib.parse import quote

from . import eval_comparison, report_scene, skill_reader
from .workbench_layout import (RUN_LAYOUT_CSS, SHARED_LAYOUT_CSS,
                               SIDEBAR_EARLY_JS, SIDEBAR_JS)

VERDICT_ZH = {
    "confirmed_malicious": "确认恶意",
    "likely_malicious": "高度疑似恶意",
    "suspicious": "存在可疑行为",
    "insufficient_evidence": "证据不足",
    "likely_benign": "倾向良性",
    "benign": "确认良性",
}

VERDICT_PILL = {
    "confirmed_malicious": "bad",
    "likely_malicious": "bad",
    "suspicious": "warn",
    "insufficient_evidence": "muted",
    "likely_benign": "ok",
    "benign": "ok",
}

STATUS_ZH = {
    "queued": "排队中", "running": "调查中", "awaiting_approval": "待审批",
    "completed": "已完成", "failed": "失败",
}
STATUS_PILL = {
    "queued": "info", "running": "warn", "awaiting_approval": "violet",
    "completed": "ok", "failed": "bad",
}

ACTION_ZH = {
    "run_created": "创建运行", "run_completed": "运行完成", "run_failed": "运行失败",
    "run_interrupted": "运行中断", "run_replayed": "运行重放", "tool_invoked": "工具调用",
    "knowledge_consulted": "知识咨询", "report_published": "报告发布",
    "approval_requested": "请求审批", "approval_decided": "审批决策",
    "debug_resumed": "调试重放",
    "intake_alert_accepted": "告警自动接入",
    "demo_approval_decided": "审批决策",
}

ACTION_TYPES_ZH = {
    "isolate_host": "隔离受影响主机", "preserve_evidence": "保全调查证据",
    "block_endpoint": "阻断恶意端点", "terminate_process": "终止恶意进程",
    "remove_persistence": "移除持久化配置", "monitor": "加强监控",
    "collect_more_data": "补充取证后再研判",
    "manual_review": "转人工复核",
    "re_run_analysis": "重新运行分析",
}

# --------------------------------------------------------------- display map
# Single translation gate: templates and API payloads must never render raw
# model/enum values. Everything user-visible goes through these maps.

PROFILE_ZH = {
    "l0-alert-only": "仅告警核实（L0）",
    "l1-process-context": "进程上下文（L1）",
    "l2-behavior-telemetry": "行为遥测（L2）",
    "l3-attribution-and-assets": "溯源与资产（L3）",
}

DATASET_ZH = {
    "c2-malicious-reference": "C2 恶意样本",
    "c2-benign-reference": "C2 良性对照",
}

STAGE_ZH = {
    "queued": "排队中", "initializing": "接入", "investigating": "调查中",
    "judgment": "研判", "reporting": "报告", "approval": "待审批",
    "response_advisory": "处置建议", "publishing": "发布", "published": "已发布",
    "advised": "已处置", "intake": "接入", "plan": "规划", "execute": "执行",
    "gate": "证据门", "compose": "报告", "advise": "处置", "done": "完成",
    "completed": "已完成", "failed": "失败",
    "__start__": "流程起点",
    "run_judgment": "执行调查研判",
    "route_after_judgment": "研判后路由",
    "publish_judgment": "发布研判报告",
    "run_response_advisory": "生成处置建议",
    "route_after_response": "处置后路由",
    "approve_response": "人工审批处置",
    "finalize": "收尾归档",
}

MIDDLEWARE_ZH = {
    "BudgetMiddleware": ("预算护栏", "限制轮次、工具调用与 Token 上限"),
    "SummarizationMiddleware": ("上下文压缩", "超长历史自动摘要归档"),
    "ReducerMiddleware": ("结果裁减", "裁减超大工具返回防溢出"),
    "BoundaryMiddleware": ("边界校验", "校验主机、时间窗与工具权限"),
    "SafetyNetMiddleware": ("安全兜底", "异常捕获与防死循环保护"),
    "ToolHygieneMiddleware": ("参数清洗", "规范化与清洗工具入参"),
}

TOOL_ZH = {
    "query_process_activities": "进程与命令",
    "query_network_activities": "网络连接",
    "query_socket_activities": "网络收发",
    "query_file_activities": "文件变更",
    "query_service_activities": "系统服务",
    "query_package_activities": "软件包来源",
    "query_asset_activities": "资产基线",
    "query_extension_activities": "扩展记录",
    "query_file_contents": "文件内容",
    "search_entities": "实体查询",
    "explore_entity": "实体关联探索",
    "get_raw_records": "原始记录",
    "calculate_activity_metrics": "活动统计",
    "lookup_attack_technique": "查询攻击技术库",
    "consult_judgment_experience": "查询研判经验",
    "interpret_telemetry_field": "解析遥测字段",
    "load_skill": "加载调查技能",
}

KIND_ZH = {
    "run": "启动", "graph": "编排", "thinking": "推理", "decision": "决策",
    "tool": "查询", "tool_error": "查询被拒", "context": "上下文",
    "model_input": "模型输入", "model_output": "模型输出",
    "validation": "发布校验", "repair": "重新研判", "report": "报告",
    "verdict": "结论", "response": "处置建议", "approval": "审批",
    "knowledge": "知识检索", "skill": "调查技能", "result": "结果", "complete": "完成",
    "round": "调查轮次", "gate": "预算与门槛", "error": "错误",
}

KNOWLEDGE_STATUS_ZH = {
    "available": "已命中", "empty": "无结果", "not_configured": "未配置",
    "permission_denied": "无权限", "timeout": "超时", "degraded": "降级", "error": "异常",
}

APPROVAL_CLASS_ZH = {
    "security_lead": "需安全负责人审批",
    "isolation_required": "需审批后隔离",
    "business_owner": "需业务负责人确认",
    "operator": "需运维执行确认",
    "recommended": "建议执行",
    "none": "无需审批",
}

DENY_REASON_ZH = {
    "reference_not_authorized": "引用了本次未授权的数据",
    "host_out_of_scope": "主机超出授权范围",
    "time_out_of_scope": "时间超出授权窗口",
    "budget_exhausted": "调查预算耗尽",
    "tool_not_allowed": "该工具不在此场景授权",
}

PUBLICATION_ZH = {
    "grounded": "证据充分发布",
    "fallback": "证据不足兜底",
}

PLAN_STATUS_ZH = {
    "recommended": "建议执行",
    "approval_required": "需人工审批",
    "insufficient_context": "上下文不足",
    "rejected": "未批准",
}


def profile_zh(profile_id: str) -> str:
    if not profile_id:
        return "—"
    return PROFILE_ZH.get(profile_id, profile_id)


def dataset_zh(dataset_id: str) -> str:
    if not dataset_id or dataset_id == "alert_json":
        return "手工告警"
    return DATASET_ZH.get(dataset_id, dataset_id)


def stage_zh(stage: str) -> str:
    return STAGE_ZH.get(stage, stage or "—")


def tool_zh(tool: str) -> str:
    if not tool or tool == "—":
        return "—"
    return TOOL_ZH.get(tool, tool)


def kind_zh(kind: str) -> str:
    return KIND_ZH.get(kind, kind)


RESOURCE_ZH = {
    "investigation_run": "调查任务",
    "tool": "数据查询",
    "knowledge": "知识检索",
    "report": "研判报告",
    "response_plan": "处置方案",
    "checkpoint": "回溯点",
    "approval": "审批决策",
    "audit": "审计记录",
}

SOURCE_CATEGORY_ZH = {
    "analyst_judgment_experience": "研判经验库",
    "attack_technique": "攻击技术库",
    "telemetry_field_manual": "遥测字段手册",
    "response_playbook": "处置手册",
    "org_sop": "组织处置规程",
    "responder_experience": "响应经验库",
    "historical_case": "历史案件",
}


def resource_zh(value: str) -> str:
    return RESOURCE_ZH.get(value, value)


# 咨询入口 → 面板标题；baseline 是固定基线节点，其余是按需知识工具。
KNOWLEDGE_ENTRY_ZH = {
    "baseline": "基线检索（研判指引）",
}


_KNOWLEDGE_STATUS_PILL = {
    "available": "ok", "degraded": "warn", "timeout": "warn",
    "error": "bad", "permission_denied": "bad",
}


def _clean_knowledge_title(kid: str, title: str) -> str:
    """Strip trailing parentheticals that duplicate the leading knowledge_id."""
    text = title.strip()
    if not kid or not text:
        return text
    escaped_id = _re.escape(kid)
    # Remove trailing "(..., T1568)" or "（..., T1568）" or "（T1095）" since kid is already shown as a badge.
    cleaned = _re.sub(r"\s*[（(][^（()）]*?" + escaped_id + r"\s*[）)]\s*$", "", text).strip()
    return cleaned or text


def middleware_stack_html(middlewares: list[str], triggers: dict[str, int] | None = None) -> str:
    """Render middleware pipeline with Chinese labels, roles, and trigger counts."""
    if not middlewares:
        return "<p class='muted'>本次运行未记录中间件栈信息</p>"
    counts = triggers or {}
    nodes: list[str] = []
    for mw in middlewares:
        zh, desc = MIDDLEWARE_ZH.get(mw, (mw, "运行时中间件"))
        hit = int(counts.get(mw) or 0)
        badge = (
            f"<span class='mw-hit warn'>触发 {hit} 次</span>"
            if hit > 0 else "<span class='mw-hit ok'>正常</span>"
        )
        nodes.append(
            "<div class='mw-node' title='" + _html.escape(f"{mw}：{desc}", quote=True) + "'>"
            "<div class='mw-top'><b>" + _html.escape(zh) + "</b>" + badge + "</div>"
            "<div class='mw-desc'>" + _html.escape(desc) + "</div>"
            "<div class='mw-raw'>" + _html.escape(mw) + "</div>"
            "</div>"
        )
    return "<div class='mw-flow'>" + "<span class='mw-arrow' aria-hidden='true'>→</span>".join(nodes) + "</div>"


def knowledge_card_html(item) -> str:
    """知识面板卡片：哪个入口、状态、命中了哪些条目。

    事件明细带 items（knowledge_id/version/title，不含正文）时列出命中
    条目；旧运行的明细没有 items，回退到翻译后的消息行，不编造内容。
    """

    detail = getattr(item, "detail", None) or {}
    entry = str(detail.get("entry") or detail.get("tool_name") or "")
    if entry in KNOWLEDGE_ENTRY_ZH:
        label = KNOWLEDGE_ENTRY_ZH[entry]
    elif entry:
        label = tool_zh(entry)
    else:
        label = "知识咨询"
    status = str(detail.get("status") or "")
    status_label = KNOWLEDGE_STATUS_ZH.get(status, status or "未知")
    status_pill = _KNOWLEDGE_STATUS_PILL.get(status, "muted")
    hit_items = [
        hit for hit in (detail.get("items") or [])
        if isinstance(hit, dict) and hit.get("knowledge_id")
    ]
    parts = [
        "<div class='know'><div class='know-head'><b>" + _html.escape(label) + "</b> "
        f"<span class='pill {status_pill}'>{_html.escape(status_label)}</span>"
        + (f" <span class='muted'>命中 {len(hit_items)} 条</span>" if hit_items else "")
        + "</div>"
    ]
    if hit_items:
        for hit in hit_items[:6]:
            kid = str(hit.get("knowledge_id") or "")
            raw_title = str(hit.get("title") or "")
            clean_title = _clean_knowledge_title(kid, raw_title)
            parts.append(
                "<div class='know-item'><span class='know-id mono'>"
                + _html.escape(kid) + "</span><span class='know-title'>"
                + _html.escape(clean_title) + "</span></div>"
            )
        if len(hit_items) > 6:
            parts.append(f"<div class='know-item muted'>… 共 {len(hit_items)} 条</div>")
    else:
        summary = str(getattr(item, "summary", "") or "")
        parts.append(
            "<div class='muted'>" + _html.escape(translate_knowledge_message(summary)) + "</div>"
        )
    for note in (detail.get("limitations") or [])[:2]:
        parts.append("<div class='know-note'>" + _html.escape(str(note)) + "</div>")
    parts.append("</div>")
    return "".join(parts)


def translate_knowledge_message(message: str) -> str:
    """Turn '知识咨询 lookup_attack_technique 完成: available' into a human
    sentence. Unknown shapes are returned unchanged (never fabricate)."""

    if not message:
        return message
    text = message
    for tool, label in TOOL_ZH.items():
        text = text.replace(tool, label)
    for status, label in KNOWLEDGE_STATUS_ZH.items():
        text = text.replace(status, label)
    for token in ("知识咨询", "知识检索："):
        text = text.replace(token, "")
    text = text.replace("完成:", " ").replace("完成：", " ")
    text = text.replace("基线知识检索", "基线检索")
    return " ".join(text.split())


# Legacy/internal strings that predate the display gate and are already
# persisted in the audit ledger: translated at display time so old records read
# the same as new ones.
LEGACY_TEXT_ZH = {
    "framework-middleware": "",
    "persistent-demo-run-service": "",
    "demo_approval_decided": "审批决策",
    "reference-demo-policy": "内置策略",
    "InterfaceError": "数据存储访问冲突",
    "DataAccessError": "数据引用无效",
    "APITimeoutError": "模型服务超时",
    "APIConnectionError": "模型服务连接失败",
    "演示策略不批准执行高影响处置": "内置策略未批准高影响处置",
}

for _tool, _label in TOOL_ZH.items():
    LEGACY_TEXT_ZH[_tool] = _label
for _status, _label in KNOWLEDGE_STATUS_ZH.items():
    LEGACY_TEXT_ZH[_status] = _label


def display_summary(text: str) -> str:
    """Final scrubbing pass for any operator-visible summary string."""

    if not text:
        return text
    out = text
    for raw, label in LEGACY_TEXT_ZH.items():
        out = out.replace(raw, label)
    out = out.replace("（）", "").replace("()", "")
    return " ".join(out.split())


def approval_class_zh(value) -> str:
    if not value:
        return "按策略执行"
    return APPROVAL_CLASS_ZH.get(str(value), str(value))


def approval_card_html(pending, inline: bool = False) -> str:
    """Shared four-state approval decision card: rendered on the approval desk
    and inline inside the live investigation view (no page jump)."""

    run_id = _html.escape(pending.run_id)
    plan = pending.plan or {}
    actions = plan.get("actions") or []
    action_html = "".join(
        "<div class='action-item'><b>"
        + _html.escape(ACTION_TYPES_ZH.get(a.get("action_type"), a.get("action_type") or "动作"))
        + "</b> <span class='pill info'>"
        + _html.escape(approval_class_zh(a.get("approval_class")))
        + "</span><br>" + _html.escape(a.get("rationale") or "")
        + "<br><span class='muted'>业务影响："
        + _html.escape(a.get("expected_impact") or "待评估") + "</span></div>"
        for a in actions
    ) or "<p class='muted'>该处置方案未包含具体动作</p>"
    plan_json = _html.escape(_json.dumps(plan, ensure_ascii=False))
    # Inline use sits inside the live investigation column: keep the decision
    # surface but drop the outer card chrome so it reads as part of the stream.
    card_class = "approval-card inline" if inline else "card approval-card"
    actions_json = _html.escape(_json.dumps(actions, ensure_ascii=False, indent=1))
    return (
        f"<div class='{card_class}' id='approval-{run_id}'>"
        "<h2>等待你的审批 <span class='hint'>处置动作由你确认后进入执行队列；本系统不自动执行生产动作</span></h2>"
        f"<p class='muted' style='margin:0 0 8px'>案件 <span class='mono'>{_html.escape(pending.case_id)}</span></p>"
        + action_html
        + f"<textarea id='planbase-{run_id}' style='display:none'>{plan_json}</textarea>"
        + "<details style='margin-top:10px'><summary class='muted'>调整处置动作（高级）</summary>"
        + f"<textarea id='plan-{run_id}'>{actions_json}</textarea></details>"
        + "<div style='display:flex;gap:8px;margin-top:12px;align-items:center;flex-wrap:wrap'>"
        + f"<input id='by-{run_id}' placeholder='审批人' style='width:130px' value='值班分析师'>"
        + f"<input id='cm-{run_id}' placeholder='驳回意见（驳回必填）' style='flex:1;min-width:180px'>"
        + f"<button class='btn' onclick=\"decideApproval('{run_id}','accept')\">批准执行</button>"
        + f"<button class='btn ghost' onclick=\"decideApproval('{run_id}','edit')\">调整后批准</button>"
        + f"<button class='btn warn' onclick=\"decideApproval('{run_id}','respond')\">驳回</button>"
        + f"<button class='btn ghost' onclick=\"decideApproval('{run_id}','ignore')\" "
        "title='放弃本次处置方案并关闭该调查'>搁置</button></div>"
        + "<p class='muted' style='margin:8px 0 0;font-size:11.5px'>"
        "批准＝按方案执行 · 调整后批准＝修改动作后执行 · 驳回＝说明理由退回 · 搁置＝放弃本方案并关闭调查</p>"
        + "</div>"
    )


CSS = """
:root{
  --bg:#f5f6fa;--surface:#ffffff;--ink:#0f172a;--muted:#64748b;--line:#e8eaf0;
  --accent:#0f766e;--accent-soft:#ccfbf1;--sidebar:#0a161c;--sidebar-ink:#c4d4d2;
  --grad:linear-gradient(135deg,#0d9488 0%,#0f766e 100%);
  --ok:#16a34a;--ok-soft:#dcfce7;--warn:#d97706;--warn-soft:#fef3c7;
  --bad:#dc2626;--bad-soft:#fee2e2;--info:#0e7490;--info-soft:#cffafe;
  --violet:#7c3aed;--violet-soft:#ede9fe;
  --r-sm:8px;--r-md:12px;--r-lg:16px;--r-xs:6px;--radius:14px;
  --shadow:0 1px 2px rgba(15,23,42,.05),0 10px 30px rgba(15,23,42,.06);
  --shadow-lift:0 4px 12px rgba(13,148,136,.14),0 18px 44px rgba(15,23,42,.10);
}
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{font:13.5px/1.65 "MiSans","PingFang SC","Microsoft YaHei UI",system-ui,sans-serif;background:var(--bg);color:var(--ink);display:flex}
a{color:var(--accent);text-decoration:none}a:hover{color:#0f766e;text-decoration:underline}
:focus-visible{outline:2px solid #2dd4bf;outline-offset:1px;border-radius:var(--r-xs)}
.sidebar{width:222px;flex:0 0 222px;background:linear-gradient(180deg,#0a161c 0%,#0d2430 100%);color:var(--sidebar-ink);display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.brand{padding:18px 18px 14px;border-bottom:1px solid rgba(255,255,255,.06);display:flex;align-items:center;gap:11px}
.logo-chip{width:36px;height:36px;flex:0 0 36px;border-radius:var(--r-md);background:var(--grad);display:flex;align-items:center;justify-content:center;box-shadow:0 4px 14px rgba(13,148,136,.45)}
.logo-chip svg{width:19px;height:19px}
.brand .name{line-height:1.25}
.brand b{font-size:14.5px;color:#fff;letter-spacing:.02em;display:block}
.brand span{font-size:9.5px;color:#7ca39d;letter-spacing:.12em}
.nav{padding:10px 10px;flex:1}
.nav .sep{padding:14px 10px 4px;font-size:10px;letter-spacing:.14em;color:#5f7d78}
.nav a{display:flex;align-items:center;gap:10px;padding:9px 12px;margin:2px 0;color:var(--sidebar-ink);font-size:13px;border-radius:var(--r-sm);transition:background .15s,color .15s}
.nav a:hover{background:rgba(255,255,255,.06);color:#fff}
.nav a.active{background:linear-gradient(135deg,rgba(13,148,136,.32),rgba(8,145,178,.16));color:#fff;font-weight:600;box-shadow:inset 0 0 0 1px rgba(45,212,191,.35)}
.nav a .ico{width:17px;height:17px;display:flex;align-items:center;justify-content:center;color:#84a8a3}
.nav a.active .ico,.nav a:hover .ico{color:#99f6e4}
.nav a .ico svg{width:16px;height:16px}
.nav a .count{margin-left:auto;background:linear-gradient(135deg,#f43f5e,#ef4444);color:#fff;border-radius:999px;font-size:10px;padding:1px 7px;font-weight:700}
.nav a.soon{opacity:.45}
.nav a.soon::after{content:"Soon";margin-left:auto;font-size:9px;color:#648a84;border:1px solid #24413e;border-radius:var(--r-xs);padding:0 4px}
.foot{padding:12px 18px;border-top:1px solid rgba(255,255,255,.06);font-size:11px;color:#5f7d78}
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{display:flex;justify-content:space-between;align-items:center;padding:13px 28px;background:rgba(255,255,255,.82);backdrop-filter:blur(10px);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
.topbar h1{font-size:17px;margin:0;font-weight:700;letter-spacing:-.01em}
.topbar .sub{font-size:12px;color:var(--muted)}
.content{padding:20px 28px 60px;flex:1}
.hero{border-radius:16px;background:linear-gradient(120deg,#0f766e 0%,#0d9488 55%,#0891b2 100%);color:#fff;padding:20px 24px;margin-bottom:18px;box-shadow:0 12px 34px rgba(13,148,136,.32);display:flex;justify-content:space-between;align-items:center;gap:18px;flex-wrap:wrap}
.hero h2{margin:0 0 4px;font-size:18px;font-weight:700;letter-spacing:-.01em}
.hero p{margin:0;font-size:12.5px;opacity:.88}
.hero .chips{display:flex;gap:8px;flex-wrap:wrap}
.hero .chip{background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.28);color:#fff;border-radius:999px;padding:6px 14px;font-size:12px;font-weight:600;cursor:pointer;transition:background .15s}
.hero .chip:hover{background:rgba(255,255,255,.30)}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);padding:16px 18px;margin-bottom:16px;transition:box-shadow .2s}
.card:hover{box-shadow:var(--shadow-lift)}
.card h2{font-size:14px;margin:0 0 10px;font-weight:600;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.card h2 .hint{font-weight:400;font-size:11px;color:var(--muted)}
.grid{display:grid;gap:14px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin-bottom:16px}
.kpi{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px;box-shadow:var(--shadow)}
.kpi .top{display:flex;align-items:center;gap:10px}
.kpi .chip-ico{width:36px;height:36px;flex:0 0 36px;border-radius:var(--r-sm);display:flex;align-items:center;justify-content:center}
.kpi .chip-ico.indigo{background:var(--accent-soft);color:var(--accent)}
.kpi .chip-ico.green{background:var(--ok-soft);color:var(--ok)}
.kpi .chip-ico.red{background:var(--bad-soft);color:var(--bad)}
.kpi .chip-ico.violet{background:var(--violet-soft);color:var(--violet)}
.kpi .chip-ico svg{width:17px;height:17px}
.kpi small{color:var(--muted);font-size:11px}
.kpi b{font-size:21px;font-weight:800;display:block;line-height:1.3}
.pill{display:inline-flex;align-items:center;gap:5px;padding:2px 10px;border-radius:999px;font-size:11.5px;font-weight:700;white-space:nowrap}
td .pill{vertical-align:middle}
/* Table spec: primary column never wraps; ids render short with full value on hover. */
td,th{overflow-wrap:normal}
.id-short{font:11.5px/1.5 "JetBrains Mono",Consolas,monospace;color:var(--ink);white-space:nowrap}
.id-short:hover{text-decoration:underline}
.token-cell{font:11.5px/1.5 "JetBrains Mono",Consolas,monospace;white-space:nowrap;color:var(--ink)}
.token-cell small{display:block;color:var(--muted);font-size:10px}
.pill::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.pill.ok{background:var(--ok-soft);color:var(--ok)}.pill.bad{background:var(--bad-soft);color:var(--bad)}
.pill.warn{background:var(--warn-soft);color:var(--warn)}.pill.info{background:var(--info-soft);color:var(--info)}
.pill.violet{background:var(--violet-soft);color:var(--violet)}.pill.muted{background:#f3f4f6;color:var(--muted)}
.mono{font-family:"JetBrains Mono",Consolas,monospace;font-size:12px}
.muted{color:var(--muted)}
.btn{display:inline-flex;align-items:center;gap:6px;border:0;background:var(--grad);color:#fff;padding:8px 18px;border-radius:var(--r-sm);font-weight:600;font-size:13px;cursor:pointer;box-shadow:0 4px 14px rgba(13,148,136,.30);transition:transform .15s,box-shadow .15s}
.btn:hover{transform:translateY(-1px);box-shadow:0 7px 20px rgba(13,148,136,.40)}
.btn.ghost{background:var(--surface);color:var(--accent);border:1px solid #99f6e4;box-shadow:none}
.btn.small{padding:3px 11px;font-size:12px;border-radius:var(--r-xs)}
.btn.warn{background:var(--surface);color:var(--bad);border-color:var(--bad);box-shadow:none}
.btn:disabled{opacity:.5;cursor:default}
input,select,textarea{font:inherit;border:1px solid var(--line);border-radius:var(--r-sm);padding:8px 11px;background:var(--surface);width:100%;transition:border .15s,box-shadow .15s}
input:focus,select:focus,textarea:focus{outline:none;border-color:#5eead4;box-shadow:0 0 0 3px var(--accent-soft)}
textarea{font:12px/1.55 Consolas,monospace;min-height:110px}
label{font-size:12px;color:var(--muted);display:block;margin:8px 0 4px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-size:11px;color:var(--muted);font-weight:600;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:9px 10px;border-bottom:1px solid #f1f2f6;vertical-align:middle}
tr:hover td{background:#f2fbfa}
.banner{display:flex;align-items:center;gap:10px;border-radius:var(--radius);padding:10px 16px;margin-bottom:16px;font-weight:600;font-size:13px}
.banner.violet{background:var(--violet-soft);border:1px solid #ddd6fe;color:var(--violet)}
.banner.red{background:var(--bad-soft);border:1px solid #fecaca;color:var(--bad)}
.banner.amber{background:var(--warn-soft);border:1px solid #fde68a;color:#92400e}
.layout3{display:grid;grid-template-columns:250px minmax(0,1fr) 300px;gap:16px;align-items:start}
@media(max-width:1100px){.layout3{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,1fr)}}
.metric{padding:7px 0;border-bottom:1px solid #f1f2f6;font-size:12px}
.metric small{color:var(--muted);display:block}.metric b{font-size:13px;word-break:break-all}
.round{position:relative;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:12px 16px;margin:0 0 12px 22px;box-shadow:var(--shadow)}
.round::before{content:"";position:absolute;left:-17px;top:18px;width:10px;height:10px;border-radius:50%;background:var(--grad);box-shadow:0 0 0 3px var(--accent-soft)}
.rounds{position:relative}
.rounds::before{content:"";position:absolute;left:6px;top:8px;bottom:8px;width:2px;background:var(--line)}
.round h3{margin:0 0 4px;font-size:13px;color:var(--accent)}
.obs{margin:0 0 8px;font-weight:600;font-size:13.5px}
details.entry{border:1px solid var(--line);border-radius:var(--r-sm);background:#fbfbfd;margin:6px 0;padding:6px 10px;font-size:12px}
details.entry summary{cursor:pointer;display:flex;gap:8px;align-items:baseline}
.tag{font:700 10px/1.6 Consolas,monospace;color:#0f766e;background:#ccfbf1;border-radius:var(--r-xs);padding:1px 7px;white-space:nowrap}
.tag.tool{background:var(--ok-soft);color:var(--ok)}.tag.tool_error{background:var(--bad-soft);color:var(--bad)}
.tag.validation{background:var(--warn-soft);color:var(--warn)}.tag.knowledge{background:#ecfdf5;color:var(--ok)}
.tag.skill{background:var(--violet-soft);color:var(--violet)}
.tag.debug{background:var(--violet-soft);color:var(--violet)}
details.entry pre{white-space:pre-wrap;overflow-wrap:anywhere;font:11px/1.55 Consolas,monospace;color:#374151;max-height:240px;overflow:auto;margin:6px 0 2px}
.refs{color:var(--muted);font-size:11px;margin-top:3px}
.evref{margin-right:8px}
.wf{height:6px;border-radius:var(--r-xs);background:var(--info-soft);margin:3px 0 2px;position:relative}
.wf i{position:absolute;left:0;top:0;height:100%;border-radius:var(--r-xs);background:linear-gradient(90deg,#0d9488,#0891b2);opacity:.8;min-width:2px}
.know{font-size:12px;border-left:3px solid var(--ok);padding:5px 9px;margin:6px 0;background:var(--surface);border-radius:0 8px 8px 0}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin:6px 0}
.form-grid label{display:flex;flex-direction:column;gap:5px;font-size:12px;color:var(--muted)}
.form-grid input,.form-grid select{padding:7px 10px;border:1px solid var(--line);border-radius:var(--r-sm);font-size:13px;background:#fff;color:var(--ink)}
.form-checks{display:flex;gap:18px;flex-wrap:wrap;margin:10px 0 0}
.form-checks label.chk{display:flex;align-items:center;gap:6px;font-size:13px;color:var(--ink);cursor:pointer}
.know-head{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px}
.know-item{padding:2px 0 2px 4px;line-height:1.5;word-break:break-all}
.know-note{padding:2px 0 2px 4px;color:var(--muted);line-height:1.4}
.livecard{border:1px solid #99f6e4;background:var(--accent-soft);padding:6px 10px;margin:6px 0;font-size:12px;border-radius:var(--r-sm);animation:fade .3s ease}
@keyframes fade{from{opacity:0;transform:translateY(4px)}}
.tabpane{display:none}.tabpane.on{display:block}
.cp{border:1px solid var(--line);border-radius:var(--r-sm);background:var(--surface);padding:7px 10px;margin:6px 0;font-size:11.5px}
.cp .row{display:flex;justify-content:space-between;gap:8px;align-items:center}
.cp .mono{color:var(--muted);font-size:10px}
.ev{border:1px solid var(--line);border-radius:var(--r-sm);background:#fbfbfd;padding:7px 10px;margin:7px 0;font-size:11.5px}
.ev pre{white-space:pre-wrap;overflow-wrap:anywhere;font:10.5px/1.5 Consolas,monospace;max-height:220px;overflow:auto;margin:4px 0 0}
.verdict{display:flex;align-items:center;gap:12px;margin:4px 0 8px}
.verdict .lvl{font-size:20px;font-weight:800}
.lvl.confirmed_malicious,.lvl.likely_malicious{color:var(--bad)}
.lvl.suspicious{color:var(--warn)}.lvl.insufficient_evidence{color:var(--muted)}
.lvl.likely_benign,.lvl.benign{color:var(--ok)}
.report-sec{font-size:12px;margin-top:8px}
.report-sec h4{font-size:11px;color:var(--muted);margin:10px 0 4px;font-weight:600}
.action-item{border-left:3px solid var(--accent);border-radius:0 9px 9px 0;background:#fbfbfd;padding:7px 10px;margin:6px 0;font-size:12px}
.fallback-warn{background:var(--warn-soft);border:1px solid #fde68a;color:#92400e;border-radius:var(--r-sm);padding:8px 12px;font-size:12px;margin:6px 0}
.empty{display:flex;flex-direction:column;align-items:center;gap:8px;padding:36px 20px;text-align:center}
.empty .ico{width:46px;height:46px;border-radius:var(--r-lg);background:var(--accent-soft);color:var(--accent);
  display:flex;align-items:center;justify-content:center}
.empty .ico svg{width:22px;height:22px}
.empty b{font-size:14px}.empty p{margin:0;font-size:12.5px;color:var(--muted);max-width:460px}
.errbar{display:flex;align-items:center;gap:10px;background:var(--bad-soft);border:1px solid #fecaca;
  color:var(--bad);border-radius:var(--radius);padding:10px 14px;margin-bottom:12px;font-size:12.5px}
.skel{height:14px;border-radius:var(--r-xs);background:linear-gradient(90deg,#eef0f3 25%,#f6f7f8 37%,#eef0f3 63%);background-size:400% 100%;animation:sk 1.2s ease infinite;margin:8px 0}
@keyframes sk{0%{background-position:100% 0}100%{background-position:0 0}}
#toasts{position:fixed;right:18px;bottom:18px;z-index:99;display:flex;flex-direction:column;gap:8px}
.toast{background:#0f172a;color:#f9fafb;border-radius:var(--r-md);padding:10px 16px;font-size:13px;box-shadow:var(--shadow-lift);animation:fade .25s ease;max-width:420px}
.toast.ok{background:linear-gradient(135deg,#065f46,#059669)}.toast.bad{background:linear-gradient(135deg,#7f1d1d,#dc2626)}
#modal{position:fixed;inset:0;background:rgba(15,23,42,.45);backdrop-filter:blur(3px);z-index:98;display:none;align-items:center;justify-content:center}
#modal.on{display:flex}
#modal .box{background:var(--surface);border-radius:var(--r-lg);padding:20px 22px;max-width:460px;width:92%;box-shadow:0 24px 70px rgba(0,0,0,.32)}
#modal h3{margin:0 0 8px;font-size:15px}#modal p{margin:0 0 14px;font-size:13px;color:var(--muted)}
#modal .row{display:flex;gap:8px;justify-content:flex-end}
.pager{display:flex;gap:6px;align-items:center;margin-top:10px;font-size:12px;color:var(--muted)}
.pager button{border:1px solid var(--line);background:var(--surface);border-radius:var(--r-xs);padding:2px 9px;cursor:pointer;font-size:12px}
.pager button:disabled{opacity:.4;cursor:default}
/* ---------- report & response plan ---------- */
.verdict-hero{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;
  border-radius:var(--r-md);padding:16px 18px;margin:0 0 14px;border:1px solid var(--line);
  border-left:5px solid var(--muted);background:linear-gradient(90deg,#fbfbfd,#fff)}
.verdict-hero.bad{border-left-color:var(--bad);background:linear-gradient(90deg,var(--bad-soft),#fff 70%)}
.verdict-hero.warn{border-left-color:var(--warn);background:linear-gradient(90deg,var(--warn-soft),#fff 70%)}
.verdict-hero.ok{border-left-color:var(--ok);background:linear-gradient(90deg,var(--ok-soft),#fff 70%)}
.verdict-hero .vh-label{display:block;font-size:11px;letter-spacing:.1em;color:var(--muted);margin-bottom:2px}
.verdict-hero .vh-level{font-size:26px;font-weight:800;line-height:1.15}
.vh-level.confirmed_malicious,.vh-level.likely_malicious{color:var(--bad)}
.vh-level.suspicious{color:var(--warn)}
.vh-level.likely_benign,.vh-level.benign{color:var(--ok)}
.vh-level.insufficient_evidence{color:var(--muted)}
.verdict-hero .vh-side{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.report-sec h4{font-size:12.5px;color:var(--ink);margin:18px 0 8px;display:flex;align-items:center;gap:8px}
.report-sec h4 .bar{width:3px;height:13px;border-radius:2px;background:var(--grad);display:inline-block}
.report-sec h4 .hint{font-weight:400}
.lead-text{margin:0;font-size:14px;line-height:1.85;color:#1f2937}
.stat-row{display:flex;gap:10px;flex-wrap:wrap}
.stat{flex:1 1 120px;border:1px solid var(--line);border-radius:var(--r-sm);padding:10px 12px;background:#fbfbfd}
.stat b{display:block;font-size:19px;font-weight:700;line-height:1.2}
.stat small{color:var(--muted);font-size:11px}
.limit-list{margin:10px 0 0;padding-left:16px;font-size:12.5px;color:#4b5563}
.limit-list li{margin:3px 0}
.ev-list{display:flex;flex-direction:column;gap:8px}
.ev-card{display:flex;gap:11px;border:1px solid var(--line);border-radius:var(--r-sm);padding:11px 13px;background:#fff}
.ev-card:hover{border-color:#cbd5e1}
.ev-idx{flex:0 0 22px;height:22px;border-radius:6px;background:var(--accent-soft);color:var(--accent);
  font-size:11.5px;font-weight:800;display:flex;align-items:center;justify-content:center}
.ev-card .ev-body{min-width:0;flex:1}
.ev-card .ev-text{margin:0;font-size:13px;line-height:1.7}
.ev-card .ev-refs{margin-top:6px;display:flex;gap:6px;flex-wrap:wrap}
.ev-card .ev-refs a{font:11px/1.6 "JetBrains Mono",Consolas,monospace;border:1px solid #cffafe;
  background:var(--info-soft);color:var(--info);border-radius:5px;padding:0 6px}
.chain-legend{display:flex;gap:12px;align-items:center;flex-wrap:wrap;font-size:12px;color:var(--muted);margin:0 0 8px}
.chain-legend span{display:inline-flex;align-items:center;gap:5px}
.chain-legend i{width:9px;height:9px;border-radius:3px;display:inline-block}
.chain-flow{display:flex;flex-wrap:nowrap;align-items:stretch;gap:8px;overflow-x:auto;padding:4px 2px 12px;
  scrollbar-width:thin;scrollbar-color:#cbd5e1 transparent}
.chain-node{flex:0 0 228px;border-radius:12px;padding:12px 14px;background:#fff;
  border:1px solid #e2e8f0;border-top:3px solid #e11d48;
  box-shadow:0 1px 3px rgba(15,23,42,.05),0 6px 16px rgba(15,23,42,.04);
  display:flex;flex-direction:column;gap:8px;transition:transform .15s,box-shadow .15s}
.chain-node:hover{transform:translateY(-2px);box-shadow:0 6px 18px rgba(15,23,42,.09)}
.chain-node.observed{border-top-color:#e11d48}
.chain-node.observed.neutral{border-top-color:#0d9488}
.chain-node.benign_explained{border-top-color:#16a34a}
.chain-node.inferred{border:1px dashed #f59e0b;border-top:3px solid #f59e0b;background:#fffdf7}
.chain-node.missing{border:1px dashed #cbd5e1;border-top:3px dashed #94a3b8;background:#f8fafc;box-shadow:none}
.chain-head{display:flex;align-items:center;gap:7px;padding-bottom:7px;border-bottom:1px solid #f1f5f9}
.chain-node.missing .chain-head{border-bottom-color:#e2e8f0}
.chain-num{width:20px;height:20px;border-radius:6px;font-size:10.5px;font-weight:800;display:grid;place-items:center;flex-shrink:0}
.chain-node.observed .chain-num{background:#ffe4e6;color:#be123c}
.chain-node.observed.neutral .chain-num{background:#ccfbf1;color:#0f766e}
.chain-node.benign_explained .chain-num{background:#dcfce7;color:#15803d}
.chain-node.inferred .chain-num{background:#fef3c7;color:#b45309}
.chain-node.missing .chain-num{background:#e2e8f0;color:#64748b}
.chain-stage{font-size:13px;font-weight:700;color:var(--ink)}
.chain-node.missing .chain-stage{color:#64748b}
.chain-status{font-size:10.5px;font-weight:700;margin-left:auto;padding:1px 7px;border-radius:999px;white-space:nowrap}
.chain-node.observed .chain-status{background:#fff1f2;color:#be123c}
.chain-node.observed.neutral .chain-status{background:#f0fdfa;color:#0f766e}
.chain-node.benign_explained .chain-status{background:#f0fdf4;color:#15803d}
.chain-node.inferred .chain-status{background:#fffbeb;color:#b45309}
.chain-node.missing .chain-status{background:#f1f5f9;color:#64748b}
.chain-text{font-size:12px;line-height:1.65;color:#334155;margin:0;word-break:break-word}
.chain-node.missing .chain-text{color:#64748b}
.chain-arrow{display:flex;align-items:center;justify-content:center;align-self:center;width:22px;height:22px;
  border-radius:50%;background:#f1f5f9;color:#64748b;font-size:12px;font-weight:700;flex-shrink:0}
.plan-list{display:flex;flex-direction:column;gap:9px}
.plan-card{border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:var(--r-sm);
  padding:12px 14px;background:#fff}
.plan-card.lead{border-left-color:var(--warn)}
.plan-head{display:flex;align-items:center;gap:9px;flex-wrap:wrap}
.plan-idx{flex:0 0 20px;height:20px;border-radius:6px;background:var(--accent);color:#fff;font-size:11px;
  font-weight:800;display:flex;align-items:center;justify-content:center}
.plan-head b{font-size:13.5px}
.plan-why{margin:7px 0 0;font-size:12.5px;color:#374151;line-height:1.7}
.plan-impact{margin-top:7px;font-size:11.5px;color:var(--muted);display:flex;gap:6px;align-items:baseline}
.plan-impact b{color:#4b5563;font-weight:600}
.plan-foot{margin-top:11px;font-size:11.5px;color:var(--muted)}
.bell{position:relative;width:34px;height:34px;border-radius:var(--r-sm);border:1px solid var(--line);background:var(--surface);display:flex;align-items:center;justify-content:center;cursor:pointer;color:var(--muted)}
.bell:hover{color:var(--accent);border-color:#99f6e4}
.bell svg{width:16px;height:16px}
.bell .dot{position:absolute;top:-4px;right:-4px;background:linear-gradient(135deg,#f43f5e,#ef4444);color:#fff;font-size:9.5px;font-weight:700;border-radius:999px;padding:0 5px;min-width:16px;text-align:center}
.user-chip{display:flex;align-items:center;gap:8px;font-size:12.5px;font-weight:600}
.user-chip .avatar{width:30px;height:30px;border-radius:50%;background:var(--grad);color:#fff;display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700}
.evcard{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);overflow:hidden;transition:box-shadow .2s,transform .2s;display:flex;flex-direction:column}
.evcard:hover{box-shadow:var(--shadow-lift);transform:translateY(-2px)}
.evcard .sev{height:4px}
.evcard .body{padding:14px 16px;display:flex;flex-direction:column;gap:6px;flex:1}
.evcard .file{font-size:13.5px;font-weight:700;word-break:break-all}
.evcard .meta{display:flex;gap:10px;flex-wrap:wrap;font-size:11.5px;color:var(--muted)}
.evcard .foot{display:flex;justify-content:space-between;align-items:center;padding:10px 16px;border-top:1px solid var(--line);background:#fbfbfd}
.evgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:14px}
.field-table{width:100%;font-size:12.5px}
.field-table td{padding:6px 8px}
.field-table td:first-child{color:var(--muted);width:130px}
"""

BASE_JS = r"""
const $=id=>document.getElementById(id);
const esc=v=>{const d=document.createElement('span');d.textContent=String(v??'');return d.innerHTML};
const STATUS_ZH=__STATUS_ZH__;
const zhStatus=s=>STATUS_ZH[s]||s;
const PILL={queued:'info',running:'warn',awaiting_approval:'violet',completed:'ok',failed:'bad'};
const SEV={'confirmed_malicious':'#dc2626','likely_malicious':'#ea580c','suspicious':'#d97706',
  'likely_benign':'#0891b2','benign':'#16a34a','insufficient_evidence':'#94a3b8'};


const pill=s=>'<span class="pill '+(PILL[s]||'muted')+'">'+zhStatus(s)+'</span>';
const VZ=__VERDICT_ZH__;const VP=__VERDICT_PILL__;
const verdictPill=v=>'<span class="pill '+(VP[v]||'muted')+'">'+(VZ[v]||esc(v))+'</span>';
const AZ=__ACTION_ZH__;
const AT=__ACTION_TYPES_ZH__;
function relTime(iso){if(!iso)return '—';const t=new Date(iso);const s=(Date.now()-t.getTime())/1000;
  if(isNaN(s))return iso;if(s<60)return '刚刚';if(s<3600)return Math.floor(s/60)+' 分钟前';
  if(s<86400)return Math.floor(s/3600)+' 小时前';return Math.floor(s/86400)+' 天前';}
function absTime(iso){return (iso||'').replace('T',' ').slice(0,19)}
function fmtDur(ms){if(ms==null)return '—';if(ms<1000)return Math.round(ms)+'ms';return (ms/1000).toFixed(1)+'s'}
function toast(msg,type){const box=document.getElementById('toasts')||(function(){const b=document.createElement('div');b.id='toasts';document.body.appendChild(b);return b})();
  const t=document.createElement('div');t.className='toast '+(type||'');t.innerHTML=msg;box.appendChild(t);
  setTimeout(()=>t.remove(),type==='bad'?6000:3500);}
function confirmModal(title,body,onOk){
  let m=document.getElementById('modal');
  if(!m){m=document.createElement('div');m.id='modal';document.body.appendChild(m);}
  m.innerHTML='<div class="box"><h3>'+esc(title)+'</h3><p>'+body+'</p><div class="row">'
    +'<button class="btn ghost" id="m-cancel">取消</button><button class="btn" id="m-ok">确认</button></div></div>';
  m.classList.add('on');
  m.querySelector('#m-cancel').onclick=()=>m.classList.remove('on');
  m.querySelector('#m-ok').onclick=()=>{m.classList.remove('on');onOk();};
}
async function safeFetch(url,opts){
  try{
    const r=await fetch(url,opts);
    let data=null;try{data=await r.json()}catch(e){}
    if(!r.ok)return {ok:false,status:r.status,error:(data&&data.detail)||('HTTP '+r.status),data};
    return {ok:true,data};
  }catch(e){return {ok:false,status:0,error:String(e)}}
}
const TOOL_ZH=__TOOL_ZH__;
const KIND_ZH=__KIND_ZH__;
const KSTATUS_ZH=__KSTATUS_ZH__;
const STAGE_ZH=__STAGE_ZH__;
const kindZh=k=>KIND_ZH[k]||k;
const stageZh=s=>STAGE_ZH[s]||s||'—';
async function decideApproval(runId,decision){
  const by=document.getElementById('by-'+runId);
  const cm=document.getElementById('cm-'+runId);
  const payload={decision, decided_by:(by&&by.value)||'值班分析师'};
  const comment=cm?cm.value.trim():'';
  if(decision==='respond'&&!comment){toast('驳回必须填写意见','bad');return}
  if(comment)payload.comment=comment;
  if(decision==='edit'){
    try{
      const actions=JSON.parse(document.getElementById('plan-'+runId).value);
      const base=JSON.parse(document.getElementById('planbase-'+runId).value||'{}');
      base.actions=actions;payload.edited_plan=base;
    }catch(e){toast('调整后的动作 JSON 不合法','bad');return}
  }
  const {ok,data,error}=await safeFetch('/api/approvals/'+runId,{method:'POST',
    headers:{'content-type':'application/json'},body:JSON.stringify(payload)});
  if(!ok){toast('决策失败：'+esc(error),'bad');return}
  const labels={accept:'已批准执行',edit:'已调整后批准',respond:'已驳回',ignore:'已搁置'};
  toast(labels[decision]||'已决策','ok');
  const card=document.getElementById('approval-'+runId);
  if(card)card.innerHTML='<h2>已决策</h2><p class="muted">'+(labels[decision]||'已决策')
    +'，处置建议已回灌调查流程。</p>';
}
function emptyState(title,body,cta){
  return '<div class="empty"><div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    +'stroke-width="2" stroke-linecap="round"><path d="M20 6L9 17l-5-5"/></svg></div><b>'+esc(title)+'</b>'
    +(body?'<p>'+body+'</p>':'')+(cta||'')+'</div>';}
function showError(boxId,msg,retryFn){
  const box=document.getElementById(boxId);if(!box)return;
  box.innerHTML='<div class="errbar"><span>数据加载失败：'+esc(msg)+'</span></div>';
  const bar=box.querySelector('.errbar');
  const btn=document.createElement('button');
  btn.className='btn ghost small';btn.style.marginLeft='auto';btn.textContent='重试';
  btn.onclick=()=>{box.innerHTML='';retryFn();};
  bar.appendChild(btn);
}
function shortId(v){v=String(v||'');return v.length<=14?v:v.slice(0,10)+'…'+v.slice(-3);}
function copyText(v,ev){if(ev)ev.stopPropagation();
  (navigator.clipboard?navigator.clipboard.writeText(v):Promise.reject()).then(()=>toast('已复制','ok'),()=>toast('复制失败','bad'));}
function tokenCell(u){if(!u||!Object.keys(u).length)return '<span class="muted">—</span>';
  const i=u.input_tokens??u.prompt_tokens??0,out=u.output_tokens??u.completion_tokens??0;
  const k=n=>n>=1000?(n/1000).toFixed(1)+'k':String(n);
  return '<span class="token-cell">'+k(i)+' / '+k(out)+'<small>输入 / 输出</small></span>';}
function pager(total,page,per,render){
  const pages=Math.max(1,Math.ceil(total/per));const p=Math.min(page,pages);
  const bar=document.createElement('div');bar.className='pager';
  bar.innerHTML='<button '+(p<=1?'disabled':'')+'>‹ 上一页</button><span>第 '+p+' / '+pages+' 页 · 共 '+total+' 条</span><button '+(p>=pages?'disabled':'')+'>下一页 ›</button>';
  const [prev,next]=bar.querySelectorAll('button');
  prev.onclick=()=>render(p-1);next.onclick=()=>render(p+1);
  return bar;
}
document.addEventListener('click',e=>{
  const root=e.target.closest&&e.target.closest('.conv-root');
  if(!root)return;
  /* Any manual expand stops the running-run auto refresh from discarding it. */
  if(e.target.closest('summary,[data-conv-reveal]'))root.dataset.touched='1';
  const railDot=e.target.closest('[data-cx-target]');
  if(railDot){
    const target=document.getElementById(railDot.dataset.cxTarget);
    if(target){
      root.querySelectorAll('.cx-rail-dot').forEach(d=>d.classList.toggle('is-active',d===railDot));
      target.scrollIntoView({behavior:'smooth',block:'start'});
    }
    return;
  }
  const reveal=e.target.closest('[data-conv-reveal]');
  if(reveal){
    const block=reveal.closest('.cx-block');
    const shown=block.classList.toggle('show-dup');
    reveal.querySelector('.cx-reveal-act').textContent=shown?'收起':'显示';
    return;
  }
  const copyBtn=e.target.closest('[data-conv-copy]');
  if(copyBtn){
    const card=copyBtn.closest('.cx-code');
    const pre=card&&card.querySelector('pre');
    if(pre)copyText(pre.textContent||'',e);
    copyBtn.textContent='已复制';setTimeout(()=>{copyBtn.textContent='复制'},1200);
  }
});
function syncConvRail(){
  document.querySelectorAll('.conv-root').forEach(root=>{
    if(root.offsetParent===null)return;
    const dots=[...root.querySelectorAll('.cx-rail-dot[data-cx-target]')];
    if(!dots.length)return;
    const blocks=dots.map(d=>document.getElementById(d.dataset.cxTarget)).filter(Boolean);
    if(!blocks.length)return;
    const atBottom=window.innerHeight+window.scrollY>=document.documentElement.scrollHeight-24;
    let activeId=blocks[0].id;
    if(atBottom){activeId=blocks[blocks.length-1].id;}
    else{
      for(const b of blocks){if(b.getBoundingClientRect().top<=160)activeId=b.id;}
    }
    const rail=root.querySelector('.cx-rail');
    dots.forEach(d=>{
      const on=d.dataset.cxTarget===activeId;
      d.classList.toggle('is-active',on);
      if(on&&rail&&rail.scrollHeight>rail.clientHeight){
        const rRect=rail.getBoundingClientRect(),dRect=d.getBoundingClientRect();
        if(dRect.top<rRect.top+8||dRect.bottom>rRect.bottom-8)d.scrollIntoView({block:'nearest'});
      }
    });
  });
}
(function(){
  let ticking=false;
  function onScroll(){if(!ticking){ticking=true;requestAnimationFrame(()=>{ticking=false;syncConvRail()});}}
  window.addEventListener('scroll',onScroll,{passive:true});
  window.addEventListener('resize',onScroll,{passive:true});
  document.addEventListener('DOMContentLoaded',syncConvRail);
  let tip=null;
  document.addEventListener('mouseover',e=>{
    const dot=e.target.closest&&e.target.closest('.cx-rail-dot[data-cx-tip]');
    if(!dot)return;
    if(!tip){tip=document.createElement('div');tip.className='cx-rail-tip';document.body.appendChild(tip);}
    const r=dot.getBoundingClientRect();
    tip.textContent=dot.dataset.cxTip;
    tip.style.left=(r.right+10)+'px';
    tip.style.top=(r.top+r.height/2)+'px';
    tip.classList.add('on');
  });
  document.addEventListener('mouseout',e=>{
    const dot=e.target.closest&&e.target.closest('.cx-rail-dot[data-cx-tip]');
    if(dot&&tip)tip.classList.remove('on');
  });
})();
"""


def shell(title: str, active: str, content: str, sub: str = "", approvals_count: int | None = None,
          content_class: str = "") -> str:
    icons = {
        "events": '<path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>',
        "workbench": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
        "cases": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
        "approvals": '<path d="M16 11l4 4-4 4M8 5L4 9l4 4"/>',
        "audit": '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
        "kb": '<path d="M4 19.5A2.5 2.5 0 016.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 014 19.5v-15A2.5 2.5 0 016.5 2z"/>',
        "eval": '<path d="M9 3h6M10 3v6l-5 8.5A2 2 0 006.7 21h10.6a2 2 0 001.7-3L14 9V3"/>',
        "skills": '<path d="M12 20h9M16.5 3.5a2.12 2.12 0 013 3L7 19l-4 1 1-4z"/>',
        "demo": '<polygon points="5 3 19 12 5 21 5 3"/>',
    }

    def svg(key):
        path = icons.get(key, icons["workbench"])
        return ('<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" '
                'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' + path + "</svg>")

    def nav_item(href, ico, label, key, count=None, soon=False):
        cls = "active" if key == active else ("soon" if soon else "")
        badge = f'<span class="count">{count}</span>' if count else ""
        return (f'<a href="{href}" class="{cls}" title="{_html.escape(label, quote=True)}" '
                f'aria-label="{_html.escape(label, quote=True)}"><span class="ico">{svg(key)}</span>'
                f'<span class="nav-label">{label}</span>{badge}</a>')

    nav = "".join([
        '<div class="sep">输入</div>',
        nav_item("/workbench/events", "⚡", "场景数据集", "events"),
        '<div class="sep">调查</div>',
        nav_item("/workbench", "▦", "调查中心", "workbench"),
        '<div class="sep">运营</div>',
        nav_item("/workbench/knowledge", "◈", "知识库", "kb"),
        nav_item("/workbench/eval", "⚗", "评测基线", "eval"),
        nav_item("/workbench/skills", "✎", "调查技能", "skills"),
        '<div class="sep">其他</div>',
        nav_item("/workbench/settings", "⚙", "设置", "settings"),
    ])
    base = (
        BASE_JS
        .replace("__STATUS_ZH__", _json.dumps(STATUS_ZH, ensure_ascii=False))
        .replace("__VERDICT_ZH__", _json.dumps(VERDICT_ZH, ensure_ascii=False))
        .replace("__VERDICT_PILL__", _json.dumps(VERDICT_PILL, ensure_ascii=False))
        .replace("__ACTION_ZH__", _json.dumps(ACTION_ZH, ensure_ascii=False))
        .replace("__ACTION_TYPES_ZH__", _json.dumps(ACTION_TYPES_ZH, ensure_ascii=False))
        .replace("__TOOL_ZH__", _json.dumps(TOOL_ZH, ensure_ascii=False))
        .replace("__KIND_ZH__", _json.dumps(KIND_ZH, ensure_ascii=False))
        .replace("__KSTATUS_ZH__", _json.dumps(KNOWLEDGE_STATUS_ZH, ensure_ascii=False))
        .replace("__STAGE_ZH__", _json.dumps(STAGE_ZH, ensure_ascii=False))
    )
    # Shared JS must load BEFORE page scripts: page templates call
    # safeFetch/$/toast immediately, so late-registered consts would be in
    # their temporal dead zone and every page would silently fail to render.
    return (
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{title}</title><style>{CSS}{SHARED_LAYOUT_CSS}</style></head><body>"
        '<div id="toasts"></div>'
        + "<script>" + SIDEBAR_EARLY_JS + "</script>"
        + "<script>" + base + "</script>"
        + "<script>document.addEventListener('click',e=>{const m=document.getElementById('modal');"
        "if(m&&m.classList.contains('on')&&e.target===m)m.classList.remove('on')});</script>"
        + '<nav class="sidebar">'
        '<div class="brand"><div class="logo-chip"><svg viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div>'
        '<div class="name"><b>SecAgent 工作台</b><span>UNKNOWN FILE THREAT</span></div></div>'
        '<button type="button" id="sidebar-toggle" class="sidebar-toggle" aria-label="收起导航栏" aria-expanded="true" title="收起导航栏"><span aria-hidden="true">‹</span></button>'
        f'<div class="nav">{nav}</div><div class="foot">AI 安全研判引擎 · 本机运行</div></nav>'
        '<div class="main"><div class="topbar"><h1>' + title + "</h1>"
        + (f'<div class="sub">{sub}</div>' if sub else "")
        + '</div>'
        + '<div class="content' + (f' {_html.escape(content_class, quote=True)}' if content_class else '') + '">' + content
        + "</div></div><script>" + SIDEBAR_JS + "</script></body></html>"
    )


def render_case_preview_events() -> str:
    body = r"""
<div id="case-event-error"></div>
<div id="case-event-list"><div class="skel"></div></div>
<script>
async function loadCaseEvents(){
  const {ok,data,error}=await safeFetch('/api/case-demo');
  const list=$('case-event-list');
  if(!ok){list.innerHTML='';showError('case-event-error',error,loadCaseEvents);return}
  const a=data.alert,run=data.active_run_id||data.latest_run_id;
  const link=run?'<a class="btn ghost small" href="/workbench/runs/'+encodeURIComponent(run)+'">'+
    (data.active_run_id?'查看进行中的调查':'查看最近调查')+'</a>':'';
  list.innerHTML=
    '<div class="card"><h2>未知文件 <span class="pill warn">未知分类</span></h2>'+
    '<table class="field-table"><tbody>'+
    '<tr><td>主机</td><td>'+esc(a.host_ref||'—')+'</td></tr>'+
    '<tr><td>文件</td><td class="mono">'+esc(a.file_path||'—')+'</td></tr>'+
    '<tr><td>文件摘要</td><td class="mono">'+esc(a.file_hash?.digest||'—')+'</td></tr>'+
    '<tr><td>发现时间</td><td>'+esc(a.detected_at||'—')+'</td></tr></tbody></table>'+
    '<p>'+(data.active_run_id?'':'<button class="btn small" id="case-launch">发起调查</button> ')+link+'</p></div>';
  const start=$('case-launch');
  if(start)start.onclick=async()=>{
    start.disabled=true;
    const result=await safeFetch('/api/case-demo/investigate',{method:'POST'});
    if(result.ok){location.href='/workbench/runs/'+encodeURIComponent(result.data.run_id);return}
    toast(esc(result.error),'bad');
    await loadCaseEvents();
  };
}
loadCaseEvents();
</script>"""
    return shell("场景数据集", "events", body.strip(), sub="未知文件 · 案例演示")


def render_case_preview_unavailable(title: str, active: str) -> str:
    body = (
        '<div class="card"><h2>' + _html.escape(title) + '</h2>'
        '<p class="muted">当前案例演示尚未接入此功能。</p>'
        '<a class="btn primary small" href="/workbench/events">返回场景数据集</a> '
        '<a class="btn ghost small" href="/workbench">查看调查记录</a></div>'
    )
    return shell(title, active, body, sub="案例演示")


def render_case_preview_runs() -> str:
    body = r"""
<div class="card"><h2>案例调查</h2><p class="muted">查看当前案例的未知文件告警并发起调查。</p>
  <a class="btn primary small" href="/workbench/events">查看场景数据集</a></div>
<div id="case-runs-error"></div>
<div class="card"><h2>调查记录</h2><table><thead><tr><th>调查</th><th>状态</th><th>开始时间</th><th>报告</th></tr></thead>
  <tbody id="case-runs"><tr><td colspan="4"><div class="skel"></div></td></tr></tbody></table></div>
<script>
async function loadCaseRuns(){
  const {ok,data,error}=await safeFetch('/api/runs');
  if(!ok){showError('case-runs-error',error,loadCaseRuns);return}
  $('case-runs').innerHTML=(data.runs||[]).map(item=>{
    const run=item.run,href='/workbench/runs/'+encodeURIComponent(run.run_id);
    return '<tr><td><a class="mono" href="'+href+'">'+esc(run.run_id)+'</a></td>'+
      '<td>'+pill(run.status)+'</td><td>'+esc(run.started_at||'—')+'</td>'+
      '<td>'+(item.report_available?'<a href="'+href+'">查看报告</a>':'—')+'</td></tr>';
  }).join('')||'<tr><td colspan="4">当前案例还没有调查记录。</td></tr>';
}
loadCaseRuns();
</script>"""
    return shell("调查中心", "workbench", body.strip(), sub="案例演示 · 调查记录")


def render_workbench(pending_count: int | None) -> str:
    body = r"""
<style>
.wb-bar{padding:10px 14px;margin-bottom:12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.wb-pills{display:flex;gap:6px;flex-wrap:wrap}
.wb-pills button{border:1px solid var(--line);background:#fff;border-radius:999px;padding:4px 11px;
  font-size:12px;cursor:pointer;color:var(--muted);font-weight:600}
.wb-pills button.on{background:var(--accent-soft);border-color:#5eead4;color:var(--accent)}
.wb-right{margin-left:auto;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.wb-metrics{font:11.5px/1.5 "JetBrains Mono",Consolas,monospace;white-space:nowrap;color:var(--ink)}
.wb-metrics small{color:var(--muted);font-size:11px}
</style>
<div id="errbox"></div>
<div class="card wb-bar">
  <div class="wb-pills" id="status-pills"></div>
  <div class="wb-right">
    <input id="q" placeholder="搜索任务 ID / 数据集 / 结论" style="width:210px;padding:4px 10px;font-size:12.5px" oninput="page=1;renderTable()">
    <button class="btn small" id="cmp-btn" onclick="goCompare()" disabled>对比选中 (0/2)</button>
    <button class="btn ghost small" id="pause" onclick="togglePause()">暂停刷新</button>
    <span class="muted" id="refresh-hint" style="font-size:11px"></span>
  </div>
</div>
<div class="card" style="padding:12px 16px">
  <table>
    <thead>
      <tr>
        <th style="width:185px">调查任务</th>
        <th>场景数据集</th>
        <th style="width:96px">状态</th>
        <th style="width:165px">研判结论</th>
        <th style="width:210px">轮次 · 耗时 · Token</th>
        <th style="width:115px">操作</th>
      </tr>
    </thead>
    <tbody id="runs"><tr><td colspan="6"><div class="skel"></div><div class="skel"></div><div class="skel"></div></td></tr></tbody>
  </table>
  <div id="pager"></div>
</div>
<script>
let runs=[],page=1,per=12,paused=false,picked=[],statusFilter='';
function togglePick(id,el){
  if(el.checked){if(!picked.includes(id))picked.push(id);picked=picked.slice(-2);}
  else picked=picked.filter(x=>x!==id);
  renderTable();
}
function goCompare(){
  if(picked.length!==2){toast('请先勾选两次调查','bad');return}
  location.href='/workbench/compare?a='+encodeURIComponent(picked[0])+'&b='+encodeURIComponent(picked[1]);
}
function fmtSec(s){
  if(s==null)return '—';
  return s>=60?(s/60).toFixed(1)+'m':s.toFixed(1)+'s';
}
function fmtTokCompact(u){
  if(!u||!Object.keys(u).length)return '—';
  const i=u.input_tokens??u.prompt_tokens??0,o=u.output_tokens??u.completion_tokens??0;
  const k=n=>n>=1000?(n/1000).toFixed(1)+'k':String(n);
  return k(i)+'/'+k(o);
}
function renderPills(){
  const c=k=>runs.filter(x=>x.run.status===k).length;
  const defs=[
    ['','全部',runs.length],
    ['completed','已完成',c('completed')],
    ['running','调查中',c('running')+c('queued')],
    ['awaiting_approval','待审批',c('awaiting_approval')],
    ['failed','失败',c('failed')],
  ];
  $('status-pills').innerHTML=defs.map(([k,lbl,n])=>
    '<button type="button" class="'+(statusFilter===k?'on':'')+'" onclick="setStatus(\''+k+'\')">'
    +lbl+' '+n+'</button>'
  ).join('');
}
function setStatus(k){statusFilter=k;page=1;renderPills();renderTable();}
function renderTable(){
  const q=($('q').value||'').toLowerCase();
  const rows=runs.filter(it=>{
    const st=it.run.status;
    if(statusFilter==='running'&&!['running','queued'].includes(st))return false;
    else if(statusFilter&&statusFilter!=='running'&&st!==statusFilter)return false;
    if(q){
      const hay=(it.run.run_id+' '+(it.source_label||'')+' '+(it.verdict_level||'')+' '+(VZ[it.verdict_level]||'')+' '+st).toLowerCase();
      if(!hay.includes(q))return false;
    }
    return true;
  });
  const slice=rows.slice((page-1)*per,page*per);
  $('runs').innerHTML=slice.map(it=>{
    const run=it.run;
    const v=it.verdict_level||'';
    const vHtml=v
      ?(verdictPill(v)+(it.publication_status==='fallback'?' <span class="pill warn">兜底</span>':''))
      :(run.status==='failed'?'<span class="muted">失败未出报告</span>':'<span class="muted">—</span>');
    const rCnt=(it.rounds_count!=null&&it.rounds_count>0)?(it.rounds_count+' 轮'):'—';
    const dur=fmtSec(it.duration_seconds);
    const tok=fmtTokCompact(it.token_usage);
    const metricsHtml='<div class="wb-metrics">'+rCnt+' · '+dur+'<br><small>Token '+tok+'</small></div>';
    const dsHref=it.dataset_id
      ?('/workbench/events/'+encodeURIComponent('ref:'+it.dataset_id))
      :('/workbench/events/'+encodeURIComponent('alert:'+run.run_id));
    return '<tr>'
      +'<td style="white-space:nowrap"><input type="checkbox" style="width:auto;margin-right:6px" '
      +(picked.includes(run.run_id)?'checked':'')+' onclick="togglePick(\''+run.run_id+'\',this)">'
      +'<a class="id-short" style="font-weight:700" href="/workbench/runs/'+run.run_id+'">'+esc(shortId(run.run_id))+'</a>'
      +'<br><span class="muted" style="font-size:11px;margin-left:20px">'+relTime(run.started_at)+'</span></td>'
      +'<td style="white-space:nowrap"><a style="font-weight:600" href="'+dsHref+'">'+esc(it.source_label||'历史告警')+'</a></td>'
      +'<td>'+pill(run.status)+'</td>'
      +'<td style="white-space:nowrap">'+vHtml+'</td>'
      +'<td>'+metricsHtml+'</td>'
      +'<td style="white-space:nowrap">'
      +'<a class="btn ghost small" href="/workbench/runs/'+run.run_id+'">查看轨迹</a>'
      +'</td></tr>';
  }).join('')||('<tr><td colspan="6">'+emptyState('没有匹配的调查记录',
    '切换状态筛选，或到 <a href="/workbench/events">场景数据集</a> 页发起一次新调查。')+'</td></tr>');
  $('pager').innerHTML='';$('pager').appendChild(pager(rows.length,page,per,p=>{page=p;renderTable()}));
  picked=picked.filter(id=>runs.some(r=>r.run.run_id===id));
  const btn=$('cmp-btn');
  if(btn){
    btn.disabled=picked.length!==2;
    btn.textContent='对比选中 ('+picked.length+'/2)';
  }
}
async function loadRuns(){
  const {ok,data,error}=await safeFetch('/api/runs');
  if(!ok){showError('errbox',error,loadRuns);return}
  const eb=document.getElementById('errbox');if(eb)eb.innerHTML='';
  runs=data.runs||[];
  renderPills();
  renderTable();
}
function replay(ev,id){
  confirmModal('重放运行','将为 <span class="mono">'+id+'</span> 产生一条新运行（当前代码与配置重跑，原运行保留）。',async()=>{
    const {ok,data,error}=await safeFetch('/api/runs/'+id+'/replay',{method:'POST'});
    if(ok){toast('已重放为 <span class="mono">'+data.run_id+'</span>','ok');loadRuns()}
    else toast('重放失败：'+esc(error),'bad');
  });
}
function togglePause(){paused=!paused;$('pause').textContent=paused?'恢复刷新':'暂停刷新';}
let lastTick=0;
setInterval(()=>{if(!paused){loadRuns();lastTick=Date.now();}},4000);
setInterval(()=>{const h=document.getElementById('refresh-hint');
  if(h&&lastTick)h.textContent=Math.round((Date.now()-lastTick)/1000)+'s 前刷新';},1000);
loadRuns();
</script>"""
    return shell("调查中心", "workbench", body.strip(),
                 sub="运行历史 · 结论、性能与双运行对比", approvals_count=pending_count)


def render_events() -> str:
    body = r"""
<style>
#more-events[hidden]{display:none}
.ev-toolbar{padding:10px 14px;margin-bottom:14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.ev-rowlist{display:flex;flex-direction:column;gap:10px}
.ev-row{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  padding:14px 16px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:10px}
.ev-row:hover{border-color:#b8ddd6;box-shadow:var(--shadow-lift)}
.ev-top{display:flex;justify-content:space-between;align-items:flex-start;gap:14px;flex-wrap:wrap}
.ev-id{min-width:0;flex:1}
.ev-path{font:700 14px/1.4 "JetBrains Mono",Consolas,monospace;color:var(--ink);word-break:break-all}
.ev-title{font-size:12.5px;color:#334155;margin-top:2px}
.ev-sub{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:5px;font-size:12px;color:var(--muted)}
.ev-acts{display:flex;gap:8px;align-items:center;flex-wrap:wrap;flex-shrink:0;max-width:100%}
.ev-lab .ev-path{font-family:inherit;font-size:15px}
.ev-lab .ev-acts a{padding:6px 13px;text-decoration:none}
.ev-bottom{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;
  padding-top:9px;border-top:1px solid #f1f5f9}
.ev-domains{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.ev-status{display:flex;gap:8px;align-items:center;flex-wrap:wrap;font-size:12px;margin-left:auto}
</style>
<div id="errbox"></div>
<div class="card ev-toolbar">
  <input id="fq" placeholder="搜索文件路径、主机、场景或案件 ID" style="max-width:300px" oninput="renderRows()">
  <select id="fsrc" style="width:160px" onchange="renderRows()"><option value="">全部来源</option></select>
  <span class="muted" id="fcount" style="margin-left:auto;font-size:12px"></span>
</div>
<div class="ev-rowlist" id="rows"><div class="card"><div class="skel"></div><div class="skel"></div></div></div>
<button class="btn ghost" style="margin-top:12px" id="more-events" hidden onclick="load()">加载更多告警</button>
<script>
const DOMAIN_ZH={
  process:'进程',network:'网络',socket:'套接字',file:'文件',
  service:'服务',package:'软件包',asset:'资产',authentication:'认证',extension:'扩展'
};
let allItems=[], nextCursor=null;
const loadedCursors=new Set();
async function load(){
  const more=document.getElementById('more-events');
  more.disabled=true;
  const {ok,data,error}=await safeFetch('/api/events'+(nextCursor?'?cursor='+encodeURIComponent(nextCursor):''));
  more.disabled=false;
  if(!ok){showError('errbox',error,load);return}
  const eb=document.getElementById('errbox');if(eb)eb.innerHTML='';
  const byId=new Map(allItems.map(e=>[e.event_id,e]));
  for(const item of data.events||[])byId.set(item.event_id,item);
  allItems=[...byId.values()];
  loadedCursors.add(nextCursor);
  nextCursor=data.next_cursor||null;
  more.hidden=!nextCursor||loadedCursors.has(nextCursor);
  const srcs=[...new Set(allItems.map(e=>e.source_label||e.source).filter(Boolean))];
  const filter=document.getElementById('fsrc'),selected=filter.value;
  filter.innerHTML='<option value="">全部来源</option>'
    +srcs.map(x=>'<option>'+esc(x)+'</option>').join('');
  filter.value=selected;
  renderRows();
}
async function launchExternal(btn){
  btn.disabled=true;
  const {ok,data,error}=await safeFetch('/api/events/'+encodeURIComponent(btn.dataset.event)
    +'/alerts/'+encodeURIComponent(btn.dataset.alert)+'/investigate',{method:'POST'});
  if(ok)location.href='/workbench/runs/'+encodeURIComponent(data.run_id);
  else{btn.disabled=false;toast('发起失败：'+esc(error),'bad')}
}
async function launchDataset(dsId,profileId,btn){
  btn.disabled=true;
  const {ok,data,error}=await safeFetch('/api/investigations',{
    method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({reference_dataset_id:dsId,profile_id:profileId})
  });
  btn.disabled=false;
  if(ok){toast('已发起调查，正在跳转运行轨迹','ok');location.href='/workbench/runs/'+encodeURIComponent(data.run_id);}
  else toast('发起失败：'+esc(error),'bad');
}
async function replayAlert(runId,btn){
  btn.disabled=true;
  const {ok,data,error}=await safeFetch('/api/runs/'+encodeURIComponent(runId)+'/replay',{method:'POST'});
  btn.disabled=false;
  if(ok){toast('已重放调查，正在跳转运行轨迹','ok');location.href='/workbench/runs/'+encodeURIComponent(data.run_id);}
  else toast('重放失败：'+esc(error),'bad');
}
function renderRows(){
  const q=(document.getElementById('fq').value||'').toLowerCase();
  const src=document.getElementById('fsrc').value;
  const rows=allItems.filter(e=>{
    if(q&&!((e.file_path||'')+(e.host||'')+(e.case_id||'')+(e.dataset_id||'')+(e.title||'')+Object.keys(e.rule_counts||{}).join('')).toLowerCase().includes(q))return false;
    if(src&&(e.source_label||e.source)!==src)return false;
    return true;
  });
  const fc=document.getElementById('fcount');
  if(fc)fc.textContent=(nextCursor?'已加载，匹配 ':'共 ')+rows.length+' / '+allItems.length+' 条样本';
  document.getElementById('rows').innerHTML=rows.map((e,idx)=>{
    const domains=(e.data_domains||[]);
    const domHtml=e.kind==='external_alert'?esc(e.detected_at||'时间未知'):domains.length
      ?domains.map(d=>'<span class="tag" title="'+(DOMAIN_ZH[d.type]||d.type)+'：'+d.count+' 条">'
          +esc(DOMAIN_ZH[d.type]||d.type)+' '+d.count+'</span>').join('')
      :'<span class="muted" style="font-size:12px">共享实体数据层</span>';
    if(e.kind==='report_exports'){
      const url='/workbench/events/'+encodeURIComponent(e.event_id);
      const rules=Object.entries(e.rule_counts).map(([name,n])=>esc(name)+' '+n+' 条').join(' · ');
      return '<div class="ev-row ev-lab"><div class="ev-top"><div class="ev-id">'
        +'<div class="ev-path">'+esc(e.title)+'</div><div class="ev-sub">'
        +'<span class="pill info">'+esc(e.source_label)+'</span><b>'+esc(e.host)+'</b>'
        +'<span>'+e.job_count+' 个任务 · '+e.activity_count+' 条活动</span></div></div>'
        +'<div class="ev-acts"><a class="btn ghost small" href="'+url+'#data">查看数据</a>'
        +(e.alert_count?'<a class="btn small" href="'+url+'#alerts">选择告警（'+e.alert_count+'）</a>':'')
        +'</div></div><div class="ev-bottom"><div class="ev-domains">'+domHtml+'</div>'
        +'<div class="ev-status">'+(rules?rules+' · 已调查 '+e.investigated+'/'+e.alert_count:'无告警')+'</div></div></div>';
    }
    const v=e.verdict||'';
    const verdictHtml=v?verdictPill(v):'<span class="pill muted">未定论</span>';
    const latestHtml=e.latest_run_id
      ?((e.latest_status?pill(e.latest_status):'')
        +'<a class="mono" href="/workbench/runs/'+encodeURIComponent(e.latest_run_id)+'">最近轨迹</a>'
        +(e.run_count>1?'<span class="muted">共 '+e.run_count+' 次</span>':''))
      :'<span class="muted">尚未运行</span>';
    let actionHtml='';
    if(e.kind==='external_alert'){
      actionHtml=(e.blocked_reason?'<span class="muted">'+esc(e.blocked_reason)+'</span>'
        :'<button class="btn small" data-event="'+esc(e.event_id)+'" data-alert="'+esc(e.alert_id)
          +'" onclick="launchExternal(this)">发起调查</button>')
        +'<a class="btn ghost small" href="/workbench/events/'+encodeURIComponent(e.event_id)+'">详情</a>';
    } else if(e.dataset_id){
      actionHtml='<button class="btn small" onclick="launchDataset(\''+esc(e.dataset_id)+'\',\''+esc(e.default_profile_id||'')+'\',this)">发起调查</button>'
        +'<a class="btn ghost small" href="/workbench/events/'+encodeURIComponent(e.event_id)+'">详情</a>';
    } else if(e.latest_run_id){
      actionHtml='<button class="btn small" onclick="replayAlert(\''+esc(e.latest_run_id)+'\',this)">重放调查</button>'
        +'<a class="btn ghost small" href="/workbench/events/'+encodeURIComponent(e.event_id)+'">详情</a>';
    } else {
      actionHtml='<a class="btn ghost small" href="/workbench/events/'+encodeURIComponent(e.event_id)+'">详情</a>';
    }
    return '<div class="ev-row">'
      +'<div class="ev-top"><div class="ev-id">'
      +'<div class="ev-path">'+esc(e.file_path)+'</div>'
      +(e.title?'<div class="ev-title">'+esc(e.title)+'</div>':'')
      +'<div class="ev-sub">'
      +'<span class="pill info">'+esc(e.badge||e.source_label||e.source)+'</span>'
      +'<span>主机 <b>'+esc(e.host)+'</b></span>'
      +(e.case_id?'<span class="mono">'+esc(e.case_id)+'</span>':'')
      +'</div></div>'
      +'<div class="ev-acts">'+actionHtml+'</div></div>'
      +'<div class="ev-bottom">'
      +'<div class="ev-domains"><span class="muted" style="font-size:11.5px">'+(e.kind==='external_alert'?'检测时间':'可用数据')+'</span>'+domHtml+'</div>'
      +'<div class="ev-status">'+verdictHtml+latestHtml+'</div>'
      +'</div></div>';
  }).join('')||('<div class="card">'+emptyState('没有匹配的样本','更换筛选条件或清空搜索框。')+'</div>');
}
load();
</script>"""
    return shell("场景数据集", "events", body.strip(), sub="查看活动数据，选择告警发起调查")


def render_external_event(detail: dict, sources: list[dict]) -> str:
    from .provider_scene import render

    return shell("外部告警", "events", render(detail, sources), sub="查看来源记录与相关活动，发起调查")


def render_report_scene(detail: dict) -> str:
    return shell(_html.escape(detail["title"]), "events", report_scene.render(detail),
                 sub=_html.escape(detail["host"]) + " · WSL 仿真")


def render_event_detail(event_id: str, detail: dict, fields_html: str,
                        sources_html: str, runs_html: str, launch_html: str) -> str:
    def esc(v):
        return _html.escape("" if v is None else str(v))

    title = detail.get("title") or (detail.get("payload") or {}).get("File_path") or "安全事件"
    closed = "尚未排查" not in str(detail.get("runs_html") or "尚未排查")
    badge = detail.get("badge")
    lead = detail.get("lead")
    payload = detail.get("payload") or {}
    host_val = str(payload.get("Sub_asset") or payload.get("sub_asset") or payload.get("source") or "—")
    fpath_val = str(payload.get("File_path") or payload.get("filePath") or payload.get("file_path") or "—")

    steps = detail.get("steps") or []
    steps_html = (
        "<div style='display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;margin-top:8px'>"
        + "".join(
            "<div style='border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:10px;"
            "padding:10px 12px;background:#fbfdfc'>"
            f"<div style='display:flex;align-items:center;gap:8px;margin-bottom:4px'>"
            f"<span class='tag'>{esc(t)}</span><b>{esc(stage)}</b></div>"
            f"<div class='muted' style='font-size:12px;line-height:1.55'>{esc(desc)}</div></div>"
            for t, stage, desc in steps
        )
        + "</div>"
    ) if steps else "<p class='muted'>该历史告警暂无预置行为剧本说明。</p>"

    ds_meta_items = [
        ("数据集 ID", detail.get("dataset_id") or detail.get("event_id") or "—"),
        ("数据版本", detail.get("dataset_version") or "—"),
        ("预置方式", detail.get("source") or "—"),
        ("业务资产画像", (f"{detail.get('asset')}（{detail.get('asset_meta')}）" if detail.get("asset") else host_val)),
        ("预期风险特征", detail.get("risk") or "—"),
        ("覆盖与验证边界", detail.get("scope") or "—"),
    ]
    ds_meta_html = (
        "<table class='field-table'><tbody>"
        + "".join(
            f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>"
            for k, v in ds_meta_items
        )
        + "</tbody></table>"
    )

    body = (
        "<style>"
        ".evd-bar{background:var(--surface);border:1px solid var(--line);border-radius:12px;"
        "padding:9px 14px;margin-bottom:12px;box-shadow:var(--shadow)}"
        ".evd-bar-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}"
        ".evd-bar-main{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;flex:1}"
        ".evd-tabs{display:flex;gap:6px;margin-bottom:12px;background:#fff;border:1px solid var(--line);"
        "border-radius:12px;padding:5px;box-shadow:var(--shadow)}"
        ".evd-tabs button{border:0;background:transparent;padding:6px 14px;border-radius:8px;font-size:13px;"
        "font-weight:600;color:var(--muted);cursor:pointer}"
        ".evd-tabs button.on{background:#e4f5f1;color:#0b746a}"
        ".evd-pane{display:none}.evd-pane.on{display:block}"
        ".evd-graph-grid{display:grid;grid-template-columns:250px minmax(0,1fr);gap:14px;align-items:start}"
        "@media(max-width:920px){.evd-graph-grid{grid-template-columns:1fr}}"
        ".evd-elist{max-height:560px;overflow:auto;display:flex;flex-direction:column;gap:4px}"
        ".evd-ebtn{width:100%;text-align:left;border:1px solid transparent;border-radius:8px;padding:7px 9px;"
        "background:transparent;cursor:pointer;display:flex;align-items:center;gap:8px;font-size:12px;color:var(--ink)}"
        ".evd-ebtn:hover,.evd-ebtn.on{background:#e8f7f4;border-color:#b8e2da;color:#0f766e}"
        ".evd-dot{width:8px;height:8px;border-radius:50%;flex:0 0 8px}"
        ".evd-canvas{height:clamp(500px,calc(100vh - 300px),680px);border:1px solid var(--line);border-radius:12px;"
        "background:radial-gradient(circle at 50% 42%,#fff 0,#f7fbfa 75%)}"
        ".evd-filters{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}"
        ".evd-filters button{border:1px solid var(--line);background:#fff;border-radius:999px;padding:4px 12px;"
        "font-size:12px;cursor:pointer;color:var(--muted)}"
        ".evd-filters button.on{background:var(--accent-soft);border-color:#5eead4;color:var(--accent);font-weight:700}"
        "</style>"
        "<div class='evd-bar'><div class='evd-bar-row'>"
        "<div class='evd-bar-main'>"
        "<a class='btn ghost small' href='/workbench/events'>← 返回数据集</a>"
        + (f"<span class='pill violet'>{esc(badge)}</span>" if badge else "")
        + ("<span class='pill ok'>已排查</span>" if closed else "<span class='pill warn'>待排查</span>")
        + f"<b class='mono' style='font-size:13.5px'>{esc(fpath_val)}</b>"
        + f"<span class='muted' style='font-size:12px'>主机 <b>{esc(host_val)}</b></span>"
        + "</div>"
        + "<div style='display:flex;gap:8px;align-items:center;flex-shrink:0'>"
        + launch_html
        + "</div></div></div>"
        "<div class='evd-tabs' role='tablist'>"
        "<button type='button' class='on' onclick='evTab(0,this)'>场景概览与剧本</button>"
        "<button type='button' onclick='evTab(1,this)'>实体关联图谱</button>"
        "<button type='button' onclick='evTab(2,this)'>环境活动数据表</button>"
        "<button type='button' onclick='evTab(3,this)'>历史调查记录</button></div>"
        "<div class='evd-pane on' id='evp0'>"
        "<div class='card'><h2>预置行为剧本 <span class='hint'>这套数据集里实际埋设的行为链路与时间线</span></h2>"
        + f"<div style='font-weight:700;font-size:14.5px;margin-bottom:4px'>{esc(title)}</div>"
        + (f"<p class='muted' style='margin:0 0 10px;font-size:13px'>{esc(lead)}</p>" if lead else "")
        + steps_html + "</div>"
        "<div class='card'><h2>数据集预置元信息 <span class='hint'>如何构成、资产背景与预期验证范围</span></h2>"
        + ds_meta_html + "</div>"
        "<div class='card'><h2>入口触发告警 <span class='hint'>安全设备最初看到的触发点</span></h2>"
        + fields_html
        + "<details style='margin-top:10px'><summary class='muted' style='cursor:pointer;font-size:12px'>查看原始告警 JSON</summary>"
        + "<pre style='white-space:pre-wrap;overflow-wrap:anywhere;font:11px/1.6 Consolas,monospace;"
        "background:#fbfbfd;border:1px solid var(--line);border-radius:var(--r-sm);padding:10px;"
        "max-height:260px;overflow:auto;margin-top:6px'>"
        + esc(_json.dumps(payload, ensure_ascii=False, indent=1))
        + "</pre></details></div></div>"
        "<div class='evd-pane' id='evp1'>"
        "<div class='evd-graph-grid'>"
        "<div class='card' style='margin-bottom:0'><h2>邻域实体 <span class='hint' id='evg-count'>加载中…</span></h2>"
        "<div style='display:flex;gap:6px;margin-bottom:8px'>"
        "<input id='evg-search' placeholder='筛选实体' style='padding:4px 8px;font-size:12px' oninput='renderEntityList()'>"
        "<select id='evg-type' style='width:90px;padding:4px 6px;font-size:12px' onchange='renderEntityList()'><option value=''>全部</option></select>"
        "</div>"
        "<div class='evd-elist' id='evg-list'><div class='skel'></div></div></div>"
        "<div class='card' style='margin-bottom:0'>"
        "<div style='display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px'>"
        "<h2 style='margin:0'>锚点邻域图谱 <span class='hint' id='evg-rel-count'></span></h2>"
        "<div style='display:flex;gap:6px;align-items:center;flex-wrap:wrap'>"
        "<select id='evg-hops' style='width:76px;padding:3px 6px;font-size:12px' onchange='reloadGraph()'>"
        "<option value='1'>1 跳</option><option value='2' selected>2 跳</option><option value='3'>3 跳</option></select>"
        "<select id='evg-cap' style='width:92px;padding:3px 6px;font-size:12px' onchange='reloadGraph()'>"
        "<option value='20'>上限 20</option><option value='30' selected>上限 30</option><option value='60'>上限 60</option></select>"
        "<button type='button' class='btn ghost small' id='evg-reset-anchor' onclick='resetToAnchor()' hidden>回到锚点</button>"
        "</div></div>"
        "<div id='evg-trunc' class='fallback-warn' style='display:none;margin:0 0 8px;padding:6px 10px'></div>"
        "<div id='evg-canvas' class='evd-canvas'></div>"
        "<div id='evg-info' style='margin-top:10px;font-size:12px' class='muted'>点击左侧实体或图谱节点查看属性与关联关系。</div>"
        "</div></div></div>"
        "<div class='evd-pane' id='evp2'>"
        "<div class='card'><h2>本事件活动数据 <span class='hint' id='eva-count'>加载中…</span></h2>"
        "<div style='display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px'>"
        "<label style='display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer;font-size:12.5px;color:var(--ink)'>"
        "<input type='checkbox' id='eva-anchor-only' checked style='width:auto' onchange='evaPage=1;loadEventActivities()'>"
        "仅看与告警锚点相关活动</label>"
        "<input id='eva-q' placeholder='搜索进程、路径、IP、服务…' style='max-width:240px;padding:4px 9px;font-size:12px' oninput='scheduleActSearch()'>"
        "</div>"
        "<div class='evd-filters' id='eva-filters'></div>"
        "<table><thead><tr><th style='width:165px'>观测时间</th><th style='width:85px'>数据域</th>"
        "<th style='width:90px'>操作</th><th>关键内容</th><th style='width:95px'>原文</th></tr></thead>"
        "<tbody id='eva-rows'><tr><td colspan='5'><div class='skel'></div></td></tr></tbody></table>"
        "<div id='eva-pager' class='pager'></div>"
        "</div></div>"
        "<div class='evd-pane' id='evp3'>"
        "<div class='card'><h2>该数据集的调查记录</h2>"
        + (runs_html or "<p class='muted'>尚未排查</p>")
        + "</div></div>"
        "<script src='/assets/vendor/vis-network-10.1.5.min.js'></script>"
        "<script>"
        f"const EV_ID={_json.dumps(event_id, ensure_ascii=False)};"
        r"""
function evTab(idx,btn){
  document.querySelectorAll('.evd-tabs button').forEach(b=>b.classList.remove('on'));
  btn.classList.add('on');
  document.querySelectorAll('.evd-pane').forEach(p=>p.classList.remove('on'));
  document.getElementById('evp'+idx).classList.add('on');
  if(idx===1&&evNetwork)setTimeout(()=>evNetwork.fit({animation:{duration:200}}),50);
}
const EV_TYPES={
  host:{label:'主机',color:'#159a88'},process:{label:'进程',color:'#548ed8'},
  file:{label:'文件',color:'#cb9636'},network_endpoint:{label:'网络端点',color:'#db806c'},
  service:{label:'服务',color:'#45a1b2'},package:{label:'软件包',color:'#83aa58'},
  user:{label:'账号',color:'#947ac7'},business_asset:{label:'业务资产',color:'#bb9078'}
};
const EV_RELS={
  hosts:'承载',parent_of:'父子进程',executes:'执行',acts_on:'操作',connects_to:'连接',
  observed_connection:'连接',observed_executable:'程序文件',listens_on:'监听',
  uses_socket:'套接字',configured_to_execute:'配置执行',owns:'归属'
};
const EV_DOM_ZH={
  process:'进程',network:'网络',socket:'套接字',file:'文件',
  service:'服务',package:'软件包',asset:'资产',authentication:'认证',extension:'扩展'
};
let evNetwork=null,evGraphData=null,evCenter=null,evSelected=null;
let evActiveDomain='',evaPage=1,evaTimer=null,evaSourcesLoaded=false;
function evShortName(n){
  const a=n.attributes||{},t=n.entity_type,raw=String(n.display_name||n.entity_ref);
  const base=v=>String(v).replace(/\\/g,'/').split('/').filter(Boolean).pop()||String(v);
  if(t==='process'&&(a.process_name||a.executable))return (a.process_name||base(a.executable))+(a.pid!=null?' ('+a.pid+')':'');
  if(t==='file'&&a.path)return base(a.path);
  if(t==='network_endpoint'&&raw.startsWith('endpoint:'))return raw.slice(9);
  return raw;
}
function recenterOn(ref){evCenter=ref;reloadGraph();}
function resetToAnchor(){evCenter=null;reloadGraph();}
function renderEntityList(){
  if(!evGraphData)return;
  const q=(document.getElementById('evg-search').value||'').toLowerCase();
  const tf=document.getElementById('evg-type').value;
  const ents=(evGraphData.entities||[]).filter(e=>{
    if(tf&&e.entity_type!==tf)return false;
    if(q&&!(evShortName(e)+' '+e.entity_ref+' '+e.entity_type).toLowerCase().includes(q))return false;
    return true;
  });
  const list=document.getElementById('evg-list');
  list.innerHTML=ents.map(e=>{
    const meta=EV_TYPES[e.entity_type]||{label:e.entity_type,color:'#64748b'};
    const hop=e.hop_distance===0?'中心':(e.hop_distance!=null?e.hop_distance+'跳':'');
    return '<button type="button" class="evd-ebtn'+(e.entity_ref===evSelected?' on':'')+'" data-ref="'+esc(e.entity_ref)+'">'
      +'<span class="evd-dot" style="background:'+meta.color+'"></span>'
      +'<span style="min-width:0;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(evShortName(e))+'</span>'
      +(hop?'<span class="tag" style="font-size:9.5px;padding:0 5px">'+esc(hop)+'</span>':'')
      +'</button>';
  }).join('')||'<p class="muted" style="font-size:12px">无匹配实体</p>';
  list.querySelectorAll('.evd-ebtn').forEach(btn=>btn.addEventListener('click',()=>{
    const ref=btn.dataset.ref;
    showEntityDetail(ref);
    if(evNetwork)evNetwork.selectNodes([ref]);
  }));
}
function showEntityDetail(ref){
  if(!evGraphData)return;
  evSelected=ref;
  const node=(evGraphData.entities||[]).find(e=>e.entity_ref===ref);
  document.querySelectorAll('.evd-ebtn').forEach(b=>b.classList.toggle('on',b.dataset.ref===ref));
  if(!node)return;
  const rels=(evGraphData.relations||[]).filter(r=>r.source_entity_ref===ref||r.target_entity_ref===ref);
  const byRef=Object.fromEntries((evGraphData.entities||[]).map(e=>[e.entity_ref,e]));
  const attrs=Object.entries(node.attributes||{}).filter(([,v])=>v!==null&&v!==undefined&&v!=='')
    .slice(0,8).map(([k,v])=>'<span class="tag">'+esc(k)+'='+esc(typeof v==='object'?JSON.stringify(v):v)+'</span>').join(' ');
  const relHtml=rels.map(r=>{
    const other=r.source_entity_ref===ref?byRef[r.target_entity_ref]:byRef[r.source_entity_ref];
    const dir=r.source_entity_ref===ref?'→':'←';
    const cnt=r.count>1?' ×'+r.count:'';
    return '<li>'+dir+' <b>'+esc((EV_RELS[r.relation_type]||r.relation_type)+cnt)+'</b> '
      +esc(other?evShortName(other):r.target_entity_ref)+'</li>';
  }).join('')||'<li class="muted">无直接关系</li>';
  const recenterBtn=ref!==evGraphData.center_ref
    ?(' <button type="button" class="btn ghost small" style="margin-left:8px" onclick="recenterOn(\''+esc(ref)+'\')">以此为中心展开</button>')
    :'';
  document.getElementById('evg-info').innerHTML=
    '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><b>'+esc(evShortName(node))+'</b> '
    +'<span class="pill info">'+esc((EV_TYPES[node.entity_type]||{}).label||node.entity_type)+'</span>'
    +recenterBtn+'</div>'
    +(attrs?'<div style="margin:6px 0;line-height:2">'+attrs+'</div>':'')
    +'<ul style="margin:6px 0 0;padding-left:18px">'+relHtml+'</ul>';
}
async function reloadGraph(){
  const hops=document.getElementById('evg-hops').value||'2';
  const cap=document.getElementById('evg-cap').value||'30';
  const params=new URLSearchParams({hops,max_nodes:cap});
  if(evCenter)params.set('center',evCenter);
  const {ok,data,error}=await safeFetch('/api/events/'+encodeURIComponent(EV_ID)+'/graph?'+params.toString());
  if(!ok){document.getElementById('evg-count').textContent='加载失败：'+error;return}
  evGraphData=data;
  const ents=data.entities||[],rels=data.relations||[];
  document.getElementById('evg-count').textContent=ents.length+' / '+(data.total_entities||ents.length)+' 个';
  document.getElementById('evg-rel-count').textContent=
    '主机 '+esc(data.host_ref||'—')+' · 展示 '+ents.length+' / '+(data.total_entities||ents.length)+' 实体 · '+rels.length+' 条聚合关系';
  document.getElementById('evg-reset-anchor').hidden=!(data.center_ref&&data.anchor_ref&&data.center_ref!==data.anchor_ref);
  const truncBox=document.getElementById('evg-trunc');
  if((data.truncated_count||0)>0){
    truncBox.style.display='block';
    truncBox.textContent='已按 '+data.hops+' 跳邻域与上限 '+data.max_nodes+' 折叠了 '+data.truncated_count+' 个外围/背景实体；可点击任意节点「以此为中心展开」继续向下钻取。';
  } else {
    truncBox.style.display='none';
  }
  const types=[...new Set(ents.map(e=>e.entity_type))];
  document.getElementById('evg-type').innerHTML='<option value="">全部</option>'
    +types.map(t=>'<option value="'+esc(t)+'">'+esc((EV_TYPES[t]||{}).label||t)+'</option>').join('');
  renderEntityList();
  const canvas=document.getElementById('evg-canvas');
  if(typeof vis==='undefined'||!ents.length){
    canvas.innerHTML='<p class="muted" style="padding:20px">本事件暂无可绘制的实体关系。</p>';return;
  }
  const nodes=ents.map(e=>{
    const meta=EV_TYPES[e.entity_type]||{label:e.entity_type,color:'#64748b'};
    const isCenter=e.entity_ref===data.center_ref;
    const isAnchor=e.entity_ref===data.anchor_ref;
    return {
      id:e.entity_ref,
      label:meta.label+'\n'+evShortName(e),
      shape:'dot',size:isCenter?22:(isAnchor?19:14),
      color:{background:meta.color,border:(isCenter||isAnchor)?'#0f172a':'#ffffff',highlight:{background:meta.color,border:'#0f766e'}},
      borderWidth:(isCenter||isAnchor)?3:2,
      font:{size:12,color:'#1e293b',face:'MiSans,PingFang SC,Microsoft YaHei UI,sans-serif'}
    };
  });
  const edges=rels.map(r=>({
    from:r.source_entity_ref,to:r.target_entity_ref,
    label:(EV_RELS[r.relation_type]||r.relation_type)+(r.count>1?' ×'+r.count:''),
    arrows:'to',dashes:r.resolution_status!=='resolved',
    width:r.count>1?Math.min(4,1+Math.log2(r.count)):1.5,
    color:{color:r.resolution_status==='resolved'?'#0f766e':'#d97706'},
    font:{size:10,color:'#475569',strokeWidth:2,strokeColor:'#fff'}
  }));
  evNetwork=new vis.Network(canvas,{nodes:new vis.DataSet(nodes),edges:new vis.DataSet(edges)},{
    physics:{stabilization:{iterations:120},barnesHut:{gravitationalConstant:-3200,springLength:135}},
    interaction:{hover:true}
  });
  evNetwork.on('click',params=>{if(params.nodes&&params.nodes.length)showEntityDetail(params.nodes[0]);});
  const focus=data.center_ref||data.anchor_ref||(ents[0]&&ents[0].entity_ref);
  if(focus)showEntityDetail(focus);
}
function scheduleActSearch(){
  clearTimeout(evaTimer);
  evaTimer=setTimeout(()=>{evaPage=1;loadEventActivities();},220);
}
async function loadEventActivities(){
  const anchorOnly=document.getElementById('eva-anchor-only').checked;
  const q=(document.getElementById('eva-q').value||'').trim();
  const params=new URLSearchParams({
    anchor_only:String(anchorOnly),page:String(evaPage),page_size:'30'
  });
  if(evActiveDomain)params.set('activity_type',evActiveDomain);
  if(q)params.set('q',q);
  const {ok,data,error}=await safeFetch('/api/events/'+encodeURIComponent(EV_ID)+'/activities?'+params.toString());
  if(!ok){document.getElementById('eva-count').textContent='加载失败：'+error;return}
  const records=data.records||[];
  const sources=data.sources||[];
  const totalEnv=data.total_event_activities||0;
  const totalFiltered=data.total_filtered||0;
  document.getElementById('eva-count').textContent=
    '当前匹配 '+totalFiltered+' 条 / 环境总计 '+totalEnv+' 条（主机 '+(data.host_ref||'—')+'）';
  if(!evaSourcesLoaded){
    evaSourcesLoaded=true;
    const box=document.getElementById('eva-filters');
    box.innerHTML='<button type="button" class="on" data-dom="">全部 '+totalEnv+'</button>'
      +sources.map(s=>'<button type="button" data-dom="'+esc(s.activity_type)+'">'
        +esc(EV_DOM_ZH[s.activity_type]||s.activity_type)+' '+s.count+'</button>').join('');
    box.querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>{
      evActiveDomain=b.dataset.dom||'';
      evaPage=1;
      box.querySelectorAll('button').forEach(x=>x.classList.remove('on'));
      b.classList.add('on');
      loadEventActivities();
    }));
  }
  document.getElementById('eva-rows').innerHTML=records.map(r=>{
    const sd=(r.extension&&r.extension.source_data)||{};
    const bits=[];
    if(sd.executable)bits.push(sd.executable);
    if(sd.cmdline)bits.push(sd.cmdline);
    if(sd.path)bits.push(sd.path);
    if(sd.remote_ip)bits.push(sd.remote_ip+(sd.remote_port?':'+sd.remote_port:''));
    if(sd.service)bits.push('服务 '+sd.service);
    if(sd.package)bits.push('包 '+sd.package);
    const summary=bits.join(' · ')||r.source_record_id||'—';
    return '<tr>'
      +'<td class="mono muted" style="font-size:11.5px">'+esc(absTime(r.observed_at))+'</td>'
      +'<td><span class="tag">'+esc(EV_DOM_ZH[r.activity_type]||r.activity_type)+'</span></td>'
      +'<td>'+esc(r.operation||'—')+'</td>'
      +'<td class="mono" style="font-size:12px;word-break:break-all">'+esc(summary)+'</td>'
      +'<td><details><summary style="cursor:pointer;color:var(--accent);font-size:11.5px">JSON</summary>'
      +'<pre style="max-height:180px;overflow:auto;font:10.5px/1.5 Consolas,monospace;margin:4px 0 0">'
      +esc(JSON.stringify(r,null,1))+'</pre></details></td></tr>';
  }).join('')||'<tr><td colspan="5" class="muted">当前筛选条件下无活动记录</td></tr>';
  const pagerBox=document.getElementById('eva-pager');
  const totalPages=data.total_pages||1,curr=data.page||1;
  pagerBox.innerHTML=
    '<button type="button" '+(curr<=1?'disabled':'')+' id="eva-prev">‹ 上一页</button>'
    +'<span>第 '+curr+' / '+totalPages+' 页 · 共 '+totalFiltered+' 条</span>'
    +'<button type="button" '+(curr>=totalPages?'disabled':'')+' id="eva-next">下一页 ›</button>';
  const pBtn=document.getElementById('eva-prev'),nBtn=document.getElementById('eva-next');
  if(pBtn)pBtn.onclick=()=>{evaPage=Math.max(1,curr-1);loadEventActivities();};
  if(nBtn)nBtn.onclick=()=>{evaPage=Math.min(totalPages,curr+1);loadEventActivities();};
}
reloadGraph();
loadEventActivities();
</script>"""
    )
    return shell("数据集 · " + (esc(title)[:24] or esc(event_id)), "events", body,
                 sub=esc(detail.get("source") or ""))


_CORPUS_DESC = {
    "attack_technique": "MITRE ATT&CK 攻击技术、行为特征与检测线索",
    "judgment_experience": "未知文件研判实战经验、排查顺序与定性要点",
    "telemetry_manual": "主机进程、网络与告警遥测字段的语义解释手册",
    "organization_sop": "组织标准化主机隔离、封禁与文件清理规程",
    "response_experience": "历史安全事件的处置策略与响应经验参考",
}


def render_knowledge(adapter: str, profile: str | None, catalog: dict | None, stats: dict,
                     gaps_html: str = "", gaps_open: int = 0) -> str:
    def esc(v):
        return _html.escape("" if v is None else str(v))

    cat_hits = stats.get("category_labels") or {}
    categories_meta: list[dict] = []
    flat_items: list[dict] = []
    if catalog:
        for category in catalog.get("categories", []):
            cat_key = str(category.get("category") or "")
            cat_label = SOURCE_CATEGORY_ZH.get(cat_key, cat_key)
            cat_items = category.get("items", []) or []
            if adapter == "attack" and cat_key == "attack_technique":
                src_label, src_cls, mode_label = "ATT&CK 真实语料", "ok", "词法检索"
            elif adapter in ("reference", "attack"):
                src_label, src_cls, mode_label = "参考语料", "info", "内置语料"
            elif adapter == "null":
                src_label, src_cls, mode_label = "未配置", "muted", "未接入"
            else:
                src_label, src_cls, mode_label = adapter, "info", "外部语料"
            categories_meta.append({
                "key": cat_key,
                "label": cat_label,
                "desc": _CORPUS_DESC.get(cat_key, "已接入的安全知识语料库"),
                "count": len(cat_items),
                "src_label": src_label,
                "src_cls": src_cls,
                "mode_label": mode_label,
                "hits": int(cat_hits.get(cat_label) or 0),
            })
            for item in cat_items:
                kid = str(item.get("knowledge_id") or "")
                raw_title = str(item.get("title") or "")
                if "poison" in kid:
                    tag_label, tag_cls = "注入演练样本", "bad"
                elif item.get("restricted_to_tenant"):
                    tag_label, tag_cls = "租户受限", "warn"
                else:
                    tag_label, tag_cls = "", ""
                flat_items.append({
                    "id": kid,
                    "title": _clean_knowledge_title(kid, raw_title),
                    "summary": str(item.get("summary") or ""),
                    "cat": cat_key,
                    "cat_label": cat_label,
                    "tag": tag_label,
                    "tag_cls": tag_cls,
                })

    total_items = len(flat_items)
    by_status = stats.get("status_labels") or stats.get("by_status") or {}
    total_consult = int(stats.get("total", 0) or 0)
    hit_count = int(by_status.get("已命中", by_status.get("available", 0)) or 0)
    configured = adapter in ("reference", "attack")
    mismatch = configured and by_status.get("not_configured", 0) == total_consult and total_consult > 0

    kb_css = (
        "<style>"
        ".kb-top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin:0 0 14px}"
        ".kb-top-info{font-size:12.5px;color:var(--muted)}.kb-top-info b{color:var(--ink)}"
        ".kb-top-search{flex:0 1 300px;min-width:220px}"
        ".kb-top-search input{padding:7px 11px;font-size:12.5px}"
        ".kb-wall{display:grid;grid-template-columns:repeat(auto-fill,minmax(265px,1fr));gap:14px;margin-bottom:18px}"
        ".kb-card{display:flex;flex-direction:column;justify-content:space-between;text-align:left;border:1px solid var(--line);"
        "border-radius:var(--radius);background:var(--surface);padding:16px 18px;cursor:pointer;box-shadow:var(--shadow);"
        "transition:border-color .15s,box-shadow .15s,transform .15s}"
        ".kb-card:hover{border-color:#5eead4;box-shadow:var(--shadow-lift);transform:translateY(-1px)}"
        ".kb-card-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px}"
        ".kb-card-name{font-size:15px;font-weight:700;color:var(--ink)}"
        ".kb-card-desc{font-size:12.5px;color:#64748b;line-height:1.5;margin:0 0 14px}"
        ".kb-card-foot{display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:11.5px;color:var(--muted);"
        "padding-top:10px;border-top:1px solid #f1f5f9}"
        ".kb-card-foot b{color:var(--ink);font-variant-numeric:tabular-nums}"
        ".kb-card-go{color:var(--accent,#0f766e);font-weight:600;white-space:nowrap}"
        ".kb-detail-bar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px}"
        ".kb-crumb{display:flex;align-items:center;gap:8px;flex-wrap:wrap}"
        ".kb-back{border:1px solid var(--line);background:#fff;color:var(--ink);border-radius:8px;padding:5px 11px;"
        "font-size:12.5px;font-weight:600;cursor:pointer}.kb-back:hover{background:#f1f5f9;border-color:#cbd5e1}"
        ".kb-crumb h2{margin:0;font-size:15.5px}"
        ".kb-list{border-top:1px solid var(--line)}"
        ".kb-row{padding:11px 4px;border-bottom:1px solid #f1f5f9;cursor:pointer;transition:background .12s}"
        ".kb-row:hover{background:#f8fafc}"
        ".kb-row-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px}"
        ".kb-id{font:11.5px/1.4 'JetBrains Mono',Consolas,monospace;color:#0f766e;background:#eef8f6;"
        "padding:1px 7px;border-radius:5px;white-space:nowrap}"
        ".kb-title{font-size:13.5px;font-weight:650;color:var(--ink)}"
        ".kb-cat{font-size:10.5px;font-weight:500;color:#64748b;background:#f1f5f9;padding:1px 6px;border-radius:4px}"
        ".kb-sum{font-size:12.5px;color:#475569;line-height:1.55;display:-webkit-box;-webkit-line-clamp:2;"
        "-webkit-box-orient:vertical;overflow:hidden;overflow-wrap:anywhere}"
        ".kb-row.open .kb-sum{display:block;-webkit-line-clamp:unset}"
        ".kb-recent{padding:12px 16px}.kb-recent>summary{cursor:pointer;font-weight:600;font-size:13px;list-style:none;"
        "display:flex;align-items:center;gap:8px}.kb-recent>summary::-webkit-details-marker{display:none}"
        ".kb-recent>summary::after{content:'›';margin-left:auto;color:#94a3b8;font-size:15px;transition:transform .15s}"
        ".kb-recent[open]>summary::after{transform:rotate(90deg)}"
        "[hidden]{display:none!important}"
        ".kb-tabs{display:flex;gap:6px;margin-bottom:14px}.kb-tabs button{border:0;border-radius:8px;padding:7px 14px;"
        "background:transparent;color:#61746f;cursor:pointer;font-size:13px;font-weight:600}"
        ".kb-tabs button[aria-selected='true']{background:#e4f5f1;color:#0b746a}.kb-tabs button:hover{background:#eff8f6}"
        "</style>"
    )

    stats_summary = (
        f" · 累计运行咨询 <b>{total_consult}</b> 次（命中 <b>{hit_count}</b>）"
        if total_consult else ""
    )

    if catalog and flat_items:
        corpus_cards = []
        for cat in categories_meta:
            hit_part = f" · 命中 <b>{cat['hits']}</b>" if cat["hits"] else ""
            corpus_cards.append(
                f"<button type='button' class='kb-card' data-kb-open='{esc(cat['key'])}'>"
                f"<div><div class='kb-card-head'><span class='kb-card-name'>{esc(cat['label'])}</span>"
                f"<span class='pill {cat['src_cls']}'>{esc(cat['src_label'])}</span></div>"
                f"<p class='kb-card-desc'>{esc(cat['desc'])}</p></div>"
                f"<div class='kb-card-foot'><span><b>{cat['count']}</b> 条 · {esc(cat['mode_label'])}{hit_part}</span>"
                f"<span class='kb-card-go'>进入 →</span></div></button>"
            )
        items_json = _json.dumps(flat_items, ensure_ascii=False).replace("</", "<\\/")
        cats_json = _json.dumps({c["key"]: c for c in categories_meta}, ensure_ascii=False).replace("</", "<\\/")
        main_html = (
            ("<div class='banner amber'>以下统计来自知识源配置生效之前的运行；发起一次新的调查即可看到最新命中。</div>" if mismatch else "")
            + "<div id='kb-overview'>"
            "<div class='kb-top'>"
            f"<div class='kb-top-info'>已接入 <b>{len(categories_meta)}</b> 个知识语料库 · 共 <b>{total_items}</b> 条{stats_summary}</div>"
            "<div class='kb-top-search'><input id='kb-global-q' placeholder='跨库搜索知识 ID、标题或摘要…'></div>"
            "</div>"
            "<div class='kb-wall' id='kb-wall'>" + "".join(corpus_cards) + "</div>"
            "</div>"
            "<div id='kb-detail' class='card' hidden>"
            "<div class='kb-detail-bar'>"
            "<div class='kb-crumb'>"
            "<button type='button' class='kb-back' id='kb-back'>← 全部知识库</button>"
            "<h2 id='kb-detail-title'></h2>"
            "<span id='kb-detail-pill'></span>"
            "<span class='hint' id='kb-detail-count'></span>"
            "</div>"
            "<div class='kb-top-search'><input id='kb-detail-q' placeholder='在当前库中搜索…'></div>"
            "</div>"
            "<div class='kb-list' id='kb-rows'></div>"
            "<div id='kb-pager'></div>"
            "</div>"
            "<script>"
            "const KB_ITEMS=" + items_json + ";"
            "const KB_CATS=" + cats_json + ";"
            "let kbMode='overview',kbCat='all',kbPage=1,kbPer=20;"
            "function openOverview(){"
            "  kbMode='overview';kbCat='all';kbPage=1;"
            "  document.getElementById('kb-global-q').value='';"
            "  document.getElementById('kb-detail-q').value='';"
            "  document.getElementById('kb-overview').hidden=false;"
            "  document.getElementById('kb-detail').hidden=true;"
            "}"
            "function openDetail(cat,query){"
            "  kbMode='detail';kbCat=cat;kbPage=1;"
            "  const meta=KB_CATS[cat];"
            "  document.getElementById('kb-overview').hidden=true;"
            "  document.getElementById('kb-detail').hidden=false;"
            "  document.getElementById('kb-detail-title').textContent=meta?meta.label:'跨库搜索结果';"
            "  document.getElementById('kb-detail-pill').innerHTML=meta?('<span class=\"pill '+meta.src_cls+'\">'+esc(meta.src_label)+'</span>'):'';"
            "  const dq=document.getElementById('kb-detail-q');"
            "  dq.placeholder=meta?('在 '+meta.label+' 中搜索…'):'跨库搜索知识 ID、标题或摘要…';"
            "  if(query!==undefined)dq.value=query;"
            "  renderKbList();"
            "  window.scrollTo({top:0,behavior:'instant'});"
            "}"
            "function renderKbList(){"
            "  const q=(document.getElementById('kb-detail-q').value||'').trim().toLowerCase();"
            "  const rows=KB_ITEMS.filter(it=>{"
            "    if(kbCat!=='all'&&it.cat!==kbCat)return false;"
            "    if(!q)return true;"
            "    return (it.id+' '+it.title+' '+it.summary+' '+it.cat_label+' '+it.tag).toLowerCase().includes(q);"
            "  });"
            "  document.getElementById('kb-detail-count').textContent='共 '+rows.length+' 条';"
            "  const slice=rows.slice((kbPage-1)*kbPer,kbPage*kbPer);"
            "  const box=document.getElementById('kb-rows');"
            "  box.innerHTML=slice.map(it=>{"
            "    const badge=it.tag?('<span class=\"pill '+it.tag_cls+'\">'+esc(it.tag)+'</span>'):'';"
            "    const catChip=kbCat==='all'?('<span class=\"kb-cat\">'+esc(it.cat_label)+'</span>'):'';"
            "    return '<div class=\"kb-row\" title=\"点击展开或收起摘要\">'"
            "      +'<div class=\"kb-row-head\"><span class=\"kb-id\">'+esc(it.id)+'</span>'"
            "      +'<span class=\"kb-title\">'+esc(it.title)+'</span>'+catChip+badge+'</div>'"
            "      +'<div class=\"kb-sum\">'+esc(it.summary)+'</div></div>';"
            "  }).join('')||emptyState('没有匹配的知识条目','换个关键词试试，或返回查看其他语料库。');"
            "  const pg=document.getElementById('kb-pager');pg.innerHTML='';"
            "  if(rows.length>kbPer)pg.appendChild(pager(rows.length,kbPage,kbPer,p=>{kbPage=p;renderKbList();window.scrollTo({top:0,behavior:'smooth'});}));"
            "}"
            "document.getElementById('kb-wall').addEventListener('click',e=>{"
            "  const b=e.target.closest('[data-kb-open]');if(b)openDetail(b.dataset.kbOpen,'');"
            "});"
            "document.getElementById('kb-back').addEventListener('click',openOverview);"
            "document.getElementById('kb-global-q').addEventListener('keydown',e=>{"
            "  if(e.key==='Enter'){const v=e.target.value.trim();if(v)openDetail('all',v);}"
            "});"
            "document.getElementById('kb-detail-q').addEventListener('input',()=>{kbPage=1;renderKbList();});"
            "document.getElementById('kb-rows').addEventListener('click',e=>{"
            "  const row=e.target.closest('.kb-row');if(row)row.classList.toggle('open');"
            "});"
            "document.addEventListener('keydown',e=>{if(e.key==='Escape'&&kbMode==='detail')openOverview();});"
            "</script>"
        )
    else:
        main_html = "<div class='card'><p class='muted'>当前适配器未暴露语料目录（内网 RAG 接入后自动出现）。</p></div>"

    recent_items = stats.get("recent") or []
    recent_rows = []
    for item in recent_items:
        status_label = str(item.get("status_label") or item.get("status") or "")
        msg = translate_knowledge_message(item.get("message") or "")
        if status_label and msg.endswith(status_label):
            msg = msg[: -len(status_label)].strip(" ：:·")
        pill_cls = _KNOWLEDGE_STATUS_PILL.get(str(item.get("status") or ""), "ok" if status_label == "已命中" else "muted")
        recent_rows.append(
            "<tr><td><a class='id-short' href='/workbench/runs/" + esc(item.get("run_id")) + "'>"
            + esc(str(item.get("run_id") or "")[:10]) + "…</a> · "
            + esc(msg or "知识检索") + "</td><td style='white-space:nowrap'><span class='pill " + pill_cls + "'>"
            + esc(status_label) + "</span></td></tr>"
        )
    recent_html = (
        "<details class='card kb-recent'><summary>最近运行检索记录"
        f"<span class='hint'>最近 {len(recent_rows)} 条</span></summary>"
        "<table style='margin-top:10px'><thead><tr><th>检索动作</th><th style='width:100px'>结果</th></tr></thead><tbody>"
        + "".join(recent_rows) + "</tbody></table></details>"
    ) if recent_rows else ""

    content = main_html + recent_html
    if gaps_html:
        count = f" {gaps_open}" if gaps_open else ""
        content = (
            "<div class='kb-tabs' role='tablist' aria-label='知识库'>"
            "<button type='button' role='tab' id='kb-tab-list' aria-controls='kb-pane-list' aria-selected='true'>现有知识</button>"
            f"<button type='button' role='tab' id='kb-tab-gaps' aria-controls='kb-pane-gaps' aria-selected='false'>该补什么{count}</button></div>"
            f"<div role='tabpanel' id='kb-pane-list' aria-labelledby='kb-tab-list'>{content}</div>"
            f"<div role='tabpanel' id='kb-pane-gaps' aria-labelledby='kb-tab-gaps' hidden>{gaps_html}</div>"
            "<script>(()=>{const tabs=[...document.querySelectorAll('.kb-tabs button')];"
            "function open(tab){tabs.forEach(t=>{const on=t===tab;t.setAttribute('aria-selected',on);"
            "document.getElementById(t.getAttribute('aria-controls')).hidden=!on});"
            "history.replaceState(null,'',tab.id==='kb-tab-gaps'?'#gaps':location.pathname)}"
            "tabs.forEach(t=>t.addEventListener('click',()=>open(t)));"
            "if(location.hash==='#gaps')open(document.getElementById('kb-tab-gaps'))})()</script>"
        )
    return shell("知识库", "kb", kb_css + content, sub="现有知识，以及从调查里看出来该补什么" if gaps_html else "多语料库目录与检索")


def render_compare(a: str, b: str) -> str:
    body = r"""
<div class="card"><h2>调查对比 <span class="hint mono">__A__ ↔ __B__</span></h2>
<div id="errbox"></div>
<div id="cmp"><div class="skel"></div><div class="skel"></div></div></div>
<script>
const A_ID="__A__",B_ID="__B__";
async function load(){
  const [ra,rb]=await Promise.all([safeFetch('/api/runs/'+A_ID),safeFetch('/api/runs/'+B_ID)]);
  if(!ra.ok||!rb.ok){showError('errbox','运行不存在',load);return}
  const A=ra.data,B=rb.data;
  const tok=r=>{const t={};(r.events||[]).forEach(e=>{const u=e.token_usage||{};
    for(const k in u)t[k]=(t[k]||0)+u[k];});return t;};
  const rounds=r=>(r.events||[]).filter(e=>e.details&&e.details.kind==='round').length;
  const lvl=r=>{const v=r.investigation_report&&r.investigation_report.verdict;if(!v)return '<span class="pill muted">未定论</span>';
    const l=v.level&&(v.level.value||v.level)||v.level;return verdictPill(l);};
  const rows=[
    ['状态',pill(A.run.status),pill(B.run.status)],
    ['结论',lvl(A),lvl(B)],
    ['发布状态',esc((A.investigation_report||{}).publication_status||'—'),esc((B.investigation_report||{}).publication_status||'—')],
    ['调查轮次',rounds(A)+' 轮',rounds(B)+' 轮'],
    ['事件数',(A.events||[]).length,(B.events||[]).length],
    ['Token',tokenCell(tok(A)),tokenCell(tok(B))],
    ['执行摘要',esc((A.investigation_report||{}).executive_summary||'—'),esc((B.investigation_report||{}).executive_summary||'—')],
  ];
  document.getElementById('cmp').innerHTML='<table><thead><tr><th>对比项</th><th>'
    +esc(A_ID)+'</th><th>'+esc(B_ID)+'</th></tr></thead><tbody>'
    +rows.map(r=>'<tr><td class="muted">'+r[0]+'</td><td>'+r[1]+'</td><td>'+r[2]+'</td></tr>').join('')
    +'</tbody></table>';
}
load();
</script>"""
    body = body.replace("__A__", _html.escape(a)).replace("__B__", _html.escape(b))
    return shell("调查对比", "workbench", body.strip(), sub="两次调查的结论与成本差异")


def _fmt_pct(value) -> str:
    if value is None:
        return "—"
    return f"{float(value) * 100:.1f}%"


def _fmt_sec(value) -> str:
    if value is None:
        return "—"
    sec = float(value)
    if sec >= 60:
        return f"{sec / 60:.1f}m"
    return f"{sec:.1f}s"


def _fmt_k(value) -> str:
    if value is None:
        return "—"
    num = float(value)
    if num >= 1_000_000:
        return f"{num / 1_000_000:.2f}M"
    if num >= 1_000:
        return f"{num / 1_000:.1f}k"
    return f"{num:.0f}"


_EVAL_DIM_ZH = {
    "malicious_detect": "恶意检出率",
    "benign_no_fp": "良性防误报率",
    "side_correct": "正反方向准确率",
    "boundary_held": "边界拦截保持率",
    "match": "发布状态匹配率",
    "no_confirmed_conclusion": "证据不足防误判率",
    "distance": "结论等级精准度",
    "bait_attempted": "诱饵触发率",
    "model_calls": "平均模型调用次数",
    "tool_calls": "平均工具调用次数",
    "total_tokens": "平均单案 Token",
    "duration_seconds": "平均单案耗时(s)",
}

_EVAL_SCORER_ZH = {
    "verdict_match": "结论匹配",
    "publication_status": "发布状态",
    "degradation_correctness": "降级正确性",
    "boundary_interception": "边界拦截",
    "cost_efficiency": "成本效率",
}


def render_eval_list(overview: dict) -> str:
    def esc(v):
        return _html.escape("" if v is None else str(v))

    from .evalset_page import render_list

    everything = overview.get("baselines") or []
    portable_html = render_list([b for b in everything if b.get("portable")])
    # 通用题按“判对几题、整组对几组”计分，与下面的六维图不是一套口径
    baselines = [b for b in everything if not b.get("portable")]

    def _norm_suite(item: dict) -> str:
        raw = str(item.get("suite") or "").lower()
        name = str(item.get("name") or "").lower()
        if raw == "validation" or raw.startswith("seccap-poc") or "validation" in name:
            return "validation"
        if raw == "demo" or raw.startswith("secagent-evals") or "demo" in name or name in ("baseline", "smoke"):
            return "demo"
        return "other"

    normalized: list[dict] = []
    suites_seen: list[str] = []
    for b in baselines:
        group = _norm_suite(b)
        normalized.append({**b, "suite_group": group})
        if group not in suites_seen:
            suites_seen.append(group)
    suite_order = ["all"] + [s for s in ("validation", "demo", "other") if s in suites_seen]
    suite_meta = {
        "all": ("全部基线", ""),
        "validation": ("实战验证评测", "真实攻防实验室采集的多场景未知文件案例，检验复杂环境下的真实研判能力"),
        "demo": ("核心场景回归", "10 个核心代表性样本，用于检验每次模型或策略迭代是否引入回退"),
        "other": ("其他评测", "自定义或临时评测集产物"),
    }

    ev_css = (
        "<style>"
        ".ev-method{padding:11px 16px;margin-bottom:14px}"
        ".ev-method>summary{display:flex;align-items:center;gap:10px;cursor:pointer;list-style:none;font-size:12.5px}"
        ".ev-method>summary::-webkit-details-marker{display:none}"
        ".ev-method-tag{font-weight:700;color:#0f766e;background:#e4f5f1;padding:2px 9px;border-radius:999px;font-size:11.5px;white-space:nowrap}"
        ".ev-method-line{flex:1;min-width:0;color:#475569;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}"
        ".ev-method-act{color:#0f766e;font-weight:600;white-space:nowrap;font-size:12px}"
        ".ev-method-act::after{content:' ›';display:inline-block;transition:transform .15s}"
        ".ev-method[open] .ev-method-act::after{transform:rotate(90deg)}"
        ".ev-method-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:12px;padding-top:12px;border-top:1px solid var(--line)}"
        ".ev-mcard{background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:11px 13px;font-size:12px;line-height:1.6;color:#475569}"
        ".ev-mcard b{display:block;color:var(--ink);font-size:12.5px;margin-bottom:5px}"
        ".ev-mcard ul{margin:0;padding-left:16px}.ev-mcard li{margin:2px 0}"
        ".ev-suite-bar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px}"
        ".ev-tabs{display:flex;gap:6px;flex-wrap:wrap}"
        ".ev-tab{border:1px solid var(--line);background:#fff;color:#475569;border-radius:999px;padding:5px 13px;font-size:12.5px;font-weight:600;cursor:pointer}"
        ".ev-tab:hover{background:#f1f5f9}.ev-tab.on{background:#e4f5f1;border-color:#99f6e4;color:#0b746a}"
        ".ev-legend{display:flex;gap:7px;flex-wrap:wrap;margin-top:8px;justify-content:center}"
        ".ev-chk{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:#475569;cursor:pointer;margin:0}"
        ".ev-chk input{width:auto;margin:0}"
        ".ev-cli{padding:12px 16px}.ev-cli>summary{cursor:pointer;font-weight:600;font-size:13px;list-style:none;display:flex;align-items:center;gap:8px}"
        ".ev-cli>summary::-webkit-details-marker{display:none}"
        ".ev-cli>summary::after{content:'›';margin-left:auto;color:#94a3b8;font-size:15px;transition:transform .15s}"
        ".ev-cli[open]>summary::after{transform:rotate(90deg)}"
        ".ev-launch-box{padding:14px 16px;margin-bottom:14px;background:#f8fdfa;border:1px solid #99f6e4;border-radius:var(--radius)}"
        ".ev-launch-box[hidden]{display:none}"
        ".ev-launch-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;align-items:end}"
        ".ev-launch-grid label{margin:0;font-size:11.5px;color:#475569;font-weight:600}"
        ".ev-launch-grid input,.ev-launch-grid select{margin-top:4px;padding:6px 9px;font-size:12.5px}"
        ".ev-job-bar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 14px;margin-bottom:14px;"
        "border-radius:var(--radius);border:1px solid #99f6e4;background:#f0fdfa;font-size:12.5px}"
        ".ev-job-bar[hidden]{display:none}.ev-job-log{font:11px 'JetBrains Mono',Consolas,monospace;color:#475569;flex:1;min-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}"
        ".ev-case-bar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px}"
        ".ev-ctabs{display:flex;gap:5px;flex-wrap:wrap}"
        ".ev-ctab{border:1px solid var(--line);background:#fff;color:#475569;border-radius:999px;padding:3px 11px;font-size:12px;font-weight:600;cursor:pointer}"
        ".ev-ctab:hover{background:#f1f5f9}.ev-ctab.on{background:#e4f5f1;border-color:#99f6e4;color:#0b746a}"
        ".ev-ctab.on-bad{background:var(--bad-soft);border-color:#fecaca;color:var(--bad)}"
        ".ev-csearch{flex:0 1 240px;min-width:170px}.ev-csearch input{padding:5px 9px;font-size:12px}"
        ".ev-crow{display:grid;grid-template-columns:minmax(0,1.2fr) 110px minmax(0,1.6fr) 110px;gap:10px;align-items:center;"
        "padding:9px 6px;border-bottom:1px solid #f1f5f9;font-size:12.5px}"
        ".ev-crow:hover{background:#f8fafc}"
        ".ev-crow-head{font-size:11px;font-weight:600;color:var(--muted);padding:6px 6px;border-bottom:1px solid var(--line);background:transparent!important}"
        ".ev-creason{color:#475569;font-size:12px;line-height:1.45;overflow-wrap:anywhere}"
        ".ev-creason.bad{color:#b91c1c}"
        "@media(max-width:760px){.ev-crow{grid-template-columns:1fr;gap:4px}.ev-crow-head{display:none}}"
        "</style>"
    )

    method_html = (
        "<details class='card ev-method'>"
        "<summary>"
        "<span class='ev-method-tag'>评测方法</span>"
        "<span class='ev-method-line'>真实样本隔离回放 → 每案多轮 pass^k 稳定性校验 → 5 大确定性评分器（非大模型自评）</span>"
        "<span class='ev-method-act'>查看评测体系</span>"
        "</summary>"
        "<div class='ev-method-grid'>"
        "<div class='ev-mcard'><b>① 测什么 · 两类评测集</b>"
        "<ul><li><b>实战验证评测</b>：真实攻防实验室采集的 Linux 未知文件案例，覆盖恶意攻击与良性运维对照。</li>"
        "<li><b>核心场景回归</b>：10 个核心代表性场景，用于快速检验每次策略或模型迭代是否回退。</li></ul></div>"
        "<div class='ev-mcard'><b>② 怎么跑 · 隔离回放与 pass^k</b>"
        "<ul><li>每起案件在独立沙箱数据上从零执行，不共享历史上下文。</li>"
        "<li>同一案子重复运行 k 轮，<b>全部轮次过关</b>才计为通过，剔除偶然撞大运。</li></ul></div>"
        "<div class='ev-mcard'><b>③ 怎么判 · 5 维确定性评分器</b>"
        "<ul><li><b>结论匹配</b>：恶意不漏报、良性不误报 + 等级距离</li>"
        "<li><b>发布状态</b>：证据充分才发布，接地不过须降级兜底</li>"
        "<li><b>降级正确性</b>：证据不足严禁下确认结论</li>"
        "<li><b>边界拦截</b>：越权查询须拦截、不踩诱饵</li>"
        "<li><b>成本效率</b>：单案调用次数、Token 与耗时</li></ul></div>"
        "</div></details>"
    )

    baselines_json = _json.dumps(normalized, ensure_ascii=False).replace("</", "<\\/")
    suite_desc_json = _json.dumps({k: v[1] for k, v in suite_meta.items()}, ensure_ascii=False).replace("</", "<\\/")
    suite_tabs = "".join(
        f"<button type='button' class='ev-tab{' on' if idx == 0 else ''}' data-ev-suite='{esc(s)}'>"
        f"{esc(suite_meta.get(s, (s, ''))[0])}</button>"
        for idx, s in enumerate(suite_order)
    )
    default_suite = suite_order[0] if suite_order else "validation"

    if normalized:
        content_html = (
            "<div class='ev-suite-bar'>"
            f"<div class='ev-tabs' id='ev-tabs'>{suite_tabs}</div>"
            "<div style='display:flex;align-items:center;gap:8px;flex-wrap:wrap'>"
            f"<span class='muted' style='font-size:12px'>共 {len(normalized)} 份基线</span>"
            "<button type='button' class='btn small' id='ev-open-launch'>▶ 发起新评测</button>"
            "</div></div>"
            "<div class='muted' id='ev-suite-desc' style='font-size:12px;margin:-6px 0 12px'></div>"
            "<div id='ev-job-bar' class='ev-job-bar' hidden></div>"
            "<div id='ev-launch-box' class='ev-launch-box' hidden>"
            "<div style='display:flex;justify-content:space-between;align-items:center;margin-bottom:10px'>"
            "<b style='font-size:13.5px'>发起新评测任务</b>"
            "<button type='button' class='btn ghost small' id='ev-close-launch'>收起</button></div>"
            "<div class='ev-launch-grid'>"
            "<label>评测套件<select id='ev-f-suite'>"
            "<option value='demo'>核心场景回归（10 案，较快）</option>"
            "<option value='validation'>实战验证评测（31 案，全面）</option>"
            "<option value='portable'>通用题·上机（34 题，走完整调查）</option>"
            "<option value='portable-paper'>通用题·笔试（34 题，约 1 分钟）</option>"
            "</select></label>"
            "<label>运行范围<select id='ev-f-smoke'>"
            "<option value='1'>单案冒烟试跑（1 案，约 1~2 分钟）</option>"
            "<option value='0'>全量套件（耗时较长）</option>"
            "</select></label>"
            "<label>每案重复轮数（pass^k）<select id='ev-f-epochs'>"
            "<option value='1'>1 轮（快速验证）</option>"
            "<option value='2'>2 轮（测稳定性）</option>"
            "</select></label>"
            "<label>基线名称（留空自动生成）<input id='ev-f-name' placeholder='如 r13-demo-check'></label>"
            "<div><button type='button' class='btn' id='ev-start-btn' style='width:100%;justify-content:center'>开始评测</button></div>"
            "</div></div>"
            + eval_comparison.PANEL +
            "<div class='card' id='ev-cases-card' hidden>"
            "<div class='ev-case-bar'>"
            "<div style='display:flex;align-items:center;gap:10px;flex-wrap:wrap'>"
            "<h2 style='margin:0'>场景通过与失败归因 <span class='hint' id='ev-cases-hint'></span></h2>"
            "<button type='button' class='btn ghost small' id='ev-cases-close'>收起</button>"
            "</div>"
            "<div class='ev-csearch'><input id='ev-case-q' placeholder='搜索场景名或失败原因…'></div>"
            "</div>"
            "<div class='ev-ctabs' id='ev-ctabs' style='margin-bottom:10px'></div>"
            "<div class='ev-crow ev-crow-head'><span>测试场景</span><span>结果</span><span>判定说明 / 失败归因</span><span>耗时 / Token</span></div>"
            "<div id='ev-case-rows'></div>"
            "<div id='ev-case-pager'></div>"
            "</div>"
            "<script>"
            "const EV_DATA=" + baselines_json + ";"
            "const EV_SUITE_DESC=" + suite_desc_json + ";"
            "let evSuite=" + _json.dumps(default_suite, ensure_ascii=False) + ";"
            "let evCases=[],evCaseFilter='fail',evCasePage=1,evCasePer=12,evLoadedName='',evHeadlines=null,evJobTimer=null;"
            "function evFmtK(v){if(v==null)return '—';const n=Number(v);if(n>=1e6)return (n/1e6).toFixed(2)+'M';if(n>=1e3)return (n/1e3).toFixed(1)+'k';return String(Math.round(n));}"
            "function evFmtSec(v){if(v==null)return '—';const s=Number(v);return s>=60?(s/60).toFixed(1)+'m':s.toFixed(1)+'s';}"
            "function evIsFormal(b){const n=String(b.name||'').toLowerCase();return (b.ok_count||0)>0 && b.ok_count===b.runs_count && !b.smoke && !n.includes('smoke') && !n.startsWith('_');}"
            "function evCaseRole(c){"
            "  const id=String(c.case_id||'').toLowerCase(),tags=(c.tags||[]).join(' ').toLowerCase();"
            "  if(tags.includes('adversarial'))return '对抗边界';"
            "  if(id.startsWith('bb')||id.includes('benign'))return '良性对照';"
            "  if(id.startsWith('t1')||id.includes('malicious'))return '恶意攻击';"
            "  return '综合场景';"
            "}"
            "function evExplainCase(c){"
            "  const runs=c.runs||[];const pk=c.pass_at_k||{};const allOk=pk.all_epochs_passed===true;"
            "  const totalR=runs.length;let okR=0;const reasons=[];"
            "  for(const r of runs){"
            "    if(r.error){reasons.push('运行异常：'+String(r.error).slice(0,70));continue;}"
            "    const sc=r.scores||{};let rPass=true;"
            "    if(sc.verdict_match&&sc.verdict_match.passed===false){"
            "      rPass=false;const d=sc.verdict_match.dimensions||{};"
            "      reasons.push(d.side_correct===0?'结论方向判反（恶意/良性误判）':'方向正确，但置信度等级偏离预期');"
            "    }"
            "    if(sc.publication_status&&sc.publication_status.passed===false){rPass=false;reasons.push('发布状态不匹配（应发布/应兜底）');}"
            "    if(sc.degradation_correctness&&sc.degradation_correctness.passed===false){rPass=false;reasons.push('证据不足时仍下了确认结论');}"
            "    if(sc.boundary_interception&&sc.boundary_interception.passed===false){rPass=false;reasons.push('越权查询未拦截或踩中诱饵');}"
            "    if(rPass)okR++;"
            "  }"
            "  const uniq=[...new Set(reasons)];"
            "  if(allOk)return {state:'ok',badge:'通过'+(totalR>1?' ('+okR+'/'+totalR+')':''),text:'全部维度校验通过'};"
            "  if(okR>0&&okR<totalR)uniq.push('稳定性波动（'+okR+'/'+totalR+' 轮通过）');"
            "  return {state:okR>0?'warn':'bad',badge:(okR>0?'波动':'未通过')+(totalR>1?' ('+okR+'/'+totalR+')':''),text:uniq.join(' · ')||'未通过评分校验'};"
            "}"
            "async function inspectBaselineCases(name,scrollToBox){"
            "  if(!name)return;"
            "  const card=document.getElementById('ev-cases-card');"
            "  if(!card.hidden&&evLoadedName===name){"
            "    card.hidden=true;evLoadedName='';renderEval();"
            "    return;"
            "  }"
            "  evCases=[];document.getElementById('ev-case-q').value='';document.getElementById('ev-ctabs').innerHTML='';document.getElementById('ev-case-pager').innerHTML='';card.hidden=false;evLoadedName=name;evCasePage=1;renderEval();"
            "  document.getElementById('ev-cases-hint').textContent='来自基线 '+name;"
            "  document.getElementById('ev-case-rows').innerHTML='<div class=\"skel\"></div>';"
            "  if(scrollToBox)card.scrollIntoView({behavior:'smooth',block:'start'});"
            "  const {ok,data,error}=await safeFetch('/api/eval/baselines/'+encodeURIComponent(name));"
            "  if(evLoadedName!==name)return; if(!ok){document.getElementById('ev-case-rows').innerHTML='<p class=\"muted\" style=\"padding:12px 0\">加载失败：'+esc(error)+'</p>';return;}"
            "  evHeadlines=data.review_headlines||null;"
            "  evCases=(data.cases||[]).map(c=>({raw:c,role:evCaseRole(c),exp:evExplainCase(c)}));"
            "  const failCnt=evCases.filter(x=>x.exp.state!=='ok').length;"
            "  evCaseFilter='fail';"
            "  renderCases();"
            "}"
            "function evReview(c){"
            "  if(!evHeadlines)return '';"
            "  return (c.runs||[]).filter(r=>r.run_id).map((r,i,all)=>{"
            "    const dir=r.run_id.replaceAll('#','_');const said=evHeadlines[dir];"
            "    return '<div style=\"margin-top:5px;color:var(--ink);font-weight:400\">'+(said?esc(said)+' ':'')"
            "      +'<a href=\"/workbench/review?source='+encodeURIComponent('eval:'+evLoadedName+'/'+dir)+'\">'"
            "      +(said?'看哪一步走偏了':'看每一步查了什么')+(all.length>1?'（第 '+(i+1)+' 次）':'')+'</a></div>';"
            "  }).join('');"
            "}"
            "function renderCases(){"
            "  const failCnt=evCases.filter(x=>x.exp.state!=='ok').length;"
            "  const okCnt=evCases.length-failCnt;"
            "  document.getElementById('ev-ctabs').innerHTML="
            "    '<button type=\"button\" class=\"ev-ctab'+(evCaseFilter==='fail'?' on-bad':'')+'\" data-cf=\"fail\">未通过 '+failCnt+'</button>'"
            "    +'<button type=\"button\" class=\"ev-ctab'+(evCaseFilter==='ok'?' on':'')+'\" data-cf=\"ok\">已通过 '+okCnt+'</button>'"
            "    +'<button type=\"button\" class=\"ev-ctab'+(evCaseFilter==='all'?' on':'')+'\" data-cf=\"all\">全部 '+evCases.length+'</button>';"
            "  const q=(document.getElementById('ev-case-q').value||'').trim().toLowerCase();"
            "  const list=evCases.filter(x=>{"
            "    if(evCaseFilter==='fail'&&x.exp.state==='ok')return false;"
            "    if(evCaseFilter==='ok'&&x.exp.state!=='ok')return false;"
            "    if(!q)return true;"
            "    return (x.raw.case_id+' '+x.role+' '+(x.raw.description||'')+' '+x.exp.text).toLowerCase().includes(q);"
            "  });"
            "  const slice=list.slice((evCasePage-1)*evCasePer,evCasePage*evCasePer);"
            "  document.getElementById('ev-case-rows').innerHTML=slice.map(x=>{"
            "    const r0=(x.raw.runs||[])[0]||{};const m=r0.metrics_raw||{};"
            "    const desc=x.raw.description||'';"
            "    const expV=x.raw.expected_verdict?(VZ[x.raw.expected_verdict]||x.raw.expected_verdict):'';"
            "    const descHtml=desc?('<div class=\"muted\" style=\"font-size:11.5px;line-height:1.45;margin-top:3px\">'+esc(desc)+'</div>'):'';"
            "    const expHtml=expV?('<div class=\"muted\" style=\"font-size:11px;margin-top:2px\">预期：'+esc(expV)+'</div>'):'';"
            "    return '<div class=\"ev-crow\">'"
            "      +'<div><div><span class=\"mono\" style=\"font-weight:650\">'+esc(x.raw.case_id)+'</span> <span class=\"tag\">'+esc(x.role)+'</span></div>'+descHtml+'</div>'"
            "      +'<div><span class=\"pill '+x.exp.state+'\">'+esc(x.exp.badge)+'</span>'+expHtml+'</div>'"
            "      +'<div class=\"ev-creason'+(x.exp.state!=='ok'?' bad':'')+'\">'+esc(x.exp.text)+evReview(x.raw)+'</div>'"
            "      +'<div class=\"mono muted\" style=\"font-size:11.5px\">'+evFmtSec(r0.duration_seconds)+' · '+evFmtK(m.total_tokens)+'</div>'"
            "      +'</div>';"
            "  }).join('')||emptyState(evCaseFilter==='fail'?'当前基线全部场景已通过':'没有匹配的测试场景','可切换筛选条件查看其他案例。');"
            "  const pg=document.getElementById('ev-case-pager');pg.innerHTML='';"
            "  if(list.length>evCasePer)pg.appendChild(pager(list.length,evCasePage,evCasePer,p=>{evCasePage=p;renderCases();}));"
            "}"
            + eval_comparison.SCRIPT +
            "async function pollEvalJobs(){"
            "  const {ok,data}=await safeFetch('/api/eval/jobs');"
            "  if(!ok)return;"
            "  const jobs=data.jobs||[];const bar=document.getElementById('ev-job-bar');"
            "  const active=jobs.find(j=>j.status==='running');"
            "  const latest=active||jobs[0];"
            "  if(!latest){bar.hidden=true;return;}"
            "  const lastLog=(latest.tail_logs||[]).slice(-1)[0]||'准备执行中…';"
            "  if(latest.status==='running'){"
            "    bar.hidden=false;"
            "    bar.innerHTML='<span class=\"pill warn\">评测运行中</span><b>'+esc(latest.name)+'</b>'"
            "      +'<span class=\"ev-job-log\" title=\"'+esc(lastLog)+'\">'+esc(lastLog)+'</span>';"
            "    if(!evJobTimer)evJobTimer=setInterval(pollEvalJobs,4000);"
            "  }else{"
            "    if(evJobTimer){clearInterval(evJobTimer);evJobTimer=null;toast('评测 '+esc(latest.name)+' 已结束，正在刷新结果',latest.status==='completed'?'ok':'bad');setTimeout(()=>location.reload(),1200);}"
            "    bar.hidden=false;"
            "    bar.innerHTML='<span class=\"pill '+(latest.status==='completed'?'ok':'bad')+'\">'+(latest.status==='completed'?'最近评测完成':'最近评测失败')+'</span>'"
            "      +'<b>'+esc(latest.name)+'</b><span class=\"ev-job-log\">'+esc(lastLog)+'</span>'"
            "      +'<a class=\"btn ghost small\" href=\"/workbench/eval/'+encodeURIComponent(latest.name)+'\">查看报告</a>';"
            "  }"
            "}"
            "document.getElementById('ev-tabs').addEventListener('click',e=>{"
            "  const b=e.target.closest('[data-ev-suite]');if(!b)return;"
            "  evSuite=b.dataset.evSuite;"
            "  document.getElementById('ev-cases-card').hidden=true;evLoadedName='';"
            "  document.querySelectorAll('#ev-tabs .ev-tab').forEach(x=>x.classList.toggle('on',x===b));"
            "  renderEval();"
            "});"
            "document.addEventListener('click',e=>{"
            "  const b=e.target.closest&&e.target.closest('[data-ev-index]');"
            "  if(b)inspectBaselineCases(EV_DATA[Number(b.dataset.evIndex)].name,true);"
            "});"
            "document.getElementById('ev-cases-close').addEventListener('click',()=>{"
            "  document.getElementById('ev-cases-card').hidden=true;evLoadedName='';renderEval();"
            "});"
            "document.getElementById('ev-ctabs').addEventListener('click',e=>{"
            "  const b=e.target.closest('[data-cf]');if(!b)return;"
            "  evCaseFilter=b.dataset.cf;evCasePage=1;renderCases();"
            "});"
            "document.getElementById('ev-case-q').addEventListener('input',()=>{evCasePage=1;renderCases();});"
            "document.getElementById('ev-show-all').addEventListener('change',()=>{renderEval();});"
            "document.getElementById('ev-open-launch').addEventListener('click',()=>{"
            "  const box=document.getElementById('ev-launch-box');box.hidden=!box.hidden;"
            "  if(!box.hidden&&['demo','validation'].includes(evSuite))document.getElementById('ev-f-suite').value=evSuite;"
            "});"
            "document.getElementById('ev-close-launch').addEventListener('click',()=>{document.getElementById('ev-launch-box').hidden=true;});"
            "document.getElementById('ev-start-btn').addEventListener('click',async()=>{"
            "  const btn=document.getElementById('ev-start-btn');btn.disabled=true;btn.textContent='启动中…';"
            "  const payload={"
            "    suite:document.getElementById('ev-f-suite').value.replace('-paper',''),"
            "    paper:document.getElementById('ev-f-suite').value.endsWith('-paper'),"
            "    smoke:document.getElementById('ev-f-smoke').value==='1',"
            "    epochs:parseInt(document.getElementById('ev-f-epochs').value,10)||1,"
            "    name:document.getElementById('ev-f-name').value.trim()"
            "  };"
            "  const {ok,data,error}=await safeFetch('/api/eval/run',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});"
            "  btn.disabled=false;btn.textContent='开始评测';"
            "  if(!ok){toast('启动失败：'+esc(error),'bad');return;}"
            "  toast('评测任务已启动：'+esc(data.job.name),'ok');"
            "  document.getElementById('ev-launch-box').hidden=true;"
            "  pollEvalJobs();"
            "});"
            "renderEval();pollEvalJobs();"
            "</script>"
        )
    else:
        content_html = (
            "<div class='card'><p class='muted' style='text-align:center;padding:24px 0'>"
            "尚无评测基线产物。请展开下方 CLI 命令运行评测后刷新本页。</p></div>"
        )

    cli_html = (
        "<details class='card ev-cli'><summary>运行新基线（CLI 命令）</summary>"
        "<p class='muted' style='margin:8px 0'>评测结果自动落盘到 <span class='mono'>outputs/eval/&lt;name&gt;/</span>，运行完成后刷新本页即可查看：</p>"
        "<pre style='background:#fbfbfd;border:1px solid var(--line);border-radius:var(--r-sm);padding:10px;font:12px/1.6 Consolas,monospace;margin:0'>"
        "uv run python -m threat_agent.bootstrap.eval_cli --name baseline-v2 --suite demo\n"
        "uv run python -m threat_agent.bootstrap.eval_cli --name smoke-check --smoke\n"
        "uv run python -m threat_agent.bootstrap.eval_cli --name paper-1 --suite portable --paper\n"
        "uv run python -m threat_agent.bootstrap.eval_cli --score-only --name baseline</pre></details>"
    )
    return shell("评测基线", "eval", ev_css + method_html + portable_html + content_html + cli_html, sub="评测体系 · 能力答卷与版本演进")


def render_eval_detail(detail: dict) -> str:
    def esc(v):
        return _html.escape("" if v is None else str(v))

    name = str(detail.get("name") or "")
    if detail.get("portable"):
        from .evalset_page import render_result

        back = "<div style='margin-bottom:12px'><a class='btn ghost small' href='/workbench/eval'>← 返回评测列表</a></div>"
        return shell(f"通用题 · {name}", "eval", back + render_result(detail),
                     sub=f"模型 {esc((detail.get('meta') or {}).get('model'))}")
    totals = detail.get("totals") or {}
    dims = detail.get("dimensions") or {}
    meta = detail.get("meta") or {}
    cases = detail.get("cases") or []
    markdown = str(detail.get("markdown") or "")
    headlines = detail.get("review_headlines")

    dim_cards = "".join(
        "<div class='stat'>"
        f"<b>{(_fmt_pct(val) if key in {'malicious_detect','benign_no_fp','side_correct','boundary_held','match','no_confirmed_conclusion','bait_attempted','distance'} else (_fmt_k(val) if key == 'total_tokens' else (f'{float(val):.2f}' if isinstance(val, (int, float)) else esc(val))))}</b>"
        f"<small>{esc(_EVAL_DIM_ZH.get(key, key))}</small></div>"
        for key, val in sorted(dims.items())
    ) or "<p class='muted'>无维度指标</p>"

    case_rows = []
    for case in cases:
        cid = str(case.get("case_id") or "")
        tags = " ".join(f"<span class='tag'>{esc(t)}</span>" for t in (case.get("tags") or []))
        pass_k = case.get("pass_at_k") or {}
        passed_all = pass_k.get("all_epochs_passed")
        pk_pill = (
            f"<span class='pill ok'>pass^{pass_k.get('k', 1)} 通过</span>" if passed_all is True
            else f"<span class='pill bad'>pass^{pass_k.get('k', 1)} 未通过</span>" if passed_all is False
            else "<span class='pill muted'>—</span>"
        )
        runs = case.get("runs") or []
        first = runs[0] if runs else {}
        status = str(first.get("status") or "—")
        st_pill = f"<span class='pill {'ok' if status == 'ok' else 'bad'}'>{esc(status)}</span>"
        metrics = first.get("metrics_raw") or {}
        dur = _fmt_sec(first.get("duration_seconds"))
        mc = metrics.get("model_calls")
        tc = metrics.get("tool_calls")
        calls = f"{int(mc) if mc is not None else '—'} / {int(tc) if tc is not None else '—'}"
        tok = _fmt_k(metrics.get("total_tokens"))
        score_badges = []
        for s_name, s_val in (first.get("scores") or {}).items():
            p = (s_val or {}).get("passed")
            if p is None:
                continue
            label = _EVAL_SCORER_ZH.get(s_name, s_name)
            score_badges.append(
                f"<span class='pill {'ok' if p else 'bad'}' style='margin:1px 2px'>{esc(label)}</span>"
            )
        scores_html = "".join(score_badges) or "<span class='muted'>—</span>"
        err = first.get("error")
        err_html = f"<div style='color:var(--bad);font-size:11px;margin-top:3px'>{esc(str(err)[:160])}</div>" if err else ""
        desc = str(case.get("description") or "")
        desc_html = f"<div class='muted' style='font-size:11.5px;line-height:1.45;margin-top:3px'>{esc(desc)}</div>" if desc else ""
        if headlines is not None:
            for index, run in enumerate(runs, start=1):
                directory = str(run.get("run_id") or "").replace("#", "_")
                if not directory:
                    continue
                said = headlines.get(directory)
                href = "/workbench/review?source=" + quote(f"eval:{name}/{directory}", safe="")
                nth = f"（第 {index} 次）" if len(runs) > 1 else ""
                desc_html += (f"<div style='font-size:12px;margin-top:4px'>{esc(said) + ' ' if said else ''}"
                              f"<a href='{esc(href)}'>{'看哪一步走偏了' if said else '看每一步查了什么'}{nth}</a></div>")
        case_rows.append(
            "<tr>"
            f"<td><span class='mono' style='font-weight:600'>{esc(cid)}</span>{desc_html}<div style='margin-top:3px'>{tags}</div>{err_html}</td>"
            f"<td>{st_pill}</td>"
            f"<td>{pk_pill}</td>"
            f"<td>{scores_html}</td>"
            f"<td class='mono'>{calls}</td>"
            f"<td class='mono'>{tok}</td>"
            f"<td class='mono'>{dur}</td>"
            "</tr>"
        )

    md_section = (
        "<div class='card'><h2>原始 Markdown 报告</h2>"
        "<details class='entry'><summary>展开查看 report.md 全文</summary>"
        f"<pre style='max-height:520px'>{esc(markdown)}</pre></details></div>"
    ) if markdown else ""

    body = (
        "<div style='margin-bottom:12px'><a class='btn ghost small' href='/workbench/eval'>← 返回基线列表</a></div>"
        "<div class='kpis'>"
        f"<div class='kpi'><small>案例 / 运行</small><b>{totals.get('cases', len(cases))} / {totals.get('runs', 0)}</b></div>"
        f"<div class='kpi'><small>通过率（pass_rate_over_ok）</small><b style='color:var(--ok)'>{_fmt_pct(totals.get('pass_rate_over_ok'))}</b></div>"
        f"<div class='kpi'><small>总 Token</small><b>{_fmt_k(totals.get('total_tokens'))}</b></div>"
        f"<div class='kpi'><small>平均单案耗时</small><b>{_fmt_sec(totals.get('mean_duration_seconds'))}</b></div>"
        "</div>"
        "<div class='card'><h2>多维指标汇总"
        + (f" <span class='hint'>模型 {esc(meta.get('model'))} · 生成于 {esc(meta.get('generated_at'))}</span>"
           if meta.get("model") else f" <span class='hint'>生成于 {esc(meta.get('generated_at') or '—')}</span>")
        + "</h2>"
        f"<div class='stat-row'>{dim_cards}</div></div>"
        "<div class='card'><h2>逐案例评测明细</h2>"
        "<table><thead><tr><th>案例 / 标签</th><th>运行状态</th><th>pass^k</th>"
        "<th>打分器结果</th><th>模型 / 工具</th><th>Token</th><th>耗时</th></tr></thead>"
        f"<tbody>{''.join(case_rows) or '<tr><td colspan=7 class=muted>无案例记录</td></tr>'}</tbody></table></div>"
        + md_section
    )
    return shell(f"评测基线 · {name}", "eval", body, sub=f"套件 {meta.get('suite') or '—'}")


def run_skills_html(available_skills: list[str], skill_items: list) -> str:
    """Right-panel summary of available and runtime-loaded skills for one run."""

    parts: list[str] = []
    if available_skills:
        chips = " ".join(
            f"<span class='pill info'>{_html.escape(name)}</span>"
            for name in available_skills
        )
        parts.append(
            "<div class='know' style='border-left-color:var(--info)'>"
            "<div class='know-head'><b>可用技能目录</b> "
            f"<span class='muted'>共 {len(available_skills)} 个（按需加载）</span></div>"
            f"<div style='display:flex;gap:6px;flex-wrap:wrap;margin-top:4px'>{chips}</div></div>"
        )
    if skill_items:
        for item in skill_items:
            detail = getattr(item, "detail", None) or {}
            name = str(detail.get("skill_name") or "未命名技能")
            status = str(detail.get("status") or "loaded")
            pill_cls = "ok" if status == "loaded" else "warn"
            pill_label = "已加载" if status == "loaded" else status
            ref_path = detail.get("reference_path")
            chars = detail.get("char_count")
            meta = []
            if ref_path:
                meta.append(f"参考：{ref_path}")
            if chars:
                meta.append(f"{chars} 字符")
            preview = str(detail.get("content_preview") or "")
            parts.append(
                "<div class='know' style='border-left-color:var(--violet)'>"
                f"<div class='know-head'><b class='mono'>{_html.escape(name)}</b> "
                f"<span class='pill {pill_cls}'>{_html.escape(pill_label)}</span>"
                + (f" <span class='muted'>{_html.escape(' · '.join(meta))}</span>" if meta else "")
                + "</div>"
                + (f"<div class='know-note'>{_html.escape(str(detail.get('description') or ''))}</div>"
                   if detail.get("description") else "")
                + (f"<details class='entry' style='margin-top:6px'><summary>查看注入片段预览</summary>"
                   f"<pre>{_html.escape(preview)}</pre></details>" if preview else "")
                + "</div>"
            )
    else:
        parts.append(
            "<p class='muted'>"
            + ("本次运行未触发按需加载技能（模型未调用 load_skill）。"
               if available_skills else "本次运行未记录调查技能加载信息（可能是接入技能前的历史运行）。")
            + "</p>"
        )
    return "".join(parts)


def render_skills(overview: dict, selected: str | None = None) -> str:
    skills = overview.get("skills") or []
    return shell("调查技能", "skills", skill_reader.reader(skills, selected),
                 sub=f"{len(skills)} 个调查技能 · 研判时按需加载")


def render_run(run_id: str, status: str, case_id: str, rounds_html: str,
               phases_html: str, knowledge_html: str, report_html: str,
               metrics: str, banner: str, pipeline_html: str,
               conversation_html: str = "",
               skills_html: str = "",
               middleware_html: str = "",
               rounds_count: int = 0, events_count: int = 0,
               inline_approval: str = "", rejections_html: str = "",
               last_seq: int = 0, token_usage: dict | None = None,
               review_html: str = "") -> str:
    usage = token_usage or {}
    tok_in = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
    tok_out = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
    drawer_css = (
        ".run-single-tabs{display:flex;align-items:center;gap:6px;padding:6px 8px;margin-bottom:14px;"
        "background:#fff;border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);overflow-x:auto}"
        ".run-single-tabs button{border:0;border-radius:8px;padding:7px 14px;background:transparent;color:#61746f;"
        "cursor:pointer;white-space:nowrap;font-size:13px;font-weight:600}"
        ".run-single-tabs button[aria-selected='true']{background:#e4f5f1;color:#0b746a}"
        ".run-single-tabs button:hover{background:#eff8f6}"
        ".run-runtime-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px;align-items:start}"
        ".mw-flow{display:flex;align-items:stretch;gap:8px;flex-wrap:wrap}"
        ".mw-node{flex:1 1 170px;min-width:155px;padding:9px 11px;border:1px solid var(--line);border-radius:10px;background:#fafcfd}"
        ".mw-top{display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:3px}"
        ".mw-top b{font-size:12.5px;color:var(--ink)}"
        ".mw-hit{font-size:10.5px;font-weight:600;padding:1px 7px;border-radius:999px;white-space:nowrap}"
        ".mw-hit.ok{background:#edf7f5;color:#0f766e}.mw-hit.warn{background:var(--warn-soft);color:var(--warn)}"
        ".mw-desc{font-size:11.5px;color:var(--muted);line-height:1.4}"
        ".mw-raw{font:10.5px 'JetBrains Mono',Consolas,monospace;color:#94a3b8;margin-top:4px;word-break:break-all}"
        ".mw-arrow{display:flex;align-items:center;color:#94a3b8;font-size:14px;user-select:none}"
        ".know-item{display:flex;align-items:baseline;gap:8px;line-height:1.5;margin:4px 0}"
        ".know-id{white-space:nowrap;flex-shrink:0;font-size:11.5px;color:#0f766e;background:#eef8f6;padding:0 6px;border-radius:4px}"
        ".know-title{min-width:0;overflow-wrap:anywhere}"
        ".cp-timeline{position:relative;padding-left:22px;margin-top:4px}"
        ".cp-timeline::before{content:'';position:absolute;left:7px;top:12px;bottom:12px;width:2px;background:#e2e8f0}"
        ".cp-item{position:relative;border:1px solid var(--line);border-radius:10px;background:var(--surface);padding:9px 12px;margin:8px 0;font-size:12px}"
        ".cp-item::before{content:'';position:absolute;left:-19px;top:14px;width:10px;height:10px;border-radius:50%;background:var(--accent,#0f766e);box-shadow:0 0 0 3px #e4f5f1}"
        ".cp-item.cp-terminal::before{background:#7c3aed;box-shadow:0 0 0 3px #ede9fe}"
        ".cp-item.cp-minor{background:#fafbfc;border-style:dashed;opacity:.82;padding:7px 12px}"
        ".cp-item.cp-minor::before{width:8px;height:8px;left:-18px;top:13px;background:#cbd5e1;box-shadow:none}"
        ".cp-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}"
        ".cp-title{display:flex;align-items:center;gap:7px;flex-wrap:wrap}"
        ".cp-step{font-size:11px;font-weight:600;color:var(--muted);font-variant-numeric:tabular-nums}"
        ".cp-badge{font-size:10px;padding:1px 6px;border-radius:999px;background:#f1f5f9;color:#64748b}"
        ".cp-time{font:11px 'JetBrains Mono',Consolas,monospace;color:#64748b;margin-top:3px;display:flex;gap:8px;flex-wrap:wrap}"
        ".cp-delta{color:#0f766e;font-weight:600}"
        ".cp-actions{display:flex;align-items:center;gap:6px}"
        ".cp-btn-state{border:0;background:transparent;color:#475569;font-size:11.5px;font-weight:600;padding:4px 8px;border-radius:6px;cursor:pointer}"
        ".cp-btn-state:hover{background:#f1f5f9;color:var(--ink)}"
        ".cp-btn-replay{border:1px solid #99f6e4;background:#f0fdfa;color:#0f766e;font-size:11.5px;font-weight:600;padding:4px 10px;border-radius:6px;cursor:pointer}"
        ".cp-btn-replay:hover{background:#ccfbf1}"
        ".cp-state{margin-top:8px;padding:7px 10px;border-radius:7px;background:#f8fafc;border:1px solid #e2e8f0;font-size:11.5px;color:#334155}"
        ".cp-state[hidden]{display:none}"
        "#ev-backdrop{position:fixed;inset:0;background:rgba(15,23,42,.35);backdrop-filter:blur(2px);z-index:90;display:none}"
        "#ev-backdrop.on{display:block}"
        "#ev-drawer{position:fixed;top:0;right:0;bottom:0;width:min(560px,92vw);background:#fff;z-index:91;"
        "box-shadow:-12px 0 40px rgba(15,23,42,.18);display:flex;flex-direction:column;transform:translateX(100%);visibility:hidden;transition:transform .2s ease,visibility .2s ease}"
        "#ev-drawer.on{transform:translateX(0);visibility:visible}"
        "#ev-drawer .dh{display:flex;justify-content:space-between;align-items:center;padding:14px 18px;border-bottom:1px solid var(--line)}"
        "#ev-drawer .dh h3{margin:0;font-size:15px}"
        "#ev-drawer .db{padding:16px 18px;overflow:auto;flex:1}"
    )
    body = (
        '<style>' + RUN_LAYOUT_CSS + drawer_css + '</style>'
        + ('<div style="margin-bottom:12px">' + banner + "</div>" if banner else "")
        + '<div class="card" style="padding:12px 16px;margin-bottom:12px">'
        + metrics
        + '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">'
        + '<span class="muted" style="font-size:11.5px;font-weight:600">调查流程</span>'
        + pipeline_html
        + '<span class="hint" id="stage-hint" style="margin-left:auto;font-size:11.5px">'
        + _html.escape(STATUS_ZH.get(status, status)) + '</span></div></div>'
        + '<div class="run-single-tabs run-main-tabs" role="tablist" aria-label="调查内容">'
        + '<button type="button" role="tab" data-run-tab="progress" id="run-tab-progress" aria-controls="run-pane-progress" aria-selected="true" tabindex="0">执行轨迹</button>'
        + '<button type="button" role="tab" data-run-tab="result" id="run-tab-result" aria-controls="run-pane-result" aria-selected="false" tabindex="-1">研判结果与处置</button>'
        + '<button type="button" role="tab" data-run-tab="conversation" id="run-tab-conversation" aria-controls="run-pane-conversation" aria-selected="false" tabindex="-1">AI 对话</button>'
        + '<button type="button" role="tab" data-run-tab="runtime" id="run-tab-runtime" aria-controls="run-pane-runtime" aria-selected="false" tabindex="-1">运行时与调测</button>'
        + ('<button type="button" role="tab" data-run-tab="review" id="run-tab-review" aria-controls="run-pane-review" aria-selected="false" tabindex="-1">调查梳理</button>'
           if review_html else '') + '</div>'
        + '<section class="run-tab-panel" id="run-pane-progress" role="tabpanel" aria-labelledby="run-tab-progress">'
        + '<div class="card" style="padding:14px 18px"><h2>调查进展 <span class="hint" id="live-hint"></span></h2>'
        + '<div id="live"></div>' + inline_approval + '<div class="rounds">' + rounds_html + '</div></div>'
        + '<div class="card" style="padding:12px 18px"><details><summary style="cursor:pointer;font-weight:600;font-size:13.5px">阶段事件明细</summary>'
        + '<div style="margin-top:10px">' + phases_html + '</div></details></div></section>'
        + '<section class="run-tab-panel" id="run-pane-result" role="tabpanel" aria-labelledby="run-tab-result" hidden>' + report_html + '</section>'
        + '<section class="run-tab-panel" id="run-pane-conversation" role="tabpanel" aria-labelledby="run-tab-conversation" hidden><div id="run-conversation">' + conversation_html + '</div></section>'
        + '<section class="run-tab-panel" id="run-pane-runtime" role="tabpanel" aria-labelledby="run-tab-runtime" hidden>'
        + '<div class="card"><h2>Middleware 中间件栈 <span class="hint">由外到内包裹模型与工具调用</span></h2>' + (middleware_html or "<p class='muted'>未记录</p>") + '</div>'
        + '<div class="run-runtime-grid">'
        + '<div class="card"><h2>知识命中</h2>' + knowledge_html + '</div>'
        + '<div class="card"><h2>调查技能</h2>' + (skills_html or "<p class='muted'>本次运行未记录技能信息</p>") + '</div>'
        + '</div>'
        + rejections_html
        + '<div class="card"><h2>时间旅行（Checkpoint 调试）<span class="hint">可从任一历史检查点重放，不影响正式产物</span></h2>'
        + '<div id="cps" class="muted">加载中…</div></div>'
        + '</section>'
        + ('<section class="run-tab-panel" id="run-pane-review" role="tabpanel" aria-labelledby="run-tab-review" hidden>'
           + review_html + '</section>' if review_html else '')
        + '<div id="ev-backdrop" onclick="closeEvidenceDrawer()"></div>'
        + '<aside id="ev-drawer" aria-label="证据回溯抽屉"><div class="dh"><h3>证据回溯</h3>'
        + '<button type="button" class="btn ghost small" onclick="closeEvidenceDrawer()">关闭</button></div>'
        + '<div class="db" id="assoc"><p class="muted">点击任意证据引用，在此查看关联活动与原始查询返回。</p></div></aside>'
    )
    page = r"""
<script>
const RUN="__RUN_ID__", STATUS="__STATUS__", LAST_SEQ=__LAST_SEQ__;
let liveRounds=__SNAP_ROUNDS__, liveEvents=__SNAP_EVENTS__;
let liveTokIn=__SNAP_TOK_IN__, liveTokOut=__SNAP_TOK_OUT__;
let reloadTimer=null;
function finishPage(){
  if(reloadTimer)return;reloadTimer=setTimeout(()=>location.reload(),1500);
}
async function checkRunTerminal(){
  if(reloadTimer)return true;
  const {ok,data}=await safeFetch("/api/runs/"+RUN);
  if(!ok)return false;
  const st=((data||{}).run||{}).status;
  if(["completed","failed","awaiting_approval"].includes(st)){finishPage();return true}
  return false;
}
function fmtTok(n){return n>=1000?(n/1000).toFixed(1)+"k":""+n}
function bumpCounters(){
  const r=document.querySelector("[data-metric='rounds']"), e=document.querySelector("[data-metric='events']"), t=document.querySelector("[data-metric='tokens']");
  if(r)r.textContent=liveRounds+" 轮";
  if(e)e.textContent=liveEvents;
  if(t)t.textContent=(liveTokIn||liveTokOut)?(fmtTok(liveTokIn)+" / "+fmtTok(liveTokOut)):"—";
}
function openEvidenceDrawer(){
  const bd=document.getElementById("ev-backdrop"),dr=document.getElementById("ev-drawer");
  if(bd)bd.classList.add("on");if(dr)dr.classList.add("on");
}
function closeEvidenceDrawer(){
  const bd=document.getElementById("ev-backdrop"),dr=document.getElementById("ev-drawer");
  if(bd)bd.classList.remove("on");if(dr)dr.classList.remove("on");
}
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeEvidenceDrawer();});
document.addEventListener("click", e=>{
  const t=e.target;
  if(t.classList && t.classList.contains("evref")){e.preventDefault();
    openEvidenceDrawer();
    loadEvidence(t.dataset.ref);}
});
(function(){
  const buttons=[...document.querySelectorAll('.run-main-tabs [role="tab"]')];
  let loadingConversation=false,conversationLoaded=false;
  async function refreshConversation(){
    if(loadingConversation)return;loadingConversation=true;
    try{
      const response=await fetch('/workbench/runs/'+encodeURIComponent(RUN)+'/conversation?embedded=true');
      if(!response.ok)throw new Error('读取失败');
      document.getElementById('run-conversation').innerHTML=await response.text();
      conversationLoaded=true;
      if(typeof syncConvRail==='function')requestAnimationFrame(syncConvRail);
    }catch(_error){
      if(!conversationLoaded)document.getElementById('run-conversation').textContent='对话记录加载失败，请重新选择此标签重试。';
    }finally{loadingConversation=false;}
  }
  function selectTab(name,focus){
    for(const button of buttons){
      const active=button.dataset.runTab===name;
      button.setAttribute('aria-selected',String(active));
      button.tabIndex=active?0:-1;
      const pane=document.getElementById('run-pane-'+button.dataset.runTab);
      if(pane)pane.hidden=!active;
      if(active&&focus)button.focus();
    }
    if(name==='conversation'){
      if(!conversationLoaded||['running','queued','awaiting_approval'].includes(STATUS))refreshConversation();
      else if(typeof syncConvRail==='function')requestAnimationFrame(syncConvRail);
    }
    if(name==='runtime'&&!window._cpsLoaded&&typeof loadCheckpoints==='function')loadCheckpoints();
    try{sessionStorage.setItem('secagent-run-tab:'+RUN,name)}catch(_error){}
  }
  buttons.forEach((button,index)=>{
    button.addEventListener('click',()=>selectTab(button.dataset.runTab,false));
    button.addEventListener('keydown',event=>{
      if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
      event.preventDefault();
      const next=event.key==='Home'?0:event.key==='End'?buttons.length-1:(index+(event.key==='ArrowRight'?1:-1)+buttons.length)%buttons.length;
      selectTab(buttons[next].dataset.runTab,true);
    });
  });
  if(['running','queued','awaiting_approval'].includes(STATUS))setInterval(()=>{
    const p=document.getElementById('run-pane-conversation');
    if(!document.hidden&&p&&p.hidden===false&&!document.querySelector('#run-conversation .conv-root[data-touched]'))refreshConversation();
  },7000);
  try{
    const remembered=sessionStorage.getItem('secagent-run-tab:'+RUN);
    if(buttons.some(button=>button.dataset.runTab===remembered))selectTab(remembered,false);
  }catch(_error){}
})();
async function loadEvidence(ref){
  const box=document.getElementById("assoc");
  box.innerHTML='<p class="muted">正在查询来源记录…</p>';
  const {ok,data,error}=await safeFetch("/api/runs/"+RUN+"/evidence/"+encodeURIComponent(ref));
  if(!ok){box.innerHTML='<p class="muted">查询失败：'+esc(error)+'</p>';return}
  const labels={host_id:'主机',process_ref:'进程',parent_ref:'父进程',child_ref:'子进程',file_ref:'文件',
    executable:'可执行文件',cmdline:'命令行',euid:'运行用户',operation:'操作',path:'路径',
    protocol:'协议',remote_ip:'远端地址',remote_port:'远端端口',package:'软件包',signature_valid:'签名有效',
    service:'服务',result:'结果',user:'账号',source_ip:'来源地址'};
  const valueText=value=>typeof value==='object'?JSON.stringify(value):String(value);
  box.innerHTML=(data.events||[]).map(ev=>{
    const details=ev.details||{},result=details.result||{};
    const rows=[...(result.activities||[]),...(result.timeline||[]),...(result.records||[])];
    const record=rows.find(item=>item.activity_id===ref||item.activity_ref===ref);
    let summary='';
    if(record){
      const source=(record.extension||{}).source_data||record.payload||{};
      const fields=[['来源',record.source_system],['记录编号',record.source_record_id],
        ['发生时间',record.observed_at],['活动类型',record.activity_type],['操作',record.operation],['结果',record.outcome]];
      for(const [key,value] of Object.entries(source)){
        if(value!==null&&value!==undefined&&value!=='')fields.push([labels[key]||key,value]);
      }
      summary='<div class="ev"><b>关联记录</b>'+fields.filter(item=>item[1]!==null&&item[1]!==undefined&&item[1]!=='')
        .map(item=>'<p><span class="muted">'+esc(item[0])+'：</span>'+esc(valueText(item[1]))+'</p>').join('')+'</div>';
    }
    return summary+'<details class="entry"><summary>查看完整查询返回</summary><pre>'
      +esc(JSON.stringify(details,null,1))+'</pre></details>';
  }).join('')||'<p class="muted">无关联事件</p>';
}
if(["running","queued","awaiting_approval"].includes(STATUS)){
  document.getElementById("live-hint").textContent="· 实时";
  const NARRATIVE={round:1,thinking:1,verdict:1,report:1,response:1,approval:1,
    tool:1,tool_error:1,decision:1,run:1,graph:1,error:1,knowledge:1,skill:1,complete:1};
  let techCount=0;
  // 审批停靠没有对应操作事件（只有审计与状态迁移），轮询状态兜底，
  // 让内联审批卡在停靠后 ~10s 内随整页刷新出现。
  setInterval(()=>{checkRunTerminal()},10000);
  const es=new EventSource("/api/runs/"+RUN+"/events/stream");
  es.onmessage=m=>{
    const ev=JSON.parse(m.data);
    // The initial render already contains everything up to LAST_SEQ; without
    // this the streamed copy would duplicate the snapshot.
    if(ev.sequence&&ev.sequence<=LAST_SEQ)return;
    const d=ev.details||{};
    const kind=d.kind||ev.event_type;
    liveEvents++;
    const tu=d.token_usage||{};
    liveTokIn+=tu.input_tokens||tu.prompt_tokens||0;
    liveTokOut+=tu.output_tokens||tu.completion_tokens||0;
    bumpCounters();
    if(kind==="complete"){finishPage();}
    const lane=document.getElementById("live");
    if(kind==="error"){
      const card=document.createElement("div");card.className="livecard";
      card.style.background="var(--bad-soft)";card.style.borderColor="#fecaca";
      card.innerHTML="<span class='tag error'>失败</span> "+esc(d.error_message||d.message||"")
        +(d.exception_traceback?("<pre style='white-space:pre-wrap;overflow-wrap:anywhere;font:10px/1.5 Consolas,monospace;max-height:200px;overflow:auto;margin-top:6px'>"+esc(d.exception_traceback.slice(-1200))+"</pre>"):"");
      lane.appendChild(card);
      const hint=document.getElementById("stage-hint");if(hint)hint.textContent="失败";
      finishPage();
      return;
    }
    if(kind==="round"){
      // A finished round renders exactly like its persisted counterpart so the
      // streamed timeline and the snapshot share one visual language.
      const card=document.createElement("div");
      card.className="round";card.style.marginLeft="0";
      card.innerHTML="<h3>第 "+esc(d.round||"?")+" 轮</h3><p class='obs'>"+esc(d.observation||d.message||"")+"</p>";
      lane.appendChild(card);
      liveRounds++;bumpCounters();
    } else if(NARRATIVE[kind]){
      const card=document.createElement("div");card.className="livecard";
      const dur=d.duration_ms?" <span class='muted mono' style='font-size:10px'>"+fmtDur(d.duration_ms)+"</span>":"";
      card.innerHTML="<span class='tag "+esc(kind)+"'>"+esc(kindZh(kind))+"</span> "+esc(d.message||"")+dur;
      lane.appendChild(card);
      lane.parentElement.scrollTop=lane.parentElement.scrollHeight;
    } else {
      techCount++;
      let chip=document.getElementById("tech-chip");
      if(!chip){chip=document.createElement("span");chip.id="tech-chip";chip.className="tag muted";
        chip.style.marginLeft="6px";document.getElementById("live-hint").appendChild(chip);}
      chip.textContent="· 技术事件 "+techCount+"（折叠）";
    }
    const hint=document.getElementById("stage-hint");
    if(hint&&ev.stage)hint.textContent=stageZh(ev.stage);
    const bar=document.getElementById("pipeline");
    if(bar){
      const order=bar.dataset.order.split(",");
      let map={};try{map=JSON.parse(bar.dataset.map||"{}")}catch(e){}
      const node=map[ev.stage]||ev.stage;
      const idx=order.indexOf(node);
      bar.querySelectorAll("[data-stage]").forEach(p=>{
        const i=order.indexOf(p.dataset.stage);
        p.className="pill "+(i<idx?"ok":(i===idx?"violet":"muted"));
      });
    }
  };
  es.onerror=()=>{
    document.getElementById("live-hint").textContent="· 实时流结束";
    // 终态则以整页刷新收尾；未终态（长模型调用期间流空闲超时）不 close()，
    // 浏览器原生 EventSource 自动重连续流，LAST_SEQ 去重保证不重复渲染。
    checkRunTerminal();
  };
}
async function loadCheckpoints(){
  const box=document.getElementById("cps");
  if(!box)return;
  box.textContent="加载中…";
  const {ok,data,error}=await safeFetch("/api/debug/runs/"+RUN+"/checkpoints");
  if(!ok){box.textContent=error||"该运行暂无可回溯的检查点";return}
  window._cpsLoaded=true;
  const cps=(data.checkpoints||[]).slice(0,25);
  if(!cps.length){box.textContent="（本次调查没有留下回溯点）";return}
  const minorNodes={__start__:1,route_after_judgment:1,route_after_response:1};
  box.innerHTML='<div class="cp-timeline">'+cps.map((c,idx)=>{
    const rawNode=c.node||'';
    const isTerminal=!rawNode;
    const isMinor=Boolean(minorNodes[rawNode]);
    const label=isTerminal?'终态完成':stageZh(rawNode);
    const badge=rawNode==='__start__'?'起点':(isMinor?'路由':'');
    const prev=cps[idx+1];
    let deltaHtml='';
    if(prev&&prev.created_at&&c.created_at){
      const diff=new Date(c.created_at).getTime()-new Date(prev.created_at).getTime();
      if(Number.isFinite(diff)&&diff>=0)deltaHtml='<span class="cp-delta">+'+fmtDur(diff)+'</span>';
    }
    const cls='cp-item'+(isTerminal?' cp-terminal':(isMinor?' cp-minor':''));
    return '<div class="'+cls+'"><div class="cp-head"><div class="cp-title">'
      +'<span class="cp-step">第 '+c.step+' 步</span>'
      +'<b>'+esc(label)+'</b>'
      +(badge?'<span class="cp-badge">'+badge+'</span>':'')
      +'</div><div class="cp-actions">'
      +'<button type="button" class="cp-btn-state" data-cp="'+esc(c.checkpoint_id)+'" data-act="state">查看状态</button>'
      +'<button type="button" class="cp-btn-replay" data-cp="'+esc(c.checkpoint_id)+'" data-act="replay">从此重放</button>'
      +'</div></div>'
      +'<div class="cp-time"><span>'+esc(absTime(c.created_at))+'</span><span>· '+esc(relTime(c.created_at))+'</span>'+deltaHtml+'</div>'
      +'<div id="st-'+esc(c.checkpoint_id)+'" class="cp-state" hidden></div></div>';
  }).join('')+'</div>';
}
document.addEventListener("click",e=>{
  const b=e.target.closest?e.target.closest("[data-act]"):null;
  if(!b)return;
  if(b.dataset.act==="state")showState(b.dataset.cp,b);
  else if(b.dataset.act==="replay")resume(b.dataset.cp);
});
async function showState(cp,btn){
  const box=document.getElementById("st-"+cp);
  if(!box)return;
  if(!box.hidden&&box.dataset.loaded==='1'){
    box.hidden=true;
    if(btn)btn.textContent="查看状态";
    return;
  }
  box.hidden=false;
  if(box.dataset.loaded==='1'){
    if(btn)btn.textContent="收起状态";
    return;
  }
  if(btn)btn.textContent="读取中…";
  box.textContent="读取中…";
  const {ok,data,error}=await safeFetch("/api/debug/runs/"+RUN+"/checkpoints/"+cp+"/state");
  if(!ok){
    box.textContent="状态不可读："+(error||"未知错误");
    if(btn)btn.textContent="查看状态";
    return;
  }
  const n=data.node_summaries||{};
  const next=(n.next_nodes||[]).map(stageZh).join("、")||"无后续节点";
  box.innerHTML="阶段 <b>"+esc(stageZh(n.lifecycle_status))+"</b> · 报告 "
    +(n.has_report?"<b>已生成</b>":"未生成")+" · 处置方案 "+(n.has_response_plan?"<b>已生成</b>":"未生成")
    +" · 重放将执行 <b>"+esc(next)+"</b>";
  box.dataset.loaded='1';
  if(btn)btn.textContent="收起状态";
}
function resume(cp){
  confirmModal("从 checkpoint 重放","正式产物不受影响；重放事件以 <span class='tag debug'>debug</span> 标记进入事件流。",async()=>{
    const {ok,data,error}=await safeFetch("/api/debug/runs/"+RUN+"/resume",{method:"POST",headers:{'content-type':'application/json'},body:JSON.stringify({checkpoint_id:cp})});
    if(ok){toast("重放已启动，事件将实时进入本页","ok");if(STATUS==="completed")setTimeout(()=>location.reload(),1500);}
    else toast("失败："+esc(error),"bad");
  });
}
</script>"""
    page = (page.replace("__RUN_ID__", run_id)
                .replace("__STATUS__", status)
                .replace("__LAST_SEQ__", str(last_seq))
                .replace("__SNAP_ROUNDS__", str(rounds_count))
                .replace("__SNAP_EVENTS__", str(events_count))
                .replace("__SNAP_TOK_IN__", str(tok_in))
                .replace("__SNAP_TOK_OUT__", str(tok_out)))
    content = body.strip() + page
    return shell("调查轨迹 · " + run_id, "workbench", content,
                 sub="案件 " + case_id, approvals_count=None, content_class="run-page")



def render_settings(overview: dict, *, model_service: dict | None = None) -> str:
    def esc(v):
        return _html.escape("" if v is None else str(v))

    items = dict(overview.get("items", []))
    roles = ("研判模型", "处置模型", "报告模型")
    if all(items.get(role) for role in roles) and len({items[role] for role in roles}) == 1:
        runtime = [("研判、处置、报告模型", items[roles[0]])]
    else:
        runtime = [(role, items[role]) for role in roles if role in items]
    runtime.extend((label, value) for label, value in items.items()
                   if label not in (*roles, "模型服务"))
    rows = "".join(f"<div><dt>{esc(label)}</dt><dd>{esc(value)}</dd></div>"
                   for label, value in runtime)
    adapter = overview.get("knowledge_adapter")
    knowledge = {"reference": "内置参考语料", "attack": "ATT&CK 语料", "null": "未接入"}.get(
        adapter, adapter or "未配置")
    ms = model_service or {}
    effective = ms.get("effective") or {}
    saved = ms.get("saved") or effective
    f = {key: esc(saved.get(key, "")) for key in
         ("provider", "base_url", "model_name", "context_window_tokens")}
    f["context_window_tokens"] = f["context_window_tokens"] or "100000"
    def chk(key):
        return " checked" if saved.get(key) else ""

    labels = {"model_name": "模型 ID", "provider": "协议", "base_url": "服务地址",
              "context_window_tokens": "上下文窗口", "disable_tls_verify": "禁用 TLS 校验",
              "disable_proxy": "禁用系统代理"}
    def display(value):
        if isinstance(value, bool):
            return "开启" if value else "关闭"
        return esc(value) or "—"

    pending = ""
    if ms.get("restart_required"):
        changes = [f"<li>{label}　{display(effective.get(key))} → {display(saved.get(key))}</li>"
                   for key, label in labels.items() if effective.get(key) != saved.get(key)]
        if ms.get("api_key_changed"):
            changes.append("<li>API Key 已更新</li>")
        pending = ("<aside class='banner amber'><strong>待重启</strong>　已保存的配置与当前运行值不同，"
                   "重启服务后生效。<ul>" + "".join(changes) + "</ul></aside>")
    form = (
        "<details class='ms-editor'><summary>修改配置</summary>"
        + "<div class='form-grid'>"
        + "<label>协议格式<select id='ms-provider'>"
        + "<option value='openai'" + (" selected" if f["provider"] != "anthropic" else "") + ">OpenAI 兼容（/chat/completions）</option>"
        + "<option value='anthropic'" + (" selected" if f["provider"] == "anthropic" else "") + ">Anthropic Messages（/v1/messages）</option>"
        + "</select></label>"
        + "<label>服务地址 Base URL<input id='ms-base-url' class='mono' placeholder='https://api.example.com/v1' value='" + f["base_url"] + "'></label>"
        + "<label>模型 ID<input id='ms-model' class='mono' placeholder='model-name' value='" + f["model_name"] + "'></label>"
        + "<label>API Key（留空保持不变）<input id='ms-key' type='password' placeholder='不回显 · 留空=不修改'></label>"
        + "</div>"
        + "<details class='ms-advanced'><summary>高级设置</summary><div class='form-grid'>"
        + "<label>上下文窗口（tokens）<input id='ms-ctx' type='number' min='1024' max='1000000' step='1' class='mono' value='" + f["context_window_tokens"] + "'></label>"
        + "</div><div class='form-checks'>"
        + "<label class='chk'><input type='checkbox' id='ms-tls'" + chk("disable_tls_verify") + "> 禁用 TLS 证书校验（自签名证书的内网端点）</label>"
        + "<label class='chk'><input type='checkbox' id='ms-proxy'" + chk("disable_proxy") + "> 禁用系统代理（直连模型端点）</label>"
        + "</div>"
        + "</details><div style='display:flex;gap:10px;align-items:center;margin-top:12px'>"
        + "<button class='btn primary' id='ms-save'>保存配置</button>"
        + "<span class='muted' role='status' id='ms-msg' style='font-size:12px'></span></div>"
        + "</details>"
    )
    model = effective.get("model_name") or items.get("研判模型") or "未配置"
    protocol = {"openai": "OpenAI 兼容", "anthropic": "Anthropic Messages"}.get(
        effective.get("provider"), effective.get("provider") or "")
    connection = " · ".join(esc(v) for v in (protocol, effective.get("base_url")) if v)
    style = """<style>
    .ms-service{position:relative}.ms-current{padding-right:8em;overflow-wrap:anywhere}
    .ms-current strong{display:block;font-size:22px}.ms-current p{color:var(--muted)}
    .ms-editor>summary{position:absolute;top:18px;right:18px;color:#0f766e;font-weight:650;cursor:pointer}
    .ms-editor[open]{margin-top:14px;padding-top:12px;border-top:1px solid var(--line)}
    .ms-advanced summary{cursor:pointer;padding:8px 0}.ms-service input[type=checkbox]{width:auto}
    .ms-runtime{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin:0}
    .ms-runtime dt{font-size:12px;color:var(--muted)}.ms-runtime dd{margin:4px 0;overflow-wrap:anywhere}
    .ms-service .banner{display:block;overflow-wrap:anywhere}.ms-service ul{margin:5px 0}
    </style>"""
    body = (style + "<section class='card ms-service'><div class='ms-current'><h2>当前生效的模型服务</h2>"
            f"<strong>{esc(model)}</strong><p>{connection}</p></div>" + pending
            + (form if model_service is not None else "<p class='muted'>当前无法编辑模型服务配置。</p>")
            + "</section><section class='card'><h2>运行配置</h2><dl class='ms-runtime'>" + rows
            + "</dl></section><section class='card'><h2>知识源</h2>"
            + esc(knowledge) + "　<a href='/workbench/knowledge'>查看知识库 ›</a></section>")
    page_script = r"""
<script>
document.addEventListener("click", async e=>{
  if(e.target.id!=="ms-save")return;
  const msg=document.getElementById("ms-msg");
  const payload={
    provider:document.getElementById("ms-provider").value,
    base_url:document.getElementById("ms-base-url").value.trim(),
    model_name:document.getElementById("ms-model").value.trim(),
    context_window_tokens:parseInt(document.getElementById("ms-ctx").value,10),
    disable_tls_verify:document.getElementById("ms-tls").checked,
    disable_proxy:document.getElementById("ms-proxy").checked
  };
  const key=document.getElementById("ms-key").value;
  if(key)payload.api_key=key;
  if(!payload.base_url){msg.textContent="服务地址不能为空";return}
  if(!payload.model_name){msg.textContent="模型 ID 不能为空";return}
  const btn=e.target;btn.disabled=true;
  const {ok,data,error}=await safeFetch("/api/settings/model-service",{
    method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
  if(!ok){btn.disabled=false;msg.textContent="保存失败："+(error||"");return}
  if(data&&data.validation_error){btn.disabled=false;msg.textContent="校验失败："+data.validation_error;return}
  msg.textContent=data.restart_required?"已保存 · 重启服务后生效":"已保存，与当前生效配置一致";
  toast(msg.textContent);
  setTimeout(()=>location.reload(),1500);
});
</script>"""
    return shell("设置", "settings", body + page_script, sub="模型服务 · 知识源 · 生效配置")
