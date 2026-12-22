"""知识缺口：运行页上看这次缺什么，知识库页上看所有调查合起来该补什么。"""

from __future__ import annotations

from html import escape
import json
from typing import Any
from urllib.parse import quote

from . import pages

KIND_ZH = {
    "lookalike": ("相似行为怎么区分", "正常运维和攻击长得像时，真正的区别在哪"),
    "enough": ("什么算证据够了", "看到什么就能下结论，差什么就不能下"),
    "meaning": ("数据是什么意思", "字段、空值、查不到，分别说明什么"),
    "local": ("本单位的做法", "部署、变更、监控、备份通常怎么做，留下什么记录"),
    "technique": ("攻击手法", "某类攻击一般怎么做、留下什么痕迹"),
}
PROBLEM_ZH = {"missing": "库里没有", "weak": "库里有，但不管用", "not_delivered": "库里有，但没给到或给晚了"}
SOURCE_ZH = {"team": "开发人员自己就能写", "public": "从公开资料整理", "datasource": "对照数据源说明来写",
             "site": "只有本单位才知道，要找人问清楚"}
EFFECT_ZH = {"helped": ("ok", "帮上了忙"), "unused": ("muted", "没用上"), "irrelevant": ("muted", "不相关"),
             "misled": ("bad", "帮了倒忙")}

_CSS = """
.ka p{margin:0}.ka h2{font-size:16px;margin:0 0 6px}.ka-lead{font-size:14px;color:#334155;max-width:62em}
.ka-note{color:var(--muted);font-size:12.5px;margin-top:8px!important}
.ka-gap{border-top:1px solid var(--line)}.ka-gap>summary{list-style:none;cursor:pointer;display:flex;gap:6px 14px;align-items:baseline;padding:11px 0;flex-wrap:wrap}
.ka-gap>summary::-webkit-details-marker{display:none}.ka-gap>summary::before{content:"▶";color:#94a3b8;font-size:9px;width:10px;align-self:center}.ka-gap[open]>summary::before{transform:rotate(90deg)}
.ka-gap>summary b{font-size:14px;font-weight:650}.ka-gap>summary:hover b{color:var(--accent)}
.ka-gap>summary small{color:var(--muted);font-size:12.5px}.ka-gap>summary .r{margin-left:auto;white-space:nowrap;color:#475569;font-size:12.5px}
.ka-gap>summary .hot{color:var(--bad);font-weight:600}
.ka-body{padding:0 0 16px 22px}.ka-dl{display:grid;grid-template-columns:92px minmax(0,1fr);gap:8px 14px;margin:0;font-size:13.5px;line-height:1.65}
.ka-dl dt{color:var(--muted)}.ka-dl dd{margin:0;overflow-wrap:anywhere}.ka-dl ul,.ka-list{margin:0;padding-left:18px}
.ka-list{font-size:13.5px}.ka-list li{margin:3px 0}
.ka-quote{color:var(--muted);font-size:12.5px;margin-top:2px!important}
.ka-seen{border-left:2px solid var(--line);padding-left:12px;margin-bottom:10px}
.ka-more{margin-top:12px;font-size:13px}.ka-more>summary{cursor:pointer;color:var(--accent);width:max-content;max-width:100%}
.ka-more>div{padding-top:8px}.ka-more table td{font-size:13px;vertical-align:top}
.ka-act{display:flex;gap:10px;align-items:center;margin-top:12px;flex-wrap:wrap}
.ka-group{margin-top:22px}.ka-group:first-of-type{margin-top:14px}.ka-group>h3{font-size:14px;margin:0 0 8px}
.ka-group>h3 small{font-weight:400;color:var(--muted);font-size:12.5px;margin-left:10px}
.ka-num{text-align:right;font-variant-numeric:tabular-nums}.ka th.ka-num{text-align:right}
@media(max-width:560px){.ka-dl{grid-template-columns:1fr;gap:0}.ka-dl dd{margin-bottom:8px}.ka-body{padding-left:0}}
"""

_RUN_JS = """
(()=>{const source=__SOURCE__,btn=document.getElementById('ka-go'),msg=document.getElementById('ka-msg');
const url='/api/knowledge-advice';const q='?source='+encodeURIComponent(source);
function show(){const pane=document.getElementById('run-pane-review');if(pane&&pane.hidden)setTimeout(show,500);else location.reload()}
function fail(t){if(btn){btn.disabled=false;btn.textContent='再试一次'}msg.textContent=t}
async function poll(){try{const j=await(await fetch(url+'/job'+q)).json();
 if(j.status==='completed'){show();return}if(j.status==='failed'){fail('没有成功：'+j.error);return}}catch(e){}setTimeout(poll,3000)}
function busy(){if(btn){btn.disabled=true}msg.textContent='正在看这次缺什么知识，一般一分钟左右，可以先离开。'}
if(btn)btn.addEventListener('click',async()=>{busy();const r=await fetch(url+q,{method:'POST'});
 if(r.ok)setTimeout(poll,3000);else{const e=await r.json().catch(()=>({}));fail(e.detail||'启动失败')}});
if(__RUNNING__){busy();poll()}
})();
"""

_TOPIC_JS = """
document.querySelectorAll('[data-ka-topic]').forEach(b=>b.addEventListener('click',async()=>{b.disabled=true;
 const r=await fetch('/api/knowledge-advice/topics/'+b.dataset.kaTopic+'?status='+b.dataset.kaStatus,{method:'POST'});
 if(r.ok){location.hash='gaps';location.reload()}else{b.disabled=false;alert('没有保存成功')}}));
"""


def source_href(source: str, step: str = "") -> str:
    """这次调查的页面；带上步骤就直接跳到那一步。"""

    anchor = f"#{step}" if step else ""
    if source.startswith("run:"):
        return f"/workbench/runs/{quote(source[4:], safe='')}{anchor or '#run-pane-review'}"
    return f"/workbench/review?source={quote(source, safe='')}{anchor}"


def _verdict(value: str) -> str:
    return escape(pages.VERDICT_ZH.get(value, value or "未知"))


def _contents(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{escape(item)}</li>" for item in items) + "</ul>"


def _rows(rows: list[tuple[str, str]]) -> str:
    return "<dl class='ka-dl'>" + "".join(f"<dt>{title}</dt><dd>{html}</dd>" for title, html in rows if html) + "</dl>"


# -- 运行页：这次缺什么 -------------------------------------------------------


def _given(facts: dict[str, Any], used: dict[str, dict[str, Any]]) -> str:
    if not facts["knowledge"]:
        return "<p class='ka-note'>这次没有给过任何知识。</p>"
    steps = {item["ref"]: item["title"].split("：")[0] for item in facts["steps"]}
    rows, asked = [], 0
    for use in facts["knowledge"]:
        asked += bool(use["step"])
        when = f"{escape(steps.get(use['step'], '调查途中'))}查的" if use["step"] else "查完以后自动给的"
        for item in use["items"]:
            effect = used.get(item["knowledge_id"])
            tone, label = EFFECT_ZH[effect["effect"]] if effect else ("", "")
            result = (f"<span class='rv-state {tone}'>{label}</span></td><td>{escape(effect['note'])}" if effect
                      else "</td><td>")
            rows.append(f"<tr><td style='white-space:nowrap'>{when}</td><td>{escape(item['title'])}</td><td>{result}</td></tr>")
    timing = f"调查途中查过 {asked} 次" if asked else "调查途中一次也没查过，全是查完以后才给的，影响不了查什么"
    return (f"<details class='ka-more'><summary>这次给过哪些知识，用上了吗</summary><div><p class='ka-note'>{timing}。</p>"
            f"<table><tbody>{''.join(rows)}</tbody></table></div></details>")


def render_advice(view: dict[str, Any], facts: dict[str, Any]) -> str:
    """一次调查缺什么知识；放在调查梳理里。"""

    if not facts["steps"]:
        return ""
    saved, job = view.get("saved"), view["job"]
    advice = (saved or {}).get("advice") or {}
    used = {item["knowledge_id"]: item for item in advice.get("used") or []}
    running = job["status"] == "running"
    if advice:
        steps = {item["ref"] for item in facts["steps"]}
        parts = []
        for index, gap in enumerate(advice["gaps"]):
            where = (f"<a href='#{gap['step']}'>{escape(gap['step_title'])}</a>" if gap["step"] in steps
                     else escape(gap["step_title"]))
            existing = "、".join(gap["existing"])
            parts.append(
                f"<details class='ka-gap'{' open' if index == 0 else ''}><summary><b>{escape(gap['title'])}</b>"
                f"<small>{PROBLEM_ZH[gap['problem']]}{f'：{escape(existing)}' if existing else ''}</small></summary><div class='ka-body'>"
                + _rows([
                    ("哪里需要它", f"{where}<p class='ka-quote'>原话：“{escape(gap['quote'])}”</p>"),
                    ("造成了什么", escape(gap["harm"])),
                    ("要讲清什么", _contents(gap["contents"])),
                    ("什么时候给", escape(gap["when"])),
                    ("怎么来", SOURCE_ZH[gap["source"]]),
                ]) + "</div></details>")
        others = "".join(f"<li>{escape(item)}</li>" for item in advice["not_knowledge"])
        body = (f"<p class='ka-lead'>{escape(advice['summary'])}</p><div style='margin-top:12px'>{''.join(parts)}</div>"
                + _given(facts, used)
                + (f"<details class='ka-more'><summary>哪些问题补知识也没用</summary><div><ul class='ka-list'>{others}</ul></div></details>"
                   if others else "")
                + f"<p class='ka-note'>由 {escape(saved.get('model') or '模型')} 整理，原话已由程序核对。"
                  "<a href='/workbench/knowledge#gaps'>看所有调查合起来该补什么</a></p>")
        label = "重新看一遍"
    else:
        body = "<p class='ka-lead'>看看这次的判断里，哪些是因为知识库没准备好。</p>" + _given(facts, used)
        label = f"让 {escape(view['model_name'])} 看看缺什么知识"
    error = f"没有成功：{escape(job['error'])}" if job["status"] == "failed" else ""
    if view["can_run"]:
        button = ("" if running and not advice else
                  f"<button type='button' class='btn ghost{' small' if advice else ''}' id='ka-go'>{label}</button>")
        body += f"<div class='ka-act'>{button}<span class='muted' id='ka-msg' role='status'>{error}</span></div>"
    script = (_RUN_JS.replace("__SOURCE__", json.dumps(view["source"]).replace("<", "\\u003c"))
              .replace("__RUNNING__", "true" if running else "false")) if view["can_run"] else ""
    return (f"<style>{_CSS}</style><div class='card ka' id='rv-knowledge'><h2>缺什么知识</h2>{body}</div>"
            f"<script>{script}</script>")


# -- 知识库页：合起来该补什么 ---------------------------------------------------


def _topic(topic: dict[str, Any]) -> str:
    seen = []
    for item in topic["seen"]:
        outcome = {True: "，判对了", False: "，判错了", None: ""}[item["correct"]]
        seen.append(f"<div class='ka-seen'><a href='{escape(source_href(item['source'], item['step']))}'>"
                    f"{escape(item['case_name'])} {escape(item['step_title'])}</a>"
                    f"<span class='muted'>　{escape(item['recorded_at'][:10])}，结论{_verdict(item['verdict'])}{outcome}</span>"
                    f"<p>{escape(item['harm'])}</p><p class='ka-quote'>原话：“{escape(item['quote'])}”</p></div>")
    shown = "".join(seen[:3]) + (
        f"<details class='ka-more'><summary>还有 {len(seen) - 3} 次</summary><div>{''.join(seen[3:])}</div></details>"
        if len(seen) > 3 else "")

    def button(status: str, label: str) -> str:
        return (f"<button type='button' class='btn ghost small' data-ka-topic='{escape(topic['topic_id'])}' "
                f"data-ka-status='{status}'>{label}</button>")

    if topic["status"] == "open":
        actions = button("done", "已经补上了") + button("dropped", "不用补")
    else:
        actions = button("open", "重新打开")
    count = f"{topic['cases']} 个案件" + (f"、{len(topic['seen'])} 次调查" if len(topic["seen"]) > topic["cases"] else "")
    if topic["again"]:
        count = f"<span class='hot'>补了以后又出现 {topic['again']} 次</span>"
    existing = f"：{escape('、'.join(topic['existing']))}" if topic["existing"] else ""
    return (f"<details class='ka-gap'><summary><b>{escape(topic['title'])}</b>"
            f"<small>{PROBLEM_ZH[topic['problem']]}{existing}</small><span class='r'>{count}</span></summary><div class='ka-body'>"
            + _rows([("要讲清什么", _contents(topic["contents"])), ("什么时候给", escape(topic["when"])),
                     ("怎么来", SOURCE_ZH[topic["source"]]), ("从哪看出来的", shown)])
            + f"<div class='ka-act'>{actions}</div></div></details>")


def _effects(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""

    def table(items: list[dict[str, Any]]) -> str:
        return ("<table><thead><tr><th>知识</th><th class='ka-num'>给过</th><th class='ka-num'>帮上忙</th>"
                "<th class='ka-num'>没用上</th><th class='ka-num'>不相关</th><th class='ka-num'>帮倒忙</th></tr></thead><tbody>"
                + "".join(f"<tr><td>{escape(item['title'])}</td>" + "".join(
                    f"<td class='ka-num'>{item[key] or '<span class=muted>0</span>'}</td>"
                    for key in ("total", "helped", "unused", "irrelevant", "misled")) + "</tr>" for item in items)
                + "</tbody></table>")

    rest = (f"<details class='ka-more'><summary>还有 {len(rows) - 8} 条</summary><div>{table(rows[8:])}</div></details>"
            if len(rows) > 8 else "")
    return ("<div class='card ka'><h2>现有的知识管不管用</h2><p class='ka-lead'>经常给但总是不相关的，要改检索；"
            "帮了倒忙的，要改内容。</p>" + table(rows[:8]) + rest + "</div>")


def _groups(topics: list[dict[str, Any]]) -> str:
    html = ""
    for kind, (title, about) in KIND_ZH.items():
        items = [item for item in topics if item["kind"] == kind]
        if items:
            html += (f"<section class='ka-group'><h3>{title}<small>{about}</small></h3>"
                     + "".join(map(_topic, items)) + "</section>")
    return html


def render_gaps(overview: dict[str, Any]) -> tuple[str, int]:
    """知识库页“该补什么”：返回（内容，还没补的数量）。"""

    active = [item for item in overview["topics"] if item["status"] == "open" or item["again"]]
    closed = [item for item in overview["topics"] if item not in active]
    if overview["auto"]:
        how = f"每次调查结束后，{escape(overview['model_name'])} 会自动看一遍，同一个缺口归到一起。"
    else:
        how = ("现在不会自动分析。在 .env 里用 REVIEW_MODEL_NAME 配一个更强的模型，每次调查后就会自动看；"
               "也可以在某次调查的“调查梳理”里手动点。")
    if not active:
        body = f"<h2>还没有要补的知识</h2><p class='ka-lead'>{how}</p>"
    else:
        # 反复出现的才值得先补；只见过一次的可能是偶然，先收起来
        often = [item for item in active if item["cases"] > 1 or item["again"]]
        once = [item for item in active if item not in often]
        title = f"看过 {overview['runs']} 次调查，先补这 {len(often)} 条" if often else f"看过 {overview['runs']} 次调查，这些知识该补"
        why = "它们在不止一个案件里出现过。" if often else "目前都只在一个案件里出现过，多跑几次再看哪些会重复。"
        body = f"<h2>{title}</h2><p class='ka-lead'>{why}{how}</p>" + _groups(often or once)
        if often and once:
            body += (f"<details class='ka-more'><summary>只在一个案件里出现过的 {len(once)} 条，先观察</summary>"
                     f"<div>{_groups(once)}</div></details>")
    if closed:
        body += (f"<details class='ka-more'><summary>已经处理的 {len(closed)} 条</summary><div>"
                 + "".join(map(_topic, closed)) + "</div></details>")
    return (f"<style>{_CSS}</style><div class='card ka'>{body}</div>{_effects(overview['effects'])}"
            f"<script>{_TOPIC_JS}</script>"), len(active)
