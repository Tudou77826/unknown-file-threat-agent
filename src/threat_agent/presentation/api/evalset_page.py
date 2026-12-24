"""通用题的成绩：一眼看哪组没考好、错在没查到还是没判对，点开能看原题。"""

from __future__ import annotations

from html import escape
from typing import Any
from urllib.parse import quote

ANSWER_ZH = {"benign": "正常", "unknown": "证据不足", "suspicious": "可疑", "malicious": "恶意"}
OUTCOME_ZH = {"correct": ("ok", "判对"), "false_alarm": ("bad", "把正常的判成有问题"),
              "missed": ("bad", "把恶意的判成正常"), "timid": ("warn", "该下结论却没敢下"),
              "overreach": ("warn", "证据不够却下了结论"), "failed": ("muted", "没有跑完")}
MODE_ZH = {"paper": "笔试", "live": "上机"}
MODE_NOTE = {"paper": "把事实直接给模型看，不用工具。考的是判断力，与数据接入无关。",
             "live": "走完整的调查流程，要自己去查数据。同一道题笔试对、上机错，问题多半在查数据或写报告的环节。"}

_CSS = """<style>
.es-lead{font-size:14px;color:#334155;margin:0 0 10px;max-width:62em}
.es-counts{display:flex;gap:8px;flex-wrap:wrap}
.es-group{border-top:1px solid var(--line);padding:12px 0}.es-group:first-of-type{border-top:0}
.es-group h3{font-size:14px;margin:0 0 6px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.es-case>summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:minmax(0,1fr) 108px 108px 190px;gap:10px;align-items:baseline;padding:7px 0;font-size:13px}
.es-case>summary::-webkit-details-marker{display:none}.es-case>summary:hover b{color:var(--accent)}
.es-case>summary b{font-weight:600}.es-case small{color:var(--muted);font-size:12px}
.es-reason{display:block;color:#92400e!important;margin-top:2px}
.es-body{background:#f8fafc;border-radius:8px;padding:12px 14px;margin:4px 0 10px;font-size:13px}
.es-body p{margin:0 0 6px}.es-body ul{margin:4px 0 8px;padding-left:18px}
.es-body pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;max-height:420px;overflow:auto;margin:8px 0 0}
.es-list{width:100%}.es-list td,.es-list th{text-align:left}
@media(max-width:860px){.es-case>summary{grid-template-columns:1fr 1fr}.es-case>summary>span:first-child{grid-column:1/-1}}
</style>"""


def _pill(outcome: str) -> str:
    tone, words = OUTCOME_ZH.get(outcome, ("muted", outcome))
    return f"<span class='pill {tone}'>{words}</span>"


def _whole(summary: dict[str, Any]) -> tuple[int, int]:
    known = [group["passed"] for group in summary["groups"] if group["passed"] is not None]
    return sum(known), len(known)


def _case(name: str, row: dict[str, Any], paper: str, live: bool) -> str:
    answer = "或".join(ANSWER_ZH[value] for value in row["answer"])
    given = ANSWER_ZH.get(row["given"] or "", "无结果")
    facts = "".join(
        f"<li>{escape(item['fact'])}：{'查到了' if item['seen'] else '<b>没查到</b>'}，"
        f"{'报告里写了' if item['said'] else '报告里没写'}</li>" for item in row["facts"])
    source = quote(f"eval:{name}/{row['run_id'].replace('#', '_')}", safe="")
    link = f"<p><a href='/workbench/review?source={source}'>看这次调查每一步查了什么</a></p>" if live else ""
    reason = f"<small class='es-reason'>{escape(row['reason'])}</small>" if row["reason"] else ""
    return (
        "<details class='es-case'><summary>"
        f"<span><b>{escape(row['title'])}</b> <small class='mono'>{escape(row['case_id'])}</small>{reason}</span>"
        f"<span><small>应该是</small> {answer}</span><span><small>系统判</small> {given}</span>"
        f"<span>{_pill(row['outcome'])}</span></summary>"
        f"<div class='es-body'><p><b>为什么是这个答案：</b>{escape(row['why'])}</p>"
        + (f"<p><b>判对它要看到的事实</b></p><ul>{facts}</ul>" if facts else "") + link
        + (f"<details><summary>看原题</summary><pre>{escape(paper)}</pre></details>" if paper else "")
        + "</div></details>"
    )


def _comparison(detail: dict[str, Any]) -> str:
    """和上次比：先说变好还是变差，再列哪些题变了。"""

    compared = detail.get("comparison")
    if not compared:
        return ""
    choices = "".join(
        f"<option value='{escape(name)}'{' selected' if name == compared['against'] else ''}>{escape(name)}</option>"
        for name in dict.fromkeys([compared["against"], *detail["comparable"]]))
    tone = {"better": "ok", "worse": "bad", "same": "muted"}[compared["tone"]]
    numbers = "".join(f"<tr><td>{escape(label)}</td><td>{escape(old)}</td><td>{escape(new)}</td></tr>"
                      for label, old, new in compared["numbers"])

    def cases(title: str, rows: list[dict[str, Any]]) -> str:
        items = "".join(
            f"<li><b>{escape(row['title'])}</b> <small class='mono'>{escape(row['case_id'])}</small>："
            f"原来判{ANSWER_ZH.get(row['before'] or '', '无结果')}，现在判{ANSWER_ZH.get(row['after'] or '', '无结果')}"
            + (f"<small class='es-reason'>{escape(row['reason'])}</small>" if row["reason"] else "") + "</li>"
            for row in rows)
        return f"<p><b>{title} {len(rows)} 题</b></p><ul>{items}</ul>" if rows else ""

    knowledge = "".join(
        f"<li><span class='mono'>{escape(row['id'])}</span>{'（新）' if row['new'] else ''}："
        f"用在 {row['used']} 题，其中判对 {row['correct']} 题</li>" for row in compared.get("knowledge") or [])
    note = f"两次考的题不完全一样，只比共同的 {compared['questions']} 题。" if compared["only_shared"] else ""
    return (
        f"<div class='card'><h2>和上次比 <span class='pill {tone}'>{escape(compared['headline'])}</span></h2>"
        "<p class='es-lead'><label>和这次比：<select onchange=\"location.search='against='+encodeURIComponent(this.value)\">"
        f"{choices}</select></label> {note}</p>"
        f"<table class='es-list'><thead><tr><th></th><th>上次</th><th>这次</th></tr></thead><tbody>{numbers}</tbody></table>"
        f"<div class='es-body'>{cases('变差', compared['worse'])}{cases('变好', compared['better'])}"
        f"{'' if compared['worse'] or compared['better'] else '<p>每道题的对错都没变。</p>'}"
        f"{'<p><b>这次用上的自己补的知识</b></p><ul>' + knowledge + '</ul>' if knowledge else ''}</div></div>"
    )


def render_result(detail: dict[str, Any]) -> str:
    summary, meta = detail["portable"], detail.get("meta") or {}
    mode, counts = str(meta.get("mode") or "live"), summary["counts"]
    passed, whole = _whole(summary)
    papers = detail.get("papers") or {}
    # 没考好的组排前面
    groups = sorted(summary["groups"], key=lambda g: all(r["outcome"] == "correct" for r in g["rows"]))
    body = "".join(
        "<div class='es-group'><h3>" + escape(group["title"])
        + {True: "<span class='pill ok'>整组都对</span>", False: "<span class='pill warn'>没有全对</span>",
           None: "<span class='pill muted'>这组没有考全</span>"}[group["passed"]] + "</h3>"
        + "".join(_case(detail["name"], row, papers.get(row["case_id"], ""), mode == "live") for row in group["rows"])
        + "</div>" for group in groups)
    wrong = "".join(f"<span class='pill {OUTCOME_ZH[key][0]}'>{OUTCOME_ZH[key][1]} {count}</span>"
                    for key, count in counts.items() if count and key != "correct")
    missing = f"数据里去掉了：{escape(str(meta['without']))}。" if meta.get("without") else ""
    return (
        _CSS + f"<div class='card'><h2>{MODE_ZH[mode]}：{summary['total']} 题判对 {counts['correct']} 题，"
        f"{whole} 组里 {passed} 组全对</h2><p class='es-lead'>{MODE_NOTE[mode]}{missing}"
        "每组里的案子外表相似、答案不同，整组都对才说明不是猜的。</p>"
        f"<div class='es-counts'>{wrong}</div></div>{_comparison(detail)}<div class='card'>{body}</div>"
    )


def render_list(baselines: list[dict[str, Any]]) -> str:
    """评测页上的通用题成绩列表。"""

    rows = []
    for item in baselines:
        summary = item["portable"]
        rows.append(
            f"<tr><td><a href='/workbench/eval/{quote(item['name'], safe='')}'>{escape(item['name'])}</a></td>"
            f"<td>{MODE_ZH.get(item.get('mode') or '', '上机')}</td><td>{escape(item['model'])}</td>"
            f"<td>{summary['correct']} / {summary['total']}</td>"
            f"<td>{summary['groups_passed']} / {summary['groups']}</td>"
            f"<td class='muted'>{escape(item['generated_at'][:16].replace('T', ' '))}</td></tr>")
    if not rows:
        return ""
    return (
        _CSS + "<div class='card'><h2>通用题成绩</h2><p class='es-lead'>题目只写机器上发生了什么，不绑定数据格式和工具，"
        "换了数据源也能继续考。笔试考判断力，上机考整个流程。</p>"
        "<table class='es-list'><thead><tr><th>名称</th><th>考法</th><th>模型</th><th>判对</th><th>整组全对</th>"
        f"<th>时间</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
    )
