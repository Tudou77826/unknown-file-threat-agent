"""调查梳理页：沿步骤讲清一次调查哪里走偏、漏了什么、该改什么。"""

from __future__ import annotations

from html import escape
import json
import re
from typing import Any
from urllib.parse import quote

from . import pages

STEP_STATUS = {
    "origin": ("bad", "从这里走偏"), "missed_chance": ("bad", "错过补救"),
    "problem": ("warn", "另一个问题"), "affected": ("warn", "受前面影响"), "ok": ("ok", "正常"),
}
ASPECT_ZH = {
    "direction": "调查方向对不对", "coverage": "有没有该查没查的", "tool_call": "工具用得对不对",
    "data": "数据库里有没有这些数据", "reading": "查到的内容理解对了吗",
    "report": "报告写得准不准", "check": "报告审核合不合理",
}
WHERE_ZH = {
    "tool": "改工具", "skill": "改调查技能", "knowledge": "补知识库", "data": "接入数据",
    "report": "改报告生成", "check": "改报告审核", "case": "改用例",
}
KIND_ZH = {
    "process": "进程", "network": "网络连接", "socket": "网络收发", "file": "文件变更", "service": "系统服务",
    "package": "软件包", "asset": "资产信息", "authentication": "登录", "extension": "其他记录",
}

_CSS = """
.rv{max-width:1280px}.rv h2{font-size:16px;margin:0 0 12px}.rv p{margin:0}
.rv-top{padding:22px 26px}.rv-top .meta{display:flex;flex-wrap:wrap;gap:6px 18px;color:var(--muted);font-size:12.5px;margin-bottom:14px}
.rv-top .meta b{color:var(--ink);font-weight:600}
.rv-head{font-size:21px;line-height:1.5;font-weight:700;letter-spacing:-.01em;margin:0;max-width:46em;text-wrap:pretty}
.rv-story{list-style:none;margin:16px 0 0;padding:0;max-width:62em;counter-reset:s}
.rv-story li{position:relative;padding:0 0 12px 34px;font-size:14px;line-height:1.7;color:#334155;counter-increment:s}
.rv-story li::before{content:counter(s);position:absolute;left:0;top:1px;width:22px;height:22px;border-radius:50%;background:#eef2f6;color:#475569;font-size:12px;font-weight:600;line-height:22px;text-align:center}
.rv-story li:not(:last-child)::after{content:"";position:absolute;left:10.5px;top:26px;bottom:2px;width:1px;background:#d5dce5}
.rv-jump{display:none;margin-top:12px!important}
.rv-start{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-top:16px}
.rv-note{color:var(--muted);font-size:12.5px;margin-top:8px!important}
.rv-grid{display:grid;grid-template-columns:minmax(0,1fr) 370px;gap:18px;align-items:start}
.rv-side{position:sticky;top:74px;max-height:calc(100vh - 92px);overflow:auto}
.rv-steps{list-style:none;margin:0;padding:0}
.rv-step{position:relative;padding:0 0 22px 30px;scroll-margin-top:84px}
.rv-step::before{content:"";position:absolute;left:7px;top:22px;bottom:-4px;width:2px;background:var(--line)}
.rv-step:last-child{padding-bottom:0}.rv-step:last-child::before{display:none}
.rv-step::after{content:"";position:absolute;left:1px;top:5px;width:14px;height:14px;border-radius:50%;background:#cbd5e1;border:3px solid #fff;box-shadow:0 0 0 1px #cbd5e1}
.rv-step.bad::after{background:var(--bad);box-shadow:0 0 0 1px var(--bad)}.rv-step.warn::after{background:var(--warn);box-shadow:0 0 0 1px var(--warn)}
.rv-step.ok::after{background:var(--ok);box-shadow:0 0 0 1px var(--ok)}
.rv-step>h3{font-size:14.5px;margin:0 0 6px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.rv-flag{font-size:12px;font-weight:600;color:var(--muted)}.bad>h3 .rv-flag{color:var(--bad)}.warn>h3 .rv-flag{color:var(--warn)}
.rv-step.origin>.rv-body{background:#fff7f7;border:1px solid #fecaca;border-radius:var(--r-md);padding:14px 16px}
.rv-dl{display:grid;grid-template-columns:76px minmax(0,1fr);gap:7px 14px;margin:0;font-size:13.5px}
.rv-dl dt{color:var(--muted)}.rv-dl dd{margin:0;overflow-wrap:anywhere}.rv-dl .hot{color:#991b1b}
.rv-quote{color:var(--muted);margin-top:4px!important;font-size:12.5px}
.rv-rec{margin:5px 0 0;border:1px solid var(--line);border-radius:var(--r-sm);background:#fff;font-size:12.5px}
.rv-rec summary{cursor:pointer;padding:6px 10px;display:flex;gap:10px;align-items:baseline}
.rv-rec summary time{color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
.rv-rec summary span{overflow-wrap:anywhere}.rv-rec.miss{border-color:#fecaca}
.rv-rec pre,.rv-raw pre{margin:0;padding:8px 12px;border-top:1px solid var(--line);white-space:pre-wrap;overflow-wrap:anywhere;font:11.5px/1.55 Consolas,monospace;max-height:280px;overflow:auto}
.rv-raw{margin-top:8px;font-size:12.5px}.rv-raw>summary{cursor:pointer;color:var(--accent);width:max-content;max-width:100%}
.rv-raw>div{padding:10px 0 0}.rv-raw h4{font-size:12px;color:var(--muted);font-weight:600;margin:10px 0 4px}
.rv-time{margin-left:auto;color:var(--muted);font-size:12.5px;font-weight:400;font-variant-numeric:tabular-nums;white-space:nowrap}
.rv-time.slow{color:var(--warn);font-weight:600}
.rv-q,.rv-qd>summary{display:grid;grid-template-columns:104px minmax(0,1fr) auto 12px;gap:4px 14px;padding:5px 0;font-size:13.5px;border-bottom:1px solid #eef1f5}
.rv-qd>summary{cursor:pointer;list-style:none}.rv-qd>summary::-webkit-details-marker{display:none}
.rv-qd>summary::after{content:"▸";color:#94a3b8;font-size:11px;line-height:20px}.rv-qd[open]>summary::after{content:"▾"}
.rv-qd>summary:hover{background:#f8fafc}.rv-qd>div{padding:2px 0 10px}.rv-qd .cond,.rv-q .cond{color:#475569;overflow-wrap:anywhere}.rv-qd .res,.rv-q .res{color:var(--muted);text-align:right;font-variant-numeric:tabular-nums}
.rv-q .res.bad{color:var(--bad);font-weight:600}
.rv-think{color:#475569;font-size:13px;margin:0 0 6px!important}
.rv-miss{margin:8px 0 2px;padding:10px 12px;border:1px solid #fecaca;background:#fff7f7;border-radius:var(--r-sm);font-size:13.5px}
.rv-miss>p{color:#991b1b}.rv-miss>p+p{margin-top:8px}
.rv-more>summary{cursor:pointer;color:var(--accent);font-size:12.5px;margin-top:6px;width:max-content}
.rv-seen{list-style:none;margin:0;padding:0}.rv-seen li{padding:9px 0;border-top:1px solid var(--line);font-size:14px;line-height:1.6}
.rv-seen li:first-child{border-top:0;padding-top:0}.rv-seen li>a{white-space:nowrap;font-size:13px}
.rv-ask{border-top:1px solid var(--line);margin-top:14px;padding-top:14px;display:flex;flex-wrap:wrap;gap:10px 16px;align-items:center;font-size:13.5px;color:#475569}
.rv-ask .rv-start{margin:0}
.rv-call{padding:8px 0;border-bottom:1px solid var(--line)}.rv-call:last-child{border-bottom:0}
.rv-call .cond{color:var(--muted)}.rv-say{white-space:pre-wrap;overflow-wrap:anywhere;max-height:320px;overflow:auto;background:#f8fafc;border-radius:var(--r-sm);padding:10px 12px;margin:0 0 6px}
.rv-back{border-top:1px solid var(--line);padding:9px 0;font-size:13px}.rv-back:first-child{border-top:0;padding-top:0}
.rv-back small{color:var(--muted);display:block}
.rv-fix{list-style:none;margin:0;padding:0}.rv-fix li{border-top:1px solid var(--line);padding:14px 0}
.rv-fix li:first-child{border-top:0;padding-top:0}.rv-fix li:last-child{padding-bottom:0}
.rv-fix b{display:block;font-size:12px;color:var(--accent);margin-bottom:3px}.rv-fix p{font-size:13.5px}
.rv-fix .sub{color:var(--muted);font-size:12.5px;margin-top:5px!important}
.rv-ref{white-space:nowrap}.rv-table td{vertical-align:top}.rv-table td:first-child{white-space:nowrap;font-weight:600}
.rv-state{white-space:nowrap;font-weight:600}.rv-state.bad{color:var(--bad)}.rv-state.unknown{color:var(--muted)}.rv-state.ok{color:var(--ok)}
.rv-list{margin:0;padding-left:18px;font-size:13.5px}.rv-list li{margin:4px 0}
@media(max-width:1180px){.rv-grid{grid-template-columns:1fr}.rv-side{position:static;max-height:none}.rv-jump{display:block}}
@media(max-width:560px){.rv-dl{grid-template-columns:1fr;gap:0}.rv-dl dd{margin-bottom:8px}.rv-q,.rv-qd>summary{grid-template-columns:1fr auto 12px}.rv-q .cond,.rv-qd .cond{grid-column:1/-1;grid-row:2}.rv-top{padding:18px}.rv-head{font-size:18px}}
"""

_JS = """
(()=>{const source=__SOURCE__,comparing=__COMPARING__,btn=document.getElementById('rv-go'),msg=document.getElementById('rv-msg');
const url='/api/trajectory-review/job?source='+encodeURIComponent(source);
// 在运行页里时，人可能正在看别的标签页：等切到这一页再刷新
function show(){const pane=document.getElementById('run-pane-review');if(pane&&pane.hidden)setTimeout(show,500);else location.reload()}
async function poll(){try{const r=await fetch(url);const j=await r.json();
 if(j.status==='completed'){show();return}
 if(j.status==='failed'){btn.disabled=false;btn.textContent='再试一次';msg.textContent='没有梳理成功：'+j.error;return}
 }catch(e){}setTimeout(poll,3000)}
function busy(){btn.disabled=true;btn.textContent='正在梳理…';msg.textContent='一般要几分钟，可以先离开，结果会保存下来。'}
if(btn){btn.addEventListener('click',async()=>{busy();
 const r=await fetch('/api/trajectory-review?source='+encodeURIComponent(source),{method:'POST'});
 if(r.ok){setTimeout(poll,3000)}else{const e=await r.json().catch(()=>({}));btn.disabled=false;btn.textContent='再试一次';msg.textContent=e.detail||'启动失败'}});
 if(__RUNNING__){busy();poll()}}
if(comparing){(async function wait(){try{const r=await fetch(url);if(r.ok&&!(await r.json()).comparing){show();return}}catch(e){}setTimeout(wait,2000)})()}
// 从知识库页点过来时，直接打开这个标签页并停在那一步
(()=>{const pane=document.getElementById('run-pane-review'),tab=document.getElementById('run-tab-review');
const t=location.hash&&document.getElementById(location.hash.slice(1));
if(tab&&t&&pane&&(t===pane||pane.contains(t)))addEventListener('load',()=>{tab.click();if(t!==pane)t.scrollIntoView();else scrollTo(0,0)})})();
addEventListener('hashchange',()=>{const t=document.querySelector(location.hash||'x');if(t&&t.tagName==='DETAILS')t.open=true});
})();
"""


def review_href(source: str) -> str:
    return "/workbench/review?source=" + quote(source, safe="")


def _kind(kind: str) -> str:
    return escape(KIND_ZH.get(kind, kind))


def _verdict(value: str) -> str:
    return escape({"malicious": "恶意", "": "未知"}.get(value) or pages.VERDICT_ZH.get(value, value))


class _Page:
    def __init__(self, payload: dict[str, Any], advice_html: str = "") -> None:
        self.advice_html = advice_html
        self.source = payload["source"]
        self.facts = payload["facts"]
        self.saved = payload.get("saved") or {}
        self.review = self.saved.get("review") or {}
        self.records = {item["ref"]: item for item in self.facts["records"]}
        self.steps = {item["ref"]: item for item in self.facts["steps"]}
        self.job = payload.get("job") or {}
        self.can_review = payload.get("can_review", False)
        self.model_name = payload.get("model_name") or ""
        self.shown: set[str] = set()
        durations = [step["seconds"] for step in self.facts["steps"] if step["seconds"]]
        # 只有一步明显拖长时才指出来
        self.slowest = max(durations) if len(durations) > 1 and max(durations) * 3 > sum(durations) else None

    # -- 小部件 ----------------------------------------------------------

    def _step_name(self, ref: str) -> str:
        return self.steps[ref]["title"].split("：")[0]

    def text(self, value: str) -> str:
        """模型偶尔会把编号写进正文，换成能看懂、能点的文字。"""

        def swap(match: re.Match[str]) -> str:
            ref = match[1]
            if ref in self.steps:
                return f"<a href='#{ref}'>{escape(self._step_name(ref))}</a>"
            if ref in self.records:
                return f"“{escape(self.records[ref]['text'])}”"
            return match[0]

        return re.sub(r"\[?\b([SR]\d+)\b\]?", swap, escape(value))

    def record(self, ref: str, missed: bool = False) -> str:
        item = self.records.get(ref)
        if item is None:
            return ""
        raw = json.dumps(item["data"], ensure_ascii=False, indent=1)
        return (f"<details class='rv-rec{' miss' if missed else ''}'><summary><time>{escape(item['at'][11:19])}</time>"
                f"<span>{escape(item['text'])}</span></summary>"
                f"<pre>来源：{escape(item['source'])}\n原始编号：{escape(item['activity_id'])}\n{escape(raw)}</pre></details>")

    def records_list(self, refs: list[str], shown: int = 3) -> str:
        html = "".join(self.record(ref, True) for ref in refs[:shown])
        if len(refs) > shown:
            html += (f"<details class='rv-more'><summary>还有 {len(refs) - shown} 条</summary>"
                     + "".join(self.record(ref, True) for ref in refs[shown:]) + "</details>")
        return html

    # -- 每一步 ----------------------------------------------------------

    def _head(self, step: dict[str, Any], flag: str = "") -> str:
        seconds, time = step["seconds"], ""
        if seconds is not None and seconds >= 1:
            text = f"{seconds:.0f} 秒" if seconds < 60 else f"{int(seconds // 60)} 分 {int(seconds % 60)} 秒"
            slow = seconds == self.slowest
            time = f"<span class='rv-time{' slow' if slow else ''}'>{'最慢的一步，' if slow else ''}用时 {text}</span>"
        # 每次查询已经在下面逐行列出，标题不用再重复一遍
        title = step["title"].split("：")[0] if step["kind"] == "query" and not flag and step["calls"] else step["title"]
        return f"<h3>{escape(title)}{flag}{time}</h3>"

    def _missed(self, step: dict[str, Any]) -> list[tuple[str, list[str], bool]]:
        """每次查询漏掉的相关记录：(原因, 记录, 是否查回来了但没给模型看)。"""

        rows = []
        for call in step["calls"]:
            related = [ref for ref in call["missed"] if self.records[ref]["related"]]
            hidden = [ref for ref in related if ref in call["hidden"]]
            filtered = [ref for ref in related if ref not in call["hidden"]]
            name = call["title"]
            if hidden:
                rows.append((f"{name}查回 {call['returned_count']} 条，但只有排在前面的给模型看了", hidden, True))
            if filtered:
                rows.append((f"{name}时{self._why(call)}", filtered, False))
        return rows

    @staticmethod
    def _why(call: dict[str, Any]) -> str:
        reasons = [item for item in call["blocked_by"] if not item.startswith("没有返回")]
        return f"加了条件“{'，'.join(reasons)}”" if reasons else "没有把记录取全"

    def _calls(self, step: dict[str, Any], with_missed: bool) -> str:
        parts = []
        for call in step["calls"]:
            conditions = "，".join(call["conditions"]) or "没有加条件"
            if call["error"]:
                outcome = f"<span class='rv-state bad'>调用报错</span> {escape(call['error'])}"
            else:
                count = call["returned_count"]
                shown = len(call["returned"]) if count is None else count
                outcome = (f"找到：{escape('、'.join(call['entities']))}" if call["entities"]
                           else f"返回 {shown} 条") + "".join(self.record(ref) for ref in call["returned"])
            missed = ""
            if with_missed and call["missed"]:
                missed = (f"<p class='rv-state bad' style='margin-top:6px'>库里还有 {len(call['missed'])} 条同类记录没查出来</p>"
                          f"<p class='cond'>原因：{escape('；'.join(call['blocked_by']))}</p>"
                          + "".join(self.record(ref, True) for ref in call["missed"]))
            parts.append(f"<div class='rv-call'><b>{escape(call['title'])}</b> "
                         f"<span class='cond'>{escape(conditions)}</span><div>{outcome}</div>{missed}</div>")
        return "".join(parts)

    def _findings(self, step: dict[str, Any]) -> str:
        rows, says = [], "" if step["passed"] else "审核说："  # 通过的步骤里只有已经改好的句子
        for item in step["findings"]:
            origin = ""
            if item["first_version"]:
                origin = f"<small>这句话第 {item['first_version']} 版报告里就有。</small>"
            claim = f"报告写的：“{escape(item['claim'])}”<br>" if item["claim"] else ""
            rows.append(f"<div class='rv-back'>{claim}{says}{escape(item['reason'])}{origin}</div>")
        return "".join(rows)

    def _raw(self, step: dict[str, Any], skip_findings: bool = False) -> str:
        parts = []
        if step["calls"]:
            parts.append("<h4>查询条件和返回的记录</h4>" + self._calls(step, True))
        if step["thoughts"]:
            parts.append("<h4>模型当时写的话</h4>" + "".join(
                f"<div class='rv-say'>{escape(item)}</div>" for item in step["thoughts"]))
        if step["summary"] or step["statements"]:
            words = "".join(f"<li>{escape(item)}</li>" for item in step["statements"])
            parts.append(f"<h4>这一版报告</h4><p>{escape(step['summary'])}</p><ul class='rv-list'>{words}</ul>")
        if step["findings"] and not skip_findings:
            parts.append("<h4>审核意见原文</h4>" + self._findings(step))
        if step["note"]:
            parts.append(f"<h4>没有成功的原因</h4><p>{escape(step['note'])}</p>")
        if not parts:
            return ""
        return f"<details class='rv-raw'><summary>看这一步的原始过程</summary><div>{''.join(parts)}</div></details>"

    def reviewed_step(self, step: dict[str, Any], item: dict[str, Any]) -> str:
        tone, label = STEP_STATUS[item["status"]]
        fresh = [ref for ref in item["missed_records"] if ref not in self.shown]
        again = len(item["missed_records"]) - len(fresh)
        self.shown.update(fresh)
        records = "".join(self.record(ref, True) for ref in fresh)
        if again:
            records += f"<p class='rv-quote'>{'另外' if fresh else '就是'}前面已经列出的 {again} 条。</p>"
        if item["status"] == "ok":
            body = f"<p>{self.text(item['got'] or item['did'])}</p>"
        elif item["status"] == "affected":
            # 源头已经讲过，这里只说受了什么影响，免得抢了重点
            words = item["misread"] or item["missed"] or item["got"]
            body = f"<p>{self.text(words)}</p>" + records
            if item["misread"] and item["quote"]:
                body += f"<p class='rv-quote'>原话：“{escape(item['quote'])}”</p>"
        else:
            rows = [(title, self.text(item[key]), "") for title, key in (
                ("本来想做", "wanted"), ("实际怎么做", "did"), ("得到", "got")) if item[key]]
            if item["missed"] or item["missed_records"]:
                rows.append(("漏掉" if step["kind"] == "query" else "问题在哪", self.text(item["missed"]) + records, "hot"))
            if item["misread"]:
                rows.append(("理解错了", self.text(item["misread"])
                             + (f"<p class='rv-quote'>原话：“{escape(item['quote'])}”</p>" if item["quote"] else ""),
                             "hot"))
            body = "<dl class='rv-dl'>" + "".join(
                f"<dt>{title}</dt><dd class='{cls}'>{html}</dd>" for title, html, cls in rows) + "</dl>"
        flag = f"<span class='rv-flag'>{label}</span>"
        return (f"<li class='rv-step {tone} {item['status']}' id='{step['ref']}'>{self._head(step, flag)}"
                f"<div class='rv-body'>{body}{self._raw(step)}</div></li>")

    def _query_rows(self, step: dict[str, Any]) -> str:
        rows = []
        for call in step["calls"]:
            # 时间范围几乎每次都有，只有它挡掉了记录才值得占一行
            conditions = [item for item in call["conditions"]
                          if not item.startswith("时间") or item in call["blocked_by"]]
            plain = "" if call["error"] or call["tool"] in {
                "load_skill", "lookup_attack_technique", "consult_judgment_experience",
                "interpret_telemetry_field"} else "不加条件"
            tone = ""
            if call["error"]:
                result, tone = "报错，没拿到数据", " bad"
            elif call["entities"]:
                result = f"找到 {len(call['entities'])} 个"
            elif call["repeats"]:
                result = ("和上面一样" if call["repeats"] == step["ref"]
                          else f"和{escape(self._step_name(call['repeats']))}一样")
            elif call["returned_count"] is None:
                result = f"{len(call['returned'])} 条" if call["returned"] else "完成"
            else:
                result = f"{call['returned_count']} 条" if call["returned_count"] else "没查到"
            row = (f"<b>{escape(call['title'])}</b><span class='cond'>{escape('，'.join(conditions)) or plain}</span>"
                   f"<span class='res{tone}'>{result}</span>")
            inside = "".join(self.record(ref) for ref in call["returned"])
            if call["error"]:
                inside = f"<p class='rv-note'>{escape(call['error'])}</p>"
            elif call["entities"]:
                inside = f"<p class='rv-note'>{escape('、'.join(call['entities']))}</p>" + inside
            rows.append(f"<details class='rv-qd'><summary>{row}</summary><div>{inside}</div></details>" if inside
                        else f"<div class='rv-q'>{row}</div>")
        return "".join(rows)

    def plain_step(self, step: dict[str, Any]) -> str:
        """还没让模型梳理时，只摆程序能确认的事实。"""

        html, tone = "", ""
        if step["kind"] == "query":
            thought = " ".join(next((item for item in step["thoughts"] if item.strip()), "").split())
            thought = re.sub(r"^(\[round \d+[^\]]*\]\s*)+", "", thought).replace("**", "").replace("`", "")
            if thought:
                clipped = thought if len(thought) <= 140 else thought[:140]
                if len(clipped) < len(thought):
                    # 尽量停在一句话的末尾
                    clipped = clipped[:max(map(clipped.rfind, "。；，")) + 1] or clipped
                    clipped = clipped if clipped.endswith("。") else clipped.rstrip("；，") + "…"
                html += f"<p class='rv-think'>模型当时说：“{escape(clipped)}”</p>"
            html += self._query_rows(step)
        elif step["verdict"]:
            html += f"<p>结论：{_verdict(step['verdict'])}</p>"
        elif step["passed"] and not step["findings"]:
            html += "<p>通过。</p>"
        if any(call["error"] for call in step["calls"]) or step["findings"] and not step["passed"] or step["note"]:
            tone = "warn"
        parts, again = [], 0
        for why, refs, _hidden in self._missed(step):
            fresh = [ref for ref in refs if ref not in self.shown]
            self.shown.update(fresh)
            again += len(refs) - len(fresh)
            if fresh:
                parts.append(f"<p>漏了 {len(fresh)} 条相关记录：{escape(why)}</p>{self.records_list(fresh)}")
        if parts:
            tone = "bad"
            html += f"<div class='rv-miss'>{''.join(parts)}</div>"
        elif again:
            html += "<p class='rv-note'>前面漏掉的记录，这一步也没有补查到。</p>"
        if step["note"]:
            html += f"<p class='rv-state bad'>{self._broken_check(step)}</p>"
        html += self._findings(step)
        return (f"<li class='rv-step {tone}' id='{step['ref']}'>{self._head(step)}"
                f"<div class='rv-body'>{html}{self._raw(step, skip_findings=True)}</div></li>")

    def _broken_check(self, step: dict[str, Any]) -> str:
        later = list(self.steps)[list(self.steps).index(step["ref"]) + 1:]
        if any(self.steps[ref]["kind"] == "check" for ref in later):
            return "审核没有返回可用结果，后来又重新审核了。"
        return "审核没有返回可用结果" + ("，报告因此作废，不是内容没通过。"
                                         if self.facts["publication"] == "fallback" else "。")

    def problems(self) -> list[tuple[str, str]]:
        """程序能确认的问题，按影响大小排列：(说明, 所在步骤)。"""

        lost, broken, wasted = [], [], []
        if self.facts["publication"] == "fallback":
            last = next(reversed(self.steps), "")
            broken.append(("报告没有通过审核，最后作废，只发了“证据不足”。", last))
        told: set[str] = set()
        for ref, step in self.steps.items():
            name = self._step_name(ref)
            for why, refs, _hidden in self._missed(step):
                fresh = [item for item in refs if item not in told]
                told.update(fresh)
                if fresh:
                    lost.append((f"{name}{escape(why)}，漏了 {len(fresh)} 条相关记录。", ref))
            failed = dict.fromkeys(call["title"] for call in step["calls"] if call["error"])
            if failed:
                broken.append((f"{name}{escape('、'.join(failed))}时工具报错，没拿到数据。", ref))
            repeated = {call["repeats"]: call["title"] for call in step["calls"]
                        if call["repeats"] not in {None, ref}}
            for earlier, title in repeated.items():
                wasted.append((f"{name}又{escape(title)}，和{escape(self._step_name(earlier))}的结果一样。", ref))
            if step["findings"] and not step["passed"]:
                first = step["findings"][0]
                claim = first["claim"].rstrip("。") if len(first["claim"]) <= 36 else first["claim"][:36] + "…"
                what = f"审核认为“{escape(claim)}”站不住" if claim else "报告没有通过"
                since = "，这句话第 1 版报告里就有" if first["first_version"] == 1 else ""
                broken.append((f"{name}：{what}{since}。", ref))
            if step["note"]:
                broken.append((self._broken_check(step), ref))
        kinds: dict[str, list[str]] = {}
        for item in self.facts["records"]:
            if item["related"] and item["state"] == "not_queried":
                kinds.setdefault(item["activity_type"], []).append(item["ref"])
        for kind, refs in kinds.items():
            lost.append((f"从头到尾没有查过“{_kind(kind)}”，库里有 {len(refs)} 条相关记录。"
                         + self.records_list(refs), ""))
        return lost + broken + wasted

    # -- 页面各块 --------------------------------------------------------

    def _button(self, label: str, cls: str = "btn") -> str:
        if not self.can_review:
            return "<p class='rv-note'>还没有配置用来梳理的模型，请在 .env 里设置 REVIEW_MODEL_NAME。</p>"
        error = f"没有梳理成功：{self.job['error']}" if self.job.get("status") == "failed" else ""
        return (f"<div class='rv-start'><button type='button' class='{cls}' id='rv-go'>{label}</button>"
                f"<span class='muted' id='rv-msg' role='status'>{escape(error)}</span></div>")

    def top(self, embedded: bool = False) -> str:
        facts = self.facts
        result = _verdict(facts["verdict"])
        if facts["publication"] == "fallback":
            result += "（报告没通过审核，被作废）"
        meta = [f"案件 <b>{escape(facts['case_name'])}</b>", f"这次的结论 <b>{result}</b>"]
        if facts["expected"]:
            meta.append(f"应该是 <b>{_verdict(facts['expected'])}</b>")
        if facts["recorded_at"]:
            meta.append(escape(facts["recorded_at"][:16].replace("T", " ")))
        scenario = f"<p class='rv-note'>{escape(facts['scenario'])}</p>" if facts["scenario"] else ""
        if self.review:
            story = "".join(f"<li>{self.text(item)}</li>" for item in self.review["story"])
            body = (f"<p class='rv-head'>{self.text(self.review['headline'])}</p>"
                    f"<ol class='rv-story'>{story}</ol>"
                    f"<p class='rv-jump'><a href='#rv-fix'>直接看怎么改 ↓</a></p>"
                    f"<p class='rv-note'>由 {escape(self.saved.get('model') or '模型')} 梳理。引用的记录和原话已由程序核对，"
                    "因果判断请点开原始过程自己确认。</p>")
        else:
            body = self._facts_first()
        notes = "".join(f"<p class='rv-note'>{escape(note)}</p>" for note in facts["notes"])
        # 运行页上方已经写了案件和结论
        head = "" if embedded else f"<div class='meta'><span>{'</span><span>'.join(meta)}</span></div>"
        return f"<div class='card rv-top'>{head}{body}{scenario}{notes}</div>"

    def _facts_first(self) -> str:
        problems = self.problems()
        rows = "".join(f"<li>{text} {f'<a href=#{ref}>看这一步</a>' if ref else ''}</li>" for text, ref in problems[:6])
        if len(problems) > 6:
            rows += f"<li class='muted'>还有 {len(problems) - 6} 处，在下面的步骤里标出来了。</li>"
        if problems:
            body = f"<h2>哪里有问题</h2><ul class='rv-seen'>{rows}</ul>"
        elif self.job.get("comparing"):
            body = "<h2>正在和数据库对照</h2>"
        else:
            checked = "漏查、" if self.facts["database_available"] else ""
            body = f"<h2>没有发现{checked}报错或重复查询</h2>"
        ask = "想知道为什么会这样、该改哪里？" if problems else "觉得结论不对？"
        return (body + f"<div class='rv-ask'><span>{ask}可以让模型沿着步骤梳理一遍，一般一两分钟。</span>"
                + self._button(f"让 {escape(self.model_name)} 梳理", "btn" if problems else "btn ghost") + "</div>")

    def _refs(self, refs: list[str]) -> str:
        names = [f"<a class='rv-ref' href='#{ref}'>{escape(self._step_name(ref))}</a>"
                 for ref in dict.fromkeys(refs) if ref in self.steps]
        return "　".join(names)

    def fixes(self) -> str:
        rows = []
        for item in self.review.get("fixes") or []:
            where = self._refs(item["refs"])
            rows.append(f"<li><b>{WHERE_ZH[item['where']]}</b><p>{self.text(item['change'])}</p>"
                        f"<p class='sub'>为什么：{self.text(item['why'])}{'　' + where if where else ''}</p>"
                        f"<p class='sub'>改完看什么：{self.text(item['verify'])}</p></li>")
        content = f"<ol class='rv-fix'>{''.join(rows)}</ol>" if rows else "<p class='muted'>这次没有需要改的。</p>"
        return f"<aside class='card rv-side' id='rv-fix'><h2>怎么改</h2>{content}</aside>"

    def aspects(self) -> str:
        labels = {"ok": ("ok", "没问题"), "problem": ("bad", "有问题"), "unknown": ("unknown", "看不出来")}
        items = {item["aspect"]: item for item in self.review["aspects"]}
        rows = "".join(
            f"<tr><td>{title}</td><td><span class='rv-state {labels[items[key]['status']][0]}'>"
            f"{labels[items[key]['status']][1]}</span></td><td>{self.text(items[key]['answer'])} "
            f"{self._refs(items[key]['refs'])}</td></tr>"
            for key, title in ASPECT_ZH.items() if key in items)
        return f"<div class='card'><h2>逐项检查</h2><table class='rv-table'><tbody>{rows}</tbody></table></div>"

    def peers(self) -> str:
        if not self.facts["peers"]:
            return ""
        rows, previous = [], None
        for item in self.facts["peers"]:
            outcome = {True: "对", False: "错", None: "未知"}[item["correct"]]
            extra = "".join(self.record(ref) for ref in item["extra"]) or "没有"
            if item["extra"] and item["extra"] == previous:
                extra = "和上一行相同"
            previous = item["extra"]
            link = review_href("eval:" + item["name"])
            rows.append(f"<tr><td><a href='{escape(link)}'>{escape(item['recorded_at'][:10] or item['name'])}</a></td>"
                        f"<td style='white-space:nowrap'>{_verdict(item['verdict'])}（{outcome}）</td><td>{extra}</td></tr>")
        return ("<div class='card'><h2>同一个案件，其他几次怎么查的</h2><table class='rv-table'><thead><tr><th>时间</th>"
                f"<th>结论</th><th>它查到、这次没查到的</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>")

    def render(self, embedded: bool = False) -> str:
        reviewed = {item["step"]: item for item in self.review.get("steps") or []}
        top = self.top(embedded)
        steps = "".join(self.reviewed_step(step, reviewed[ref]) if ref in reviewed else self.plain_step(step)
                        for ref, step in self.steps.items()) or "<p class='muted'>没有留下可以梳理的步骤。</p>"
        timeline = f"<div class='card'><h2>一步一步看</h2><ol class='rv-steps'>{steps}</ol></div>"
        body = top + self.advice_html
        if self.review:
            uncertain = "".join(f"<li>{self.text(item)}</li>" for item in self.review["uncertain"])
            body += (f"<div class='rv-grid'><div>{timeline}</div>{self.fixes()}</div>{self.aspects()}{self.peers()}"
                     + (f"<div class='card'><h2>现在还判断不了的</h2><ul class='rv-list'>{uncertain}</ul></div>"
                        if uncertain else "")
                     + self._button("重新梳理", "btn ghost"))
        else:
            body += timeline + self.peers()
        script = (_JS.replace("__SOURCE__", json.dumps(self.source).replace("<", "\\u003c"))
                  .replace("__RUNNING__", "true" if self.job.get("status") == "running" else "false")
                  .replace("__COMPARING__", "true" if self.job.get("comparing") else "false"))
        return f"<style>{_CSS}</style><div class='rv'>{body}</div><script>{script}</script>"


def render_review(payload: dict[str, Any], advice_html: str = "") -> str:
    return pages.shell("调查梳理", "eval", "<p style='margin:0 0 12px'><a href='/workbench/eval'>← 返回评测</a></p>"
                       + _Page(payload, advice_html).render(), sub="哪一步走偏了，漏了什么，该改哪里")


def render_run_review(payload: dict[str, Any], advice_html: str = "") -> str:
    """运行页“调查梳理”标签页的内容。"""

    return _Page(payload, advice_html).render(embedded=True)
