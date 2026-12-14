"""Read-only alert drill-down. Keep provider data out of executable script."""
from html import escape
import json
from urllib.parse import quote


def render(detail: dict, sources: list[dict]) -> str:
    alert = detail["alert"]
    event = escape(detail["event_id"])
    key = escape(detail["alert_id"])
    options = "".join(
        f'<option value="{escape(row["activity_type"])}">{escape(row["activity_type"])} · {row["count"]} 条</option>'
        for row in sources
    )
    history = " · ".join(
        f'<a href="/workbench/runs/{quote(run["run_id"], safe="")}">{escape(run["run_id"])}'
        f' · {escape(run["status"])}</a>' for run in detail["runs"]
    )
    action = (escape(detail["blocked_reason"]) if detail["blocked_reason"] else
              '<button class="btn" id="launch">发起调查</button>')
    return f"""
<div id="provider-alert" data-event="{event}" data-alert="{key}" class="card" style="padding:18px;overflow-wrap:anywhere">
  <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
    <a href="/workbench/events">← 场景数据集</a>{action}
  </div>
  <h2>{escape(detail["file_path"])}</h2>
  <p>{escape(detail["host"])} · {escape(detail["source_label"])} · {escape(detail["title"])}
      · {escape(detail["detected_at"] or "时间未知")}</p>
  <details><summary>告警字段</summary><pre style="white-space:pre-wrap">{escape(json.dumps(alert, ensure_ascii=False, indent=2))}</pre></details>
  <p>调查历史　{history or "尚未运行"}</p>
</div>
<section class="card" style="padding:18px;margin-top:14px">
  <h3>相关活动 · {sum(row["count"] for row in sources)} 条</h3>
  <form id="filter" style="display:flex;flex-wrap:wrap;gap:10px">
    <select id="domain" aria-label="活动类型" style="max-width:200px"><option value="">全部活动</option>{options}</select>
    <input id="query" aria-label="搜索活动" placeholder="搜索活动内容" style="max-width:300px">
    <button class="btn ghost">搜索</button>
  </form>
  <div id="errbox"></div>
  <div id="results" style="margin:14px 0;overflow-wrap:anywhere"></div>
  <button id="prev" class="btn small ghost" disabled>上一页</button> <span id="count"></span>
  <button id="next" class="btn small ghost" disabled>下一页</button>
</section>
""" + r"""
<script>
const byId=id=>document.getElementById(id);
const keys=byId('provider-alert').dataset;
const base='/api/events/'+encodeURIComponent(keys.event);
if(byId('launch'))byId('launch').onclick=async function(){
  this.disabled=true;
  const {ok,data,error}=await safeFetch(base+'/alerts/'+encodeURIComponent(keys.alert)+'/investigate',{method:'POST'});
  if(ok)location.href='/workbench/runs/'+encodeURIComponent(data.run_id);
  else{this.disabled=false;toast('发起失败：'+esc(error),'bad')}
};
let currentPage=1, pending=0;
async function activities(page){
  const request=++pending, args=new URLSearchParams({page,q:byId('query').value,activity_type:byId('domain').value});
  const {ok,data,error}=await safeFetch(base+'/activities?'+args);
  if(request!==pending)return;
  byId('errbox').replaceChildren();
  byId('results').replaceChildren();
  byId('count').textContent='';
  byId('prev').disabled=byId('next').disabled=true;
  if(!ok){showError('errbox',error,()=>activities(page));return}
  currentPage=data.page;
  for(const row of data.records){
    const item=document.createElement('details'), title=document.createElement('summary'), pre=document.createElement('pre');
    title.textContent=[row.observed_at,row.activity_type,row.operation,row.path||row.activity_id].filter(Boolean).join(' · ');
    pre.textContent=JSON.stringify(row,null,2);
    pre.style.whiteSpace='pre-wrap';
    item.style.padding='8px 0';
    item.append(title,pre);
    byId('results').appendChild(item);
  }
  if(!data.records.length)byId('results').textContent='没有匹配的活动';
  byId('count').textContent=data.total_filtered+' 条 · '+currentPage+' / '+Math.max(1,data.total_pages)+' 页';
  byId('prev').disabled=currentPage<=1;
  byId('next').disabled=currentPage>=data.total_pages;
}
byId('prev').onclick=()=>activities(currentPage-1);
byId('next').onclick=()=>activities(currentPage+1);
byId('filter').onsubmit=e=>{e.preventDefault();activities(1)};
byId('domain').onchange=()=>activities(1);
activities(1);
</script>"""
