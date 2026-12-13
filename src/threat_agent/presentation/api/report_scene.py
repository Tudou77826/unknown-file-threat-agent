"""Report-export scene: choose an alert, compare jobs and inspect source records."""
from __future__ import annotations

import json


def render(detail: dict) -> str:
    data = json.dumps(detail, ensure_ascii=False).replace("<", "\\u003c")
    return _BODY.replace("__SCENE__", data)


_BODY = r"""
<style>
.rs [hidden]{display:none!important}
.rs .row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.rs .between{justify-content:space-between}
.rs .navline{margin-bottom:16px;gap:18px;border-bottom:1px solid var(--line)}
.rs .navline a{color:var(--muted);font-size:13px;padding:9px 1px 11px;text-decoration:none}
.rs .navline a[aria-current]{border-bottom:2px solid var(--accent);color:var(--accent);font-weight:700}
.rs .navline .back{margin-right:12px;white-space:nowrap}
.rs .navline small{margin-left:auto;color:var(--muted)}
.rs .split{display:grid;grid-template-columns:minmax(245px,28%) minmax(0,1fr);gap:16px;align-items:start}
.rs .card{min-width:0;margin:0;padding:16px}
.rs .picker{padding:0;overflow:hidden}
.rs .picker .filters{padding:12px;border-bottom:1px solid var(--line)}
.rs .filters input,.rs .filters select{font-size:12.5px;padding:7px 9px}
.rs .filters input{min-width:0;flex:1 1 140px;max-width:360px}
.rs .filters select{width:auto}
.rs .picker .filters select{width:100%}
.rs .items{max-height:clamp(300px,calc(100vh - 280px),820px);overflow:auto}
.rs .item{display:block;color:var(--ink);text-decoration:none;padding:11px 13px;border-bottom:1px solid #eef1f4;border-left:3px solid transparent}
.rs .item:hover{background:#f5faf9}
.rs .item[aria-current]{background:#e9f7f4;border-left-color:var(--accent)}
.rs .item b{font-size:13px}
.rs .item small{display:block;margin-top:5px;color:var(--muted);font:11.5px/1.5 Consolas,monospace}
.rs .item .index{color:var(--muted);font:12px Consolas,monospace}
.rs .item[aria-current] .index{color:var(--accent)}
.rs .item .pill{font-size:10.5px;padding:2px 7px}
.rs .pane{display:grid;gap:14px;min-width:0}
.rs .headline{font-size:17px;font-weight:700}
.rs .path,.rs code{overflow-wrap:anywhere;white-space:normal;font:12px/1.65 Consolas,monospace}
.rs .facts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));border:1px solid var(--line);border-radius:9px;background:#f8fbfb;margin:14px 0;overflow:hidden}
.rs .facts div{padding:10px 13px;min-width:0}
.rs .facts div+div{border-left:1px solid var(--line)}
.rs .facts small{display:block;color:var(--muted);margin-bottom:4px}
.rs .facts b{font-size:13px;overflow-wrap:anywhere}
.rs .meta{display:grid;grid-template-columns:68px minmax(0,1fr);gap:5px 9px;align-items:baseline;font-size:12px}
.rs .meta span{color:var(--muted)}
.rs summary{font-size:12px;cursor:pointer;color:var(--accent);font-weight:600}
.rs pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:330px;overflow:auto;background:#f6f8fa;padding:12px;border-radius:6px;font:12px/1.6 Consolas,monospace}
.rs .scroll{overflow:auto;max-height:65vh;margin-top:10px}
.rs table{font-size:12.5px}
.rs th{position:sticky;top:0;z-index:1;background:#f5f8fa}
.rs td,.rs th{padding:9px 8px}
.rs td:first-child,.rs td:nth-child(2),.rs .nowrap{white-space:nowrap}
.rs td:last-child{text-align:right}
.rs td.raw{white-space:normal;text-align:left;max-width:0}
.rs td.raw pre{text-align:left;margin:0}
.rs .side{color:var(--muted);font-size:12px}
.rs .action{border:0;background:none;color:var(--accent);font:inherit;font-size:12px;font-weight:600;cursor:pointer;padding:3px;white-space:nowrap}
.rs .action:hover{text-decoration:underline}
.rs .footline{margin-top:12px;font-size:12px}
.rs .notice{font-size:12px;color:var(--muted);padding:16px}
.rs a.btn{text-decoration:none}
@media(max-width:960px){
  .rs .split{grid-template-columns:minmax(0,1fr)}.rs .items{max-height:185px}
  .rs .picker .filters select{width:auto}.rs .navline{gap:12px}.rs .navline small{display:none}
  .rs .picker .filters{padding:8px}.rs .item{padding:8px 10px}
}
@media(max-width:580px){
  .main .content{padding:12px}.main .topbar{padding:12px 18px}.main .topbar .sub{display:none}
  .rs .navline .back{width:100%;padding-bottom:0}.rs .facts div{padding:8px}
  .rs .card:not(.picker){padding:12px}.rs .navline{gap:9px}.rs .navline a{font-size:12px}
  .rs .facts{grid-template-columns:1fr 1fr}.rs .facts div:last-child{grid-column:1/-1;border-left:0;border-top:1px solid var(--line)}
  .rs .headline{font-size:15px}.rs .scroll{max-height:55vh}
}
</style>
<section class="rs">
  <div class="row navline">
    <a href="/workbench/events" class="back">← 场景数据集</a>
    <a href="#alerts" id="rs-alerts"></a><a href="#jobs" id="rs-jobs"></a>
    <a href="#data" id="rs-data"></a><small id="rs-date"></small>
  </div>
  <div id="rs-split" class="split">
    <aside id="rs-picker" class="card picker">
      <div class="row filters">
        <select id="rs-rule" aria-label="筛选告警类型"><option value="">全部告警</option></select>
        <input id="rs-find" type="search" placeholder="搜索任务、文件、PID" aria-label="搜索告警">
      </div>
      <div id="rs-list" class="items"></div>
    </aside>
    <div class="pane">
      <div class="card" id="rs-focus"></div>
      <div id="rs-activity" class="card">
        <div class="row between">
          <b id="rs-heading">活动明细</b>
          <div class="row filters">
            <select id="rs-type" aria-label="活动类型"><option value="">全部类型</option></select>
            <input id="rs-q" type="search" placeholder="搜索原始记录" aria-label="搜索原始记录">
          </div>
        </div>
        <div id="rs-records"></div>
      </div>
    </div>
  </div>
  <section class="card" id="rs-tasks" hidden>
    <div class="row between filters">
      <b>任务计划与实际导出</b>
      <div class="row filters">
        <select id="rs-state" aria-label="筛选任务"><option value="">全部任务</option>
          <option value="yes">有告警</option><option value="no">未命中</option></select>
        <input id="rs-job-q" type="search" placeholder="搜索任务、部门、PID" aria-label="搜索任务">
      </div>
    </div>
    <div class="scroll" id="rs-job-list"></div>
  </section>
</section>
<script type="application/json" id="rs-json">__SCENE__</script>
<script>
(()=>{
const scene=JSON.parse($('rs-json').textContent), alerts=scene.alerts, jobs=scene.jobs;
const base='/api/events/'+encodeURIComponent(scene.event_id);
const byJob=new Map(jobs.map(j=>[j.job_id,j]));
const types={file:'文件写入',process:'进程快照',network:'网络连接',extension:'计划与访问'};
const rules=new Map(alerts.map(a=>[a.rule,a.label]));
const time=v=>String(v||'').slice(11,23);
const short=v=>String(v).slice(0,8);
const num=i=>String(i+1).padStart(2,'0');
const noRows=msg=>'<div class="notice">'+esc(msg)+'</div>';
const runLink=r=>'<a href="/workbench/runs/'+encodeURIComponent(r.run_id)+'">'+esc(shortId(r.run_id))+'</a>';
const actual=j=>[...new Set(j.actual)].join('、');
let selected=null, job=null, view='', page=1, serial=0, timer, launching=false;
$('rs-alerts').textContent='告警 '+alerts.length;
$('rs-jobs').textContent='导出任务 '+jobs.length;
$('rs-data').textContent='活动明细 '+scene.activity_count;
$('rs-date').textContent=(jobs[0]?.first_write||'').slice(0,10)+' · UTC';
for(const [k,v] of rules)$('rs-rule').add(new Option(v+' · '+alerts.filter(a=>a.rule===k).length,k));
for(const d of scene.data_domains)$('rs-type').add(new Option(types[d.type]||d.type,d.type));
function renderList(){
  const value=$('rs-find').value.trim().toLowerCase(), rule=$('rs-rule').value;
  $('rs-list').innerHTML=alerts.map((a,i)=>{
    const j=byJob.get(a.job_id);
    if(rule && rule!==a.rule || ![a.label,a.job_id,a.file_event,a.payload.File_path,a.payload.File_hash,j.pid,num(i)]
       .join(' ').toLowerCase().includes(value))return '';
    return '<a href="#alerts/'+encodeURIComponent(a.file_event)+'" class="item"'+(a===selected?' aria-current="true"':'')+'>'
      +'<div class="row between"><b><span class="index">'+num(i)+'</span>　'+esc(a.label)+'</b>'
      +(a.runs.length?pill(a.runs[0].status):'<span class="side">未调查</span>')+'</div>'
      +'<small>'+esc(time(a.written_at))+' · PID '+esc(j.pid)+' · '+esc(short(j.job_id))+'</small></a>';
  }).join('')||noRows(alerts.length?'没有匹配的告警':'本次采集没有告警');
}
function filterAlerts(){
  renderList();
  if($('rs-list').querySelector('[aria-current]'))return;
  const first=$('rs-list').querySelector('a');
  if(first){
    history.replaceState(null,'',first.hash);
    navigate();
  }else{
    selected=null;job=null;serial++;
    $('rs-focus').hidden=true;$('rs-activity').hidden=true;
    $('rs-alerts').href='#alerts';
  }
}
function renderFocus(){
  const a=selected,j=job,p=a?.payload;
  $('rs-focus').hidden=!j;
  if(!j)return;
  const title=a?'告警 '+num(alerts.indexOf(a))+' · '+esc(a.label):'任务 '+esc(short(j.job_id));
  $('rs-focus').innerHTML='<div class="row between"><div class="row"><span class="headline">'+title+'</span>'
    +(a?'<span class="pill warn">规则命中</span>':'<a href="#jobs">返回任务</a>')+'</div>'
    +(a?'<button class="btn" id="rs-launch"'+(launching?' disabled':'')+'>发起调查</button>':'')+'</div>'
    +'<div class="facts"><div><small>计划部门</small><b>'+esc(j.teams.join('、'))+'</b></div>'
    +'<div><small>实际部门</small><b>'+esc(actual(j))+'</b></div>'
    +'<div><small>文件写入</small><b>'+j.files+' 份 · '+j.distinct_bodies+' 种内容</b></div></div>'
    +'<div class="meta"><span>任务</span><code>'+esc(short(j.job_id))+' · PID '+j.pid+' · '+esc(time(j.first_write))+' UTC</code>'
    +(a?'<span>文件路径</span><code>'+esc(p.File_path)+'</code><span>SHA-256</span><code>'+esc(p.File_hash)+'</code>':'')+'</div>'
    +(a?'<details style="margin-top:10px"><summary>原始告警</summary><pre>'+esc(JSON.stringify(p,null,2))+'</pre></details>':'')
    +(a?.runs.length?'<div class="row footline"><b>调查记录</b>'+a.runs.map(r=>runLink(r)+pill(r.status)).join(' ')+'</div>':'');
  if(a)$('rs-launch').onclick=async()=>{
    if(launching)return;
    launching=true;
    $('rs-launch').disabled=true;
    $('rs-launch').textContent='正在发起…';
    const r=await safeFetch(base+'/alerts/'+encodeURIComponent(a.file_event)+'/investigate',{method:'POST'});
    if(r.ok&&r.data?.run_id){location.href='/workbench/runs/'+encodeURIComponent(r.data.run_id);return}
    launching=false;renderFocus();toast('发起失败　'+esc(r.error||'未返回运行编号'),'bad');
  };
}
function renderJobs(){
  const state=$('rs-state').value, q=$('rs-job-q').value.trim().toLowerCase();
  const rows=jobs.map(j=>{
    const hit=alerts.find(a=>a.job_id===j.job_id);
    if(state && (state==='yes')!==Boolean(hit))return '';
    if(![j.job_id,j.pid,...j.teams,...j.actual].join(' ').toLowerCase().includes(q))return '';
    return '<tr><td class="mono">'+esc(short(j.job_id))+'</td><td class="mono">'+esc(time(j.first_write))+'</td><td>'+j.pid+'</td>'
      +'<td>'+esc(j.teams.join('、'))+'</td><td>'+esc(actual(j))+'</td><td>'+j.files+' / '+j.distinct_bodies+'</td>'
      +'<td>'+(hit?'<a href="#alerts/'+encodeURIComponent(hit.file_event)+'">'+esc(hit.label)+'</a>':'<span class="muted">未命中</span>')+'</td>'
      +'<td><a class="nowrap" href="#data/'+encodeURIComponent(j.job_id)+'">查看活动</a></td></tr>';
  }).join('');
  $('rs-job-list').innerHTML=rows?'<table><thead><tr><th>任务</th><th>首写时间 UTC</th><th>PID</th><th>计划部门</th>'
    +'<th>实际部门</th><th>文件 / 不同内容</th><th>告警</th><th></th></tr></thead><tbody>'+rows+'</tbody></table>':noRows('没有匹配的任务');
}
function describe(r){
  const d=r.data;
  switch(r.event_type){
    case 'process_snapshot':return ['进程快照','PID '+d.pid+' · '+(d.role==='report-worker'?'报表导出进程':'订单服务')+' · '+d.executable];
    case 'network_connection':return ['网络连接','TCP　127.0.0.1:'+d.client_port+' → 127.0.0.1:'+d.server_port];
    case 'job_plan':return ['任务计划','计划导出 '+d.planned_files+' 份 · '+d.expected_teams.join('、')];
    case 'http_access':return ['服务访问','GET '+d.path+' · HTTP '+d.status+' · '+d.rows+' 行'];
    case 'file_event':return ['文件写入',d.path+' · '+d.bytes+' B'];
    default:return [r.event_type,r.event_id];
  }
}
async function loadRecords(){
  const request=++serial, box=$('rs-records');
  const params=new URLSearchParams({page,page_size:25,activity_type:$('rs-type').value,q:$('rs-q').value.trim()});
  if(job)params.set('job_id',job.job_id);
  $('rs-heading').textContent=job?'任务关联活动':'全部活动';
  box.innerHTML='<div class="skel"></div>';
  const {ok,data,error}=await safeFetch(base+'/activities?'+params);
  if(request!==serial)return;
  if(!ok){showError('rs-records',error,loadRecords);return}
  page=data.page;
  $('rs-heading').textContent+=' · '+data.total_filtered+' 条';
  if(!data.records.length){box.innerHTML=noRows('没有匹配的活动');return}
  box.innerHTML='<div class="scroll"><table><thead><tr><th>时间 UTC</th><th>类型</th><th>活动内容</th><th></th></tr></thead><tbody>'
    +data.records.map(({raw},i)=>{
      const [kind,text]=describe(raw);
      return '<tr><td class="mono">'+esc(time(raw.observed_at))+'</td><td>'+esc(kind)+'</td><td class="path">'+esc(text)+'</td>'
        +'<td><button class="action" aria-expanded="false" data-record="'+i+'">原文</button></td></tr>'
        +'<tr hidden><td class="raw" colspan="4"><pre>'+esc(JSON.stringify(raw,null,2))+'</pre></td></tr>';
    }).join('')+'</tbody></table></div>'
    +(data.total_pages>1?'<div class="row footline"><button class="btn ghost small" id="rs-prev" '+(page===1?'disabled':'')+'>上一页</button>'
      +'<span>'+page+' / '+data.total_pages+'</span><button class="btn ghost small" id="rs-next" '+(page===data.total_pages?'disabled':'')+'>下一页</button></div>':'');
  for(const b of box.querySelectorAll('[data-record]'))b.onclick=()=>{
    const detail=b.closest('tr').nextElementSibling;
    detail.hidden=!detail.hidden;b.setAttribute('aria-expanded',String(!detail.hidden));b.textContent=detail.hidden?'原文':'收起';
  };
  if($('rs-prev'))$('rs-prev').onclick=()=>{page--;loadRecords()};
  if($('rs-next'))$('rs-next').onclick=()=>{page++;loadRecords()};
}
function navigate(){
  clearTimeout(timer);serial++;
  const [tab,id]=location.hash.slice(1).split('/');
  view=['alerts','jobs','data'].includes(tab)?tab:(alerts.length?'alerts':'data');
  for(const t of ['alerts','jobs','data'])$('rs-'+t).toggleAttribute('aria-current',t===view);
  $('rs-split').hidden=view==='jobs';$('rs-tasks').hidden=view!=='jobs';
  if(view==='jobs'){renderJobs();return}
  $('rs-picker').hidden=view!=='alerts';
  $('rs-split').style.gridTemplateColumns=view==='alerts'?'':'minmax(0,1fr)';
  selected=view==='alerts'?(id?alerts.find(a=>a.file_event===id):alerts[0]):null;
  job=byJob.get(view==='alerts'?selected?.job_id:id);
  $('rs-activity').hidden=view==='alerts'&&!selected;
  if(view==='alerts'){
    $('rs-alerts').href=selected?'#alerts/'+encodeURIComponent(selected.file_event):'#alerts';
    renderList();
    if(!selected){
      $('rs-focus').hidden=false;$('rs-focus').innerHTML=noRows(id?'未找到该告警，请重新选择。':'可切换到导出任务或活动明细查看数据。');
      return;
    }
    if(selected&&!$('rs-list').querySelector('[aria-current]')){
      $('rs-find').value='';$('rs-rule').value='';renderList();
    }
    const current=$('rs-list').querySelector('[aria-current]');
    if(current)current.scrollIntoView({block:'nearest'});
  }
  renderFocus();
  $('rs-q').value='';$('rs-type').value='';page=1;loadRecords();
}
$('rs-find').oninput=filterAlerts;$('rs-rule').onchange=filterAlerts;
$('rs-job-q').oninput=renderJobs;$('rs-state').onchange=renderJobs;
$('rs-type').onchange=()=>{page=1;loadRecords()};
$('rs-q').oninput=()=>{clearTimeout(timer);page=1;timer=setTimeout(loadRecords,200)};
window.addEventListener('hashchange',navigate);
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
navigate();
})();
</script>"""
