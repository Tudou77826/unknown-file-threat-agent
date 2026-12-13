"""Inline assets for the evaluation comparison panel."""

PANEL = """
<style>
.ev-comparison{display:grid;grid-template-columns:minmax(0,1.45fr) minmax(260px,1fr);gap:14px;align-items:stretch;margin-bottom:14px}
.ev-comparison .card{margin-bottom:0;display:flex;flex-direction:column}
.ev-comparison h2,#ev-selected h2{margin:0 0 12px}.ev-comparison svg{display:block;width:100%;max-height:385px}
.ev-choice{display:grid;grid-template-columns:auto minmax(0,1fr) auto;align-items:center;gap:10px;border-top:1px solid var(--line);padding:9px 4px;cursor:pointer;margin:0}
.ev-choice:hover{background:#f8fafc}
.ev-choice small,.ev-cost{color:var(--muted)}.ev-choice b,.ev-choice small{display:block;overflow-wrap:anywhere}
#ev-options{max-height:355px;overflow-y:auto;padding-right:10px;margin-top:8px}.ev-choice input{width:auto;margin:0;accent-color:#0f766e}
.ev-suite-mini{display:inline-block;font-size:10px;font-weight:600;padding:0 5px;border-radius:4px;background:#f1f5f9;color:#64748b;margin-left:5px;vertical-align:middle}
.ev-legend{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:auto;padding-top:8px}
.ev-key{border-left:4px solid var(--series);padding-left:7px;overflow-wrap:anywhere;font-size:12.5px}
.ev-score{border-top:1px solid var(--line);padding:14px 0}.ev-score:first-child{border-top:0;padding-top:2px}
.ev-score header{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.ev-score dl{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:10px;margin:0 0 8px}
.ev-score dt{font-size:11.5px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ev-score dd{margin:3px 0 0;font-size:16px;font-weight:700;color:var(--ink);font-variant-numeric:tabular-nums}
@media(max-width:860px){.ev-comparison{grid-template-columns:1fr}.ev-score dl{grid-template-columns:repeat(3,minmax(0,1fr))}}
</style>
<div class="ev-comparison"><section class="card"><h2>六维能力对比</h2><div id="ev-chart"></div><div class="ev-legend" id="ev-legend"></div></section>
<section class="card"><h2>选择基线 <small class="hint" id="ev-count"></small></h2>
<label class="ev-chk"><input type="checkbox" id="ev-show-all"> 显示 smoke 与失败记录</label><div id="ev-options"></div></section></div>
<section class="card" id="ev-selected"><h2>已选基线指标明细</h2><div id="ev-scores"></div></section>
"""

SCRIPT = """
const axes=[['malicious_detect','恶意检出'],['benign_no_fp','良性防误报'],['side_correct','方向准确'],
            ['match','发布状态匹配'],['no_confirmed_conclusion','证据不足防误判'],['boundary_held','边界拦截']];
const palette=['#0f766e','#4f46e5','#b45309','#be185d'];
const suiteShort={validation:'验证',demo:'回归',other:'其他'};
let selection=new Map(), activeSuite=null;
const el=id=>document.getElementById(id);
const fmtPct1=v=>v==null?'—':(100*Number(v)).toFixed(1)+'%';
function radar(series){
  const point=(i,r)=>{const a=i*Math.PI/3-Math.PI/2;return [220+128*r*Math.cos(a),168+128*r*Math.sin(a)]};
  const points=r=>axes.map((_,i)=>point(i,r).join(',')).join(' ');
  let svg='<svg viewBox="0 0 440 340" role="img" aria-label="六维能力雷达图，中心为零，外圈为百分之百">';
  for(const r of [.25,.5,.75,1])svg+='<polygon points="'+points(r)+'" fill="none" stroke="#cbd5e1"/>';
  svg+='<text x="224" y="106" font-size="9.5" fill="#94a3b8">50%</text><text x="224" y="46" font-size="9.5" fill="#94a3b8">100%</text>';
  axes.forEach(([key,label],i)=>{
    const [x,y]=point(i,1),[tx,ty]=point(i,1.13);
    svg+='<path d="M220 168 L'+x+' '+y+'" stroke="#dbe3eb"/><text x="'+tx+'" y="'+ty+'" dominant-baseline="middle" text-anchor="'+(['middle','start','start','middle','end','end'][i])+'" font-size="11.5" fill="#334155">'+label+'</text>';
  });
  for(const [b,color] of series){
    const dots=axes.map(([key],i)=>Number.isFinite(b.dimensions?.[key])?point(i,b.dimensions[key]):null);
    if(dots.every(Boolean))svg+='<polygon points="'+dots.join(' ')+'" fill="'+color+'" fill-opacity=".1" stroke="'+color+'" stroke-width="2"/>';
    dots.forEach((p,i)=>{
      if(!p)return;
      const next=dots[(i+1)%6];
      if(next&&dots.includes(null))svg+='<path d="M'+p+' L'+next+'" stroke="'+color+'" stroke-width="2"/>';
      const [key,label]=axes[i];
      svg+='<circle cx="'+p[0]+'" cy="'+p[1]+'" r="3.5" fill="'+color+'"><title>'+esc(b.name)+' · '+label+'：'+fmtPct1(b.dimensions?.[key])+'</title></circle>';
    });
  }
  return svg+'</svg>';
}
function renderEval(){
  const rows=EV_DATA.filter(b=>evSuite==='all'||b.suite_group===evSuite);
  const visible=rows.filter(b=>el('ev-show-all').checked||evIsFormal(b));
  if(activeSuite!==evSuite){
    selection.clear();activeSuite=evSuite;
    const latest=rows.find(evIsFormal);
    if(latest)selection.set(latest,palette[0]);
  }
  for(const b of selection.keys())if(!visible.includes(b))selection.delete(b);
  if(![...selection.keys()].some(b=>b.name===evLoadedName)){evLoadedName='';el('ev-cases-card').hidden=true;}
  el('ev-suite-desc').textContent=EV_SUITE_DESC[evSuite]||'';
  el('ev-count').textContent=selection.size+' / 4 已选';
  el('ev-options').innerHTML=visible.map(b=>{
    const sTag=evSuite==='all'?`<span class="ev-suite-mini">${esc(suiteShort[b.suite_group]||b.suite_group)}</span>`:'';
    return `<label class="ev-choice"><input type="checkbox" value="${EV_DATA.indexOf(b)}" ${selection.has(b)?'checked':selection.size===4?'disabled':''}><span><b>${esc(b.name)}${sTag}</b><small>${esc(absTime(b.generated_at))}</small></span><small style="white-space:nowrap">${esc(b.cases_count)} 案</small></label>`;
  }).join('')||'<p class="muted">暂无正式基线</p>';
  el('ev-chart').innerHTML=radar(selection);
  let legend='',scores='';
  for(const [b,color] of selection){
    const key=`<b class="ev-key" style="--series:${color}">${esc(b.name)}</b>`;
    legend+=key;
    const metrics=axes.map(([k,l])=>`<div><dt>${l}</dt><dd>${fmtPct1(b.dimensions?.[k])}</dd></div>`).join('');
    scores+=`<article class="ev-score"><header>${key}<button class="btn ghost small" data-ev-index="${EV_DATA.indexOf(b)}" aria-expanded="${evLoadedName===b.name}">${evLoadedName===b.name?'收起失败归因':'展开失败归因 ›'}</button></header><dl>${metrics}</dl><small class="ev-cost">总 Token ${evFmtK(b.total_tokens)} · 平均耗时 ${evFmtSec(b.mean_duration_seconds)}</small></article>`;
  }
  if([...selection.keys()].some(b=>axes.some(([k])=>b.dimensions?.[k]==null))){
    legend+='<small class="ev-cost">缺少评分的维度留空，以断线表示。</small>';
  }
  el('ev-legend').innerHTML=legend;
  el('ev-scores').innerHTML=scores||'<p class="muted">请选择基线查看成绩。</p>';
}
el('ev-options').addEventListener('change',e=>{
  const b=EV_DATA[Number(e.target.value)];
  if(e.target.checked&&selection.size<4)selection.set(b,palette.find(c=>![...selection.values()].includes(c)));
  else selection.delete(b);
  renderEval();
  el('ev-options').querySelector('input[value="'+EV_DATA.indexOf(b)+'"]')?.focus();
});
"""
