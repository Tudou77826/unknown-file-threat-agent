"""Interactive entity graph backed by the workbench's local data layer."""


def render_entity_graph() -> str:
    return r"""
<style>
.entity-map{color:#193d38}
.entity-map .sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.map-heading{display:flex;justify-content:space-between;align-items:end;gap:20px;margin:0 0 18px;flex-wrap:wrap}
.map-eyebrow{font-size:10px;letter-spacing:.18em;color:#0f766e;font-weight:800}
.map-heading h2{font-size:23px;letter-spacing:-.03em;margin:3px 0 4px}.map-heading p{margin:0;color:#647d78;max-width:650px}
.map-summary{display:flex;background:#fff;border:1px solid #e0ebe8;border-radius:12px;box-shadow:0 4px 16px #163d3509}
.map-summary div{padding:8px 17px;min-width:86px}.map-summary div+div{border-left:1px solid #eaf0ee}
.map-summary strong{display:block;font-size:19px;line-height:1.2;color:#173b35;font-variant-numeric:tabular-nums}
.map-summary small{font-size:11px;color:#78908b}
.map-board{background:#fff;border:1px solid #e0eae7;border-radius:16px;box-shadow:0 12px 30px #123c340c;overflow:hidden}
.map-toolbar{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:12px 16px;flex-wrap:wrap}
.map-modes{display:flex;background:#eff5f3;border-radius:9px;padding:3px;gap:2px}
.map-modes button{border:0;border-radius:7px;padding:7px 13px;background:transparent;color:#68807b;font-weight:650;cursor:pointer}
.map-modes button[aria-pressed=true]{background:#fff;color:#0c7469;box-shadow:0 2px 6px #0f3b3014}
.map-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.map-actions input{width:190px;min-width:100px}
.map-actions select{width:auto;min-width:130px;max-width:170px;border:1px solid var(--line);border-radius:8px;background:#fff;color:#355b53;padding:8px}
.map-actions button{white-space:nowrap}.map-action[hidden]{display:none}
.map-content{display:grid;grid-template-columns:minmax(0,1fr);border-top:1px solid #e6efec}
.map-content.has-selection{grid-template-columns:minmax(0,1fr) 270px}
 .map-stage{position:relative;min-width:0;height:clamp(560px,calc(100vh - 250px),760px);overflow:hidden;
 background:radial-gradient(circle at 50% 42%,#fff 0,#f7fbfa 73%);touch-action:none}
.map-stage:before{content:"";position:absolute;inset:0;pointer-events:none;
 background-image:radial-gradient(#c8dbd6 1px,transparent 1px);background-size:24px 24px;opacity:.55}
#map-canvas{position:absolute;inset:0}
.map-controls{position:absolute;right:16px;bottom:15px;display:flex;gap:5px}
.map-controls button{width:34px;height:34px;border:1px solid #d7e6e2;border-radius:8px;background:#fff;
 color:#2b7168;cursor:pointer;font-size:17px;box-shadow:0 2px 8px #193e3610}
.map-controls button:hover{background:#eaf7f3}.map-legend{position:absolute;left:17px;bottom:19px;display:flex;gap:14px;flex-wrap:wrap;color:#658078;font-size:11px;pointer-events:none}
.map-legend i{display:inline-block;width:19px;border-top:2px solid #6da7a1;vertical-align:middle;margin-right:5px}
.map-legend i.candidate{border-top-color:#cf9c48;border-top-style:dashed}
.map-legend.is-overlay i{border-top-color:#168678}.map-legend.is-overlay i.candidate{border-top-color:#a7b8b4}
.map-info{padding:19px 18px;background:#fbfdfc;min-width:0;overflow-wrap:anywhere;border-left:1px solid #e6efec;max-height:760px;overflow:auto}.map-info[hidden]{display:none}
.map-info-label{color:#7a948d;font-size:10px;letter-spacing:.12em;font-weight:700}.map-info h3{font-size:16px;margin:4px 0 5px;color:#143d35}
.map-info p{font-size:12px;line-height:1.65;color:#68807b;margin:0 0 14px}
.map-info-list{list-style:none;padding:0;margin:0}.map-info-list li{display:flex;gap:8px;align-items:flex-start;padding:8px 0;border-top:1px solid #e9f0ed;font-size:12px;color:#3f5e57}
.map-history{margin-top:20px;border-top:1px solid #dce9e5;padding-top:14px}.map-history h4{font-size:13px;margin:0 0 10px;color:#274d45}.map-history ol{list-style:none;padding:0;margin:0}.map-history li{padding:8px 0;border-top:1px solid #edf3f1;font-size:12px;color:#3f5e57}.map-history time{display:block;color:#81968f;font-size:10px;margin-bottom:3px}
.case-run{margin:0 16px 14px;padding:15px 18px;border:1px solid #cfe7e0;background:#f5fbf9;border-radius:12px;color:#244b43}.case-run[hidden],.case-run [hidden]{display:none!important}.case-run-head{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.case-run-head strong{color:#123f37}.case-run-status{font-size:12px;color:#628078}.case-run p{font-size:13px;line-height:1.65;margin:10px 0}.case-run>details>summary{cursor:pointer;color:#167b6e;font-size:12px}.case-evidence{margin:10px 0 0;padding-left:20px;font-size:12px;line-height:1.65}.case-evidence li{padding:3px 0}.case-evidence details{margin:4px 0}.case-evidence pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:180px;overflow:auto;background:#fff;border:1px solid #e1ece8;padding:8px;font-size:10px}.case-evidence summary{cursor:pointer;color:#167b6e}
.map-dot{width:8px;height:8px;border-radius:50%;background:#4bbfa9;flex:0 0 8px;margin-top:6px}
.map-node-list{position:relative}.map-node-list summary{font-size:12px;font-weight:700;color:#426b62;cursor:pointer}
.map-node-list ul{position:absolute;z-index:5;right:0;top:100%;width:260px;list-style:none;padding:7px;margin:6px 0 0;
 max-height:280px;overflow:auto;background:#fff;border:1px solid #dcebe7;border-radius:10px;box-shadow:0 8px 24px #123c3522}
.map-node-list button{width:100%;display:flex;align-items:center;gap:8px;text-align:left;border:0;border-radius:7px;
 padding:7px;background:transparent;color:#355b53;font:inherit;font-size:12px;cursor:pointer;overflow-wrap:anywhere}
.map-node-list button:hover,.map-node-list button[aria-pressed=true]{background:#e7f5f1;color:#0b7167}
.map-node-list button .map-dot{margin:0}.map-node-list small{color:#829c95;margin-left:auto;white-space:nowrap}
.map-note{padding:12px 16px;color:#78908b;font-size:11.5px;border-top:1px solid #e8f0ed;display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
.map-empty{position:absolute;inset:0;display:grid;place-items:center;text-align:center;color:#6a8780;pointer-events:none}.map-empty[hidden]{display:none}
@media(max-width:1050px){.map-content.has-selection{grid-template-columns:1fr}.map-info{border-top:1px solid #e6efec}.map-stage{height:510px}
 .map-node-list ul{left:0;right:auto;max-width:calc(100vw - 32px)}}
@media(max-width:650px){.map-heading h2{font-size:20px}.map-summary{width:100%}.map-summary div{flex:1}.map-stage{height:420px}
 .map-toolbar{align-items:stretch}.map-actions{width:100%}.map-actions input{flex:1}.map-legend{bottom:55px}}
</style>
<div class="entity-map">
 <div class="map-heading"><div><div class="map-eyebrow">SECURITY DATA / ENTITY MAP</div>
   <h2>安全数据实体图谱</h2></div>
   <div class="map-summary" aria-label="当前展示范围"><div><strong id="map-type-count">—</strong><small>已有数据类型</small></div>
     <div><strong id="map-entity-count">—</strong><small>来源实体</small></div><div><strong id="map-relation-count">—</strong><small>来源关系</small></div></div>
 </div>
 <section class="map-board" aria-label="安全实体关系图">
  <div class="map-toolbar"><div class="map-modes" role="group" aria-label="图谱视图">
    <button id="map-mode-entities" type="button" aria-pressed="true">资源全景</button>
    <button id="map-mode-types" type="button" aria-pressed="false">数据模型</button></div>
   <div class="map-actions"><label class="sr-only" for="map-source">数据范围</label><select id="map-source"><option value="all">全部数据</option></select>
    <label class="sr-only" for="map-view">关系视图</label><select id="map-view"><option value="core">承载关系</option><option value="network">网络关系</option><option value="all">全部实体</option></select>
    <label class="sr-only" for="map-search">筛选实体</label><input id="map-search" type="search" placeholder="筛选实体或来源">
    <details class="map-node-list"><summary id="map-node-summary">节点列表</summary><ul id="map-node-list"></ul></details>
    <button id="map-unknown" class="btn ghost small map-action" type="button" hidden>查看未知文件</button>
    <button id="case-start" class="btn primary small map-action" type="button" hidden>开始 AI 调查</button>
    <button id="case-latest" class="btn ghost small map-action" type="button" hidden>查看最近调查</button>
    <button id="map-clear-focus" class="btn ghost small map-action" type="button" hidden>显示全部实体</button>
    <button id="map-more" class="btn ghost small map-action" type="button" hidden>加载更多</button></div></div>
  <div id="map-error" role="alert"></div>
  <section id="case-run" class="case-run" hidden aria-live="polite"><div class="case-run-head"><strong>AI 调查</strong><span id="case-run-status" class="case-run-status"></span><a id="case-run-link" hidden>查看调查过程</a><button id="case-queried" class="btn ghost small" type="button" hidden>查看已查询关联</button><button id="case-overlay" class="btn ghost small" type="button" hidden>查看引用的证据</button><button id="case-counter" class="btn ghost small" type="button" hidden>查看反证关联</button><button id="case-clear-overlay" class="btn ghost small" type="button" hidden>返回场景</button></div><p id="case-run-summary"></p><details id="case-summary-detail" hidden><summary>查看完整研判摘要</summary><p id="case-summary-text"></p></details><details id="case-report-details" hidden><summary>查看依据与未确认事项</summary><ol id="case-evidence" class="case-evidence"></ol><ul id="case-limitations" class="case-evidence"></ul></details><details id="case-rules" hidden><summary>单点条件对照</summary><ul id="case-rule-list" class="case-evidence"></ul></details></section>
  <div class="map-content" id="map-content"><div class="map-stage">
   <div id="map-canvas" role="img" aria-label="实体关系图；也可以通过节点列表选择实体"></div>
   <div id="map-empty" class="map-empty" hidden>没有匹配的实体。<br>可以更换筛选条件。</div>
   <div id="map-legend" class="map-legend"><span id="map-legend-resolved"><i></i><span id="map-legend-primary">有活动支持</span></span><span><i class="candidate"></i><span id="map-legend-candidate">待核实关系</span></span></div>
   <div class="map-controls" aria-label="图谱缩放"><button id="map-zoom-out" type="button" title="缩小" aria-label="缩小图谱">−</button>
    <button id="map-zoom-in" type="button" title="放大" aria-label="放大图谱">+</button><button id="map-reset" type="button" title="重置视图" aria-label="重置图谱视图">⌂</button></div>
  </div><aside class="map-info" id="map-info" hidden><div aria-live="polite">
    <h3 id="map-info-title"></h3><p id="map-info-copy"></p>
    <ul class="map-info-list" id="map-info-list"></ul><section class="map-history" id="map-history" hidden><h4>关联活动</h4><ol id="map-history-list"></ol></section></div>
    <button class="btn ghost small map-action" id="map-show-entities" type="button" hidden>查看该类型的实体</button>
  </aside></div>
  <div class="map-note"><span id="map-scope" role="status">正在读取实体数据…</span></div>
 </section>
</div>
<script src="/assets/vendor/vis-network-10.1.5.min.js"></script>
<script>
(function(){
 const $=id=>document.getElementById(id);
 if(typeof vis==='undefined'||typeof vis.Network!=='function'){
  $('map-error').textContent='图谱组件加载失败，请检查本地组件文件是否完整。';
  $('map-scope').textContent='图谱无法显示。';return;
 }
 const types={
  resource_pool:{label:'资源池',color:'#237c72'},network_zone:{label:'网络区域',color:'#a78547'},subnet:{label:'网段',color:'#ad8154'},workload:{label:'工作负载',color:'#5287a1'},storage:{label:'存储',color:'#9a8061'},network_device:{label:'网络设备',color:'#728ea2'},network_element:{label:'网元',color:'#726eae'},
  host:{label:'主机',color:'#159a88'},process:{label:'进程',color:'#548ed8'},network_function:{label:'网络功能',color:'#7167b8'},ip_address:{label:'IP 地址',color:'#cb7469'},network_interface:{label:'网络接口',color:'#438b94'},security_control:{label:'安全控制',color:'#b87057'},
  file:{label:'文件',color:'#cb9636'},network_endpoint:{label:'网络端点',color:'#db806c'},
  user:{label:'账号',color:'#947ac7'},service:{label:'服务',color:'#45a1b2'},
  package:{label:'软件包',color:'#83aa58'},business_asset:{label:'业务资产',color:'#bb9078'}
 };
 const relationLabels={zone_contains_host:'包含主机',mounts:'挂载',pool_contains:'包含',contains_subnet:'包含网段',protects:'保护',hosts_workload:'承载',function_on_workload:'部署于',configured_dependency:'配置依赖',address_in_subnet:'属于网段',workload_process:'包含进程',runs_as:'运行身份',file_on_storage:'位于存储',service_endpoint:'服务端点',process_endpoint:'进程端点',has_interface:'拥有接口',interface_address:'绑定地址',host_firewall_profile:'防火墙配置',collector_account:'采集账号',simulated_by:'模拟运行',provides_service:'提供',served_by:'运行',configured_by:'使用配置',endpoint_uses_ip:'使用地址',invoked_with_script:'启动脚本',observed_communication:'通信观测',hosts:'承载',parent_of:'父子进程',executes:'执行',acts_on:'操作',connects_to:'连接',
  observed_connection:'连接观测',observed_peer:'通信观测',observed_executable:'程序文件',listens_on:'监听',
  uses_socket:'使用套接字',configured_to_execute:'配置执行',owns:'归属',authentication_observed_on:'认证记录涉及'};
 let entities=new Map(),relations=new Map(),nextCursor=null,mode='entities',selected=null,typeFilter=null,focusedEntity=null,loading=false,sourceInitialized=false;
 let visibleNodes=[],visibleEdges=[],network=null,searchTimer=null,graphAlerts=[],caseResult=null,showEvidence=false,showCounter=false,showQueried=false;const activityCache=new Map(),recordNodes=new Map();
 const typeOf=kind=>types[kind]||{label:kind||'其他',color:'#839994'};
 const tooltipText=value=>String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 function textNode(tag,cls,text){const item=document.createElement(tag);if(cls)item.className=cls;item.textContent=String(text);return item}
 function relationName(edge){return (edge.relation_names||[relationLabels[edge.relation_type]||edge.relation_type]).join(' / ')}
 function entityAttributes(node){
  const a=node.attributes||{},items=[],add=(label,value)=>{if(value!==undefined&&value!==null&&value!=='')items.push(label+'：'+String(value))};
  if(node.entity_type==='host'){add('操作系统',a.os);add('系统版本',a.os_version);add('逻辑处理器',a.logical_cpus)}
  if(node.entity_type==='process'){add('进程号',a.pid);add('程序路径',a.executable)}
  if(node.entity_type==='file'){add('路径',a.path);add('内容摘要',a.digest)}
  if(node.entity_type==='network_interface'){add('接口名称',a.name);add('接口编号',a.index)}
  if(node.entity_type==='ip_address')add('地址',a.address);
  if(node.entity_type==='security_control'){add('配置名称',a.name);if(a.enabled!==undefined&&a.enabled!==null)add('启用状态',Number(a.enabled)===1?'已启用':Number(a.enabled)===0?'已关闭':a.enabled)}
  if(node.entity_type==='user')add('账号',a.name);
  return items;
 }
 function listInfo(title,copy,items){
  $('map-info-title').textContent=title;$('map-info-copy').textContent=copy;const list=$('map-info-list');list.replaceChildren();
  for(const item of items){const li=textNode('li','',typeof item==='string'?item:item.text),dot=textNode('span','map-dot','');
   if(typeof item!=='string'&&item.color)dot.style.backgroundColor=item.color;li.prepend(dot);list.appendChild(li)}
 }
 function updateInfo(){
  const show=$('map-show-entities');show.hidden=true;
  $('map-history').hidden=true;
  const relationStatus=e=>$('map-source').value.startsWith('scenario:')?'关联记录':e.resolution_status==='resolved'?'有活动支持':'待核实';
  $('map-info').hidden=!selected;$('map-content').classList.toggle('has-selection',Boolean(selected));
  if(!selected)return;
  if(recordNodes.has(selected)){
   const record=recordNodes.get(selected),data=record.raw?.data||{};
   const statusLabels={approved:'已批准',rejected:'未批准',pending:'待审批'};
   const fields=[['任务',data.task_id],['账号',data.account],['目标',data.target],['程序',data.program],['来源',data.source],['状态',statusLabels[data.status]||data.status],['有效期开始',data.valid_from],['有效期结束',data.valid_until]];
   listInfo('维护任务 '+data.task_id,'报告引用的原始记录',fields.filter(([,value])=>value!=null&&value!=='').map(([name,value])=>name+'：'+value));
   return;
  }
  if(mode==='types'){
   const node=visibleNodes.find(n=>n.id===selected);if(!node)return;
   const adjacent=visibleEdges.filter(e=>e.source_entity_ref===selected||e.target_entity_ref===selected);
   const labels=adjacent.map(e=>{const other=e.source_entity_ref===selected?e.target_entity_ref:e.source_entity_ref;
    return typeOf(other).label+' · '+relationName(e)+' · '+e.count+' 条 · '+relationStatus(e)});
   listInfo(node.title,node.count+' 个来源实体；关系按当前已加载的数据统计。',labels.length?labels:['当前没有已记录的关系']);
   show.hidden=node.count===0;show.dataset.type=selected;
  }else{
   const node=entities.get(selected);if(!node)return;
   const adjacent=visibleEdges.filter(e=>e.source_entity_ref===selected||e.target_entity_ref===selected);
   const labels=adjacent.slice(0,12).map(e=>{const other=e.source_entity_ref===selected?e.target_entity_ref:e.source_entity_ref;
    return relationName(e)+' · '+(visibleNodes.find(n=>n.id===other)?.title||'未加载实体')+
     (e.count>1?' · '+e.count+' 条记录':'')+' · '+relationStatus(e)});
   if(adjacent.length>12)labels.push('其余 '+(adjacent.length-12)+' 条关系未在此列出');
   const attrs=entityAttributes(node);
   listInfo(visibleNodes.find(n=>n.id===selected)?.title||node.display_name,
    typeOf(node.entity_type).label+' · 来源：'+(node.source_system==='generated-core-scenario'?'演示案例':node.source_system),[...attrs,...(labels.length?labels:['当前没有已记录的关系'])]);
   void showHistory(selected);
  }
 }
 async function showHistory(id){
  const section=$('map-history'),list=$('map-history-list');section.hidden=false;list.replaceChildren(textNode('li','','正在读取活动…'));
  if(!activityCache.has(id)){
   const result=await safeFetch('/api/data/entity?'+new URLSearchParams({entity_ref:id}));
   if(!result.ok){if(selected===id)list.replaceChildren(textNode('li','','活动读取失败'));return}
   activityCache.set(id,result.data);
  }
  if(selected!==id||mode!=='entities')return;
  const data=activityCache.get(id),events=(data.activities||[]).filter(a=>a.extension_schema!=='core-scenario/topology-v1');
  list.replaceChildren();
  const names={process:'进程',file:'文件',network:'网络',service:'服务',authentication:'认证',extension:'应用记录'},
   operations={execute:'执行',create:'创建',write:'写入',connect:'连接',define:'定义',enable:'启用',start:'启动',login:'登录',observe:'观测'};
  for(const item of events.slice(-12)){
   const data=item.extension?.source_data||{},li=document.createElement('li'),time=textNode('time','',String(item.observed_at||'').replace('T',' ').replace('+00:00',' UTC'));
   const detail=item.path||data.remote_ip||(data.action||item.executable)||'';
   li.append(time,textNode('span','',(names[item.activity_type]||item.activity_type)+' · '+(operations[item.operation]||item.operation||item.extension?.source_event_type||'记录')+(detail?' · '+detail:'')));list.append(li);
  }
  if(!events.length)list.append(textNode('li','','暂无关联活动'));
  if(events.length>12||data.activities_next_cursor)list.append(textNode('li','','还有更多活动未显示'));
 }
 function highlight(){
  if(network){if(selected&&visibleNodes.some(n=>n.id===selected))network.selectNodes([selected],true);else network.unselectAll()}
  $('map-node-list').querySelectorAll('button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.id===selected)));
  updateInfo();
 }
 function choose(id){selected=selected===id?null:id;
  if(mode==='entities'&&!recordNodes.has(id)&&$('map-source').value.startsWith('scenario:')){focusedEntity=selected;render()}
  highlight();
  if(network&&selected&&!focusedEntity&&visibleNodes.some(n=>n.id===selected))network.focus(selected,{scale:Math.min(1.1,Math.max(.7,network.getScale())),animation:{duration:300}});
 }
 function updateNodeList(){
  const list=$('map-node-list');list.replaceChildren();$('map-node-summary').textContent='节点列表 · '+visibleNodes.length;
  for(const node of visibleNodes){const li=document.createElement('li'),button=document.createElement('button');
   button.type='button';button.dataset.id=node.id;button.setAttribute('aria-pressed',String(node.id===selected));
   button.setAttribute('aria-label',node.listLabel);const dot=textNode('span','map-dot','');dot.style.backgroundColor=node.color;
   button.append(dot,textNode('span','',node.title));
   if(mode==='types')button.appendChild(textNode('small','',node.count+' 个'));
   button.addEventListener('click',()=>{choose(node.id);list.closest('details').open=false});
   li.appendChild(button);list.appendChild(li)}
 }
 async function load(cursor){
  if(loading)return;loading=true;$('map-more').disabled=true;$('map-scope').textContent='正在读取实体数据…';
  const params=new URLSearchParams({limit:'200'});if(cursor)params.set('cursor',cursor);
  const reply=await safeFetch('/api/data/graph?'+params.toString());loading=false;$('map-more').disabled=false;
  if(!reply.ok){showError('map-error',reply.error,()=>load(cursor));$('map-scope').textContent='读取失败，可重试。';return}
  $('map-error').replaceChildren();for(const item of reply.data.entities||[])entities.set(item.entity_ref,item);
  for(const item of reply.data.relations||[])relations.set(item.relation_id,item);nextCursor=reply.data.next_cursor||null;
  $('map-more').hidden=!nextCursor;syncSources();render();
  if(nextCursor&&entities.size<1000)void load(nextCursor);
 }
 function syncSources(){
  const select=$('map-source'),scenarios=[...new Set([...entities.values()].filter(n=>n.source_system==='generated-core-scenario').map(n=>n.source_partition))].sort(),demoRuns=[...new Set([...entities.values()].filter(n=>n.source_system==='local-core-demo').map(n=>n.source_partition))].sort(),hasCapture=[...entities.values()].some(n=>n.source_system==='linux-lab-bundle'),
   hasServer=[...entities.values()].some(n=>n.source_system==='linux-server-snapshot');
  if(hasCapture&&![...select.options].some(o=>o.value==='capture')){
   const option=document.createElement('option');option.value='capture';option.textContent='靶场实采';select.appendChild(option)}
  if(hasServer&&![...select.options].some(o=>o.value==='server')){
   const option=document.createElement('option');option.value='server';option.textContent='服务器实采';select.appendChild(option)}
  for(const run of demoRuns)if(![...select.options].some(o=>o.value==='demo:'+run)){
   const option=document.createElement('option');option.value='demo:'+run;option.textContent='单机模拟环境 · '+run.slice(-12);select.appendChild(option)}
  for(const run of scenarios)if(![...select.options].some(o=>o.value==='scenario:'+run)){
   const option=document.createElement('option');option.value='scenario:'+run;option.textContent=run.includes('unknown-file-case-')?'未知文件案例 · '+run.slice(-2):'核心网演示配置 · '+run.slice(-8);select.appendChild(option)}
  if(!sourceInitialized&&(!nextCursor||entities.size>=1000)){const dated=demoRuns.filter(x=>/^local-core-demo:\d{8}T/.test(x));
   select.value=scenarios.length?'scenario:'+scenarios[scenarios.length-1]:demoRuns.length?'demo:'+(dated.length?dated[dated.length-1]:demoRuns[demoRuns.length-1]):hasServer?'server':hasCapture?'capture':'all';sourceInitialized=true}
 }
 $('map-source').addEventListener('change',()=>{sourceInitialized=true;selected=null;typeFilter=null;focusedEntity=null;render()});
 $('map-view').addEventListener('change',()=>{selected=null;typeFilter=null;focusedEntity=null;render()});
 $('map-more').addEventListener('click',()=>load(nextCursor));
 $('map-show-entities').addEventListener('click',()=>{typeFilter=$('map-show-entities').dataset.type;mode='entities';selected=null;focusedEntity=null;render()});
 $('map-clear-focus').addEventListener('click',()=>{typeFilter=null;selected=null;focusedEntity=null;render()});
 function unknownFile(){
  const source=$('map-source').value,found=[];
  for(const alert of graphAlerts)for(const node of entities.values()){
   if(source.startsWith('scenario:')&&node.source_partition!==source.slice(9))continue;
   if(node.entity_type!=='file'||node.source_partition!==alert.tenant_id||node.attributes?.path!==alert.file_path)continue;
   if(alert.file_hash?.digest&&node.attributes?.digest!==alert.file_hash.digest)continue;
   found.push(node);
  }
  return found.length===1?found[0]:null;
 }
 $('map-unknown').addEventListener('click',()=>{const node=unknownFile();if(!node)return;
  mode='entities';typeFilter=null;selected=null;focusedEntity=null;showEvidence=false;showCounter=false;showQueried=false;$('map-search').value='';$('map-view').value='all';choose(node.entity_ref)});
 let caseTimer=null;
 const verdictLabels={confirmed_malicious:'确认恶意',likely_malicious:'高度疑似恶意',suspicious:'可疑',insufficient_evidence:'证据不足',likely_benign:'倾向正常',benign:'正常'};
 function showCaseResult(value){
  const changed=caseResult?.run_id!==value.run_id||caseResult?.queried_activity_count!==value.queried_activity_count||Boolean(caseResult?.report)!==Boolean(value.report);caseResult=value;$('case-run').hidden=false;$('case-latest').hidden=false;const active=value.status==='queued'||value.status==='running';
  $('case-start').disabled=active;$('case-run-status').textContent=active?'调查进行中 · 已查询 '+value.queried_activity_count+' 条活动':value.status==='failed'?'调查失败 · '+(value.error_type||'未知错误'):value.status==='awaiting_approval'?'报告已生成 · 处置等待审批':value.status==='completed'?'调查已完成':value.status;
  $('case-run-link').hidden=false;$('case-run-link').href='/workbench/runs/'+encodeURIComponent(value.run_id);
  const report=value.report;$('case-run-summary').textContent=report?'研判结果：'+(report.publication_status==='fallback'?'报告未通过核对':(verdictLabels[report.verdict.level]||report.verdict.level)):active?'AI 正在查询案例数据。':'本次没有生成调查报告。';
  $('case-summary-detail').hidden=!report;$('case-summary-text').textContent=report?.executive_summary||'';
  $('case-report-details').hidden=!report;const limitations=$('case-limitations');limitations.replaceChildren();
  function appendQueries(container,refs){for(const ref of refs){const query=value.query_boundaries?.[ref];if(!query)continue;
   const details=document.createElement('details'),summary=textNode('summary','','查看查询范围与结果'),pre=textNode('pre','',JSON.stringify(query,null,2));details.append(summary,pre);container.append(details)}}
  for(const item of (report?.counter_evidence||[])){const li=textNode('li','','反证：'+item.text);
   for(const record of (value.counter_evidence_records||[]).filter(e=>e.references.some(ref=>item.supporting_refs.includes(ref)))){
    const details=document.createElement('details'),summary=textNode('summary','','查看反证原始记录'),pre=textNode('pre','',JSON.stringify(record.raw,null,2));details.append(summary,pre);li.append(details)}
   appendQueries(li,item.supporting_refs);limitations.append(li)}
  if(value.unmapped_counter_refs?.length)limitations.append(textNode('li','',value.unmapped_counter_refs.length+' 条反证引用未能映射为活动记录。'));
  for(const item of [...(report?.unresolved_questions||[]),...(report?.limitations||[])])limitations.append(textNode('li','',item));
  $('case-rules').hidden=!report||!value.single_conditions?.length;const rules=$('case-rule-list');rules.replaceChildren();
  for(const rule of value.single_conditions||[]){const li=textNode('li','',rule.condition+'：匹配 '+rule.matches.length+' 个对象');
   for(const match of rule.matches)li.append(textNode('div','',match.host+' · '+match.object+' · '+match.count+' 条'));rules.append(li)}
  const list=$('case-evidence');list.replaceChildren();
  for(const entry of (report?.key_evidence||[])){
   const li=textNode('li','',entry.text),matches=(value.evidence||[]).filter(e=>e.references.some(ref=>entry.supporting_refs.includes(ref)));
   for(const item of matches){const details=document.createElement('details'),summary=textNode('summary','','查看引用的原始记录'),pre=textNode('pre','',JSON.stringify(item.raw,null,2));details.append(summary,pre);li.append(details)}
   appendQueries(li,entry.supporting_refs);
   list.append(li);
  }
  if(value.unmapped_refs?.length)list.append(textNode('li','',value.unmapped_refs.length+' 条引用未能映射为活动记录，未在图中高亮。'));
  const unresolved=[...(value.evidence||[]),...(value.counter_evidence_records||[])].filter(e=>e.unresolved_entity_refs?.length);
  if(unresolved.length)list.append(textNode('li','',unresolved.length+' 条记录包含无法唯一映射的实体，这些实体未在图中高亮。'));
  $('case-overlay').hidden=!report||!(value.evidence||[]).length||showEvidence;
  $('case-counter').hidden=!report||!(value.counter_evidence_records||[]).length||showCounter;
  $('case-queried').hidden=!value.queried_activity_count||showQueried;
  $('case-clear-overlay').hidden=!showEvidence&&!showCounter&&!showQueried;
  if(changed&&(showQueried||showEvidence||showCounter)&&entities.size)render();
 }
 async function pollCase(id){
  clearTimeout(caseTimer);const reply=await safeFetch('/api/case-demo/run/'+encodeURIComponent(id));
  if(!reply.ok){$('case-run-status').textContent='读取调查状态失败：'+reply.error;$('case-start').disabled=false;return}
  showCaseResult(reply.data);
  if(['queued','running'].includes(reply.data.status))caseTimer=setTimeout(()=>pollCase(id),2500);
 }
 $('case-start').addEventListener('click',async()=>{
  $('case-start').disabled=true;$('case-run').hidden=false;$('case-run-status').textContent='正在启动调查…';$('case-run-summary').textContent='';$('case-summary-detail').hidden=true;$('case-summary-detail').open=false;$('case-evidence').replaceChildren();$('case-report-details').hidden=true;$('case-rules').hidden=true;$('case-run-link').hidden=true;caseResult=null;showEvidence=false;showCounter=false;showQueried=true;selected=null;focusedEntity=null;typeFilter=null;mode='entities';
  const reply=await safeFetch('/api/case-demo/investigate',{method:'POST'});
  if(!reply.ok){$('case-run-status').textContent='启动失败：'+reply.error;$('case-start').disabled=false;return}
  sessionStorage.setItem('case-demo-run',reply.data.run_id);void pollCase(reply.data.run_id);
 });
 $('case-latest').addEventListener('click',async()=>{const reply=await safeFetch('/api/case-demo');if(reply.ok&&reply.data.latest_run_id)void pollCase(reply.data.latest_run_id)});
 $('case-queried').addEventListener('click',()=>{if(!caseResult)return;showQueried=true;showEvidence=false;showCounter=false;mode='entities';selected=null;typeFilter=null;focusedEntity=null;$('map-search').value='';render();showCaseResult(caseResult)});
 $('case-overlay').addEventListener('click',()=>{if(!caseResult?.report)return;showEvidence=true;showCounter=false;showQueried=false;mode='entities';selected=null;typeFilter=null;focusedEntity=null;$('map-search').value='';render();showCaseResult(caseResult)});
 $('case-counter').addEventListener('click',()=>{if(!caseResult?.report)return;showCounter=true;showEvidence=false;showQueried=false;mode='entities';selected=null;typeFilter=null;focusedEntity=null;$('map-search').value='';render();showCaseResult(caseResult)});
 $('case-clear-overlay').addEventListener('click',()=>{showEvidence=false;showCounter=false;showQueried=false;selected=null;render();if(caseResult)showCaseResult(caseResult)});
 function setMode(next){mode=next;selected=null;typeFilter=null;focusedEntity=null;showEvidence=false;showCounter=false;showQueried=false;render();if(caseResult)showCaseResult(caseResult)}
 $('map-mode-types').addEventListener('click',()=>setMode('types'));$('map-mode-entities').addEventListener('click',()=>setMode('entities'));
 $('map-search').addEventListener('input',()=>{clearTimeout(searchTimer);searchTimer=setTimeout(()=>{selected=null;typeFilter=null;focusedEntity=null;render()},150)});
 function fit(){if(network&&visibleNodes.length)network.fit({animation:{duration:300}})}
 function zoom(factor){if(!network)return;network.moveTo({scale:Math.max(.08,Math.min(3,network.getScale()*factor)),animation:{duration:180}})}
 $('map-zoom-in').addEventListener('click',()=>zoom(1.2));$('map-zoom-out').addEventListener('click',()=>zoom(1/1.2));
 $('map-reset').addEventListener('click',fit);
 function friendlyName(node){
  const attr=node.attributes||{},kind=node.entity_type,raw=String(node.display_name||node.entity_ref);
  const basename=value=>String(value).replace(/\\/g,'/').split('/').filter(Boolean).pop()||String(value);
  if(node.source_system==='generated-core-scenario'&&attr.name)return attr.name;
  if(kind==='network_function'&&attr.name)return attr.name+'（模拟）';
  if(kind==='service'&&attr.simulation&&attr.name)return attr.name+'服务';
  if(kind==='ip_address'&&attr.address)return attr.address;
  if(['network_interface','security_control','user'].includes(kind)&&attr.name)return attr.name;
  if(kind==='process'&&(attr.process_name||attr.executable))return (attr.process_name||basename(attr.executable))+(attr.pid!=null?' · PID '+attr.pid:'');
  if(kind==='file'&&attr.path)return basename(attr.path);
  if(kind==='network_endpoint'&&raw.startsWith('endpoint:'))return raw.slice(9);
  return raw;
 }
 function groupRelations(edges,activityIds){
  const groups=new Map();for(const edge of edges){
   const networkLink=['connects_to','observed_connection'].includes(edge.relation_type);
   const key=JSON.stringify([edge.source_entity_ref,edge.target_entity_ref,networkLink?'network_link':edge.relation_type,edge.resolution_status]);
   const item=groups.get(key)||{...edge,count:0,relation_names:[],highlighted:false};
   item.highlighted ||= (edge.supporting_activity_refs||[]).some(ref=>activityIds.has(ref));
   const name=relationLabels[edge.relation_type]||edge.relation_type;
   if(!item.relation_names.includes(name))item.relation_names.push(name);
   item.count++;groups.set(key,item)}
  for(const item of groups.values())if(item.relation_names.includes('连接')&&item.relation_names.includes('连接观测'))
   item.display_label='连接 / 观测';
  return [...groups.values()];
 }
 function render(){
  $('map-mode-types').setAttribute('aria-pressed',String(mode==='types'));$('map-mode-entities').setAttribute('aria-pressed',String(mode==='entities'));
  const source=$('map-source').value,all=[...entities.values()].filter(n=>source==='all'||
   (source==='capture'&&n.source_system==='linux-lab-bundle')||(source==='server'&&n.source_system==='linux-server-snapshot')||
   (source.startsWith('demo:')&&n.source_system==='local-core-demo'&&n.source_partition===source.slice(5))||
   (source.startsWith('scenario:')&&n.source_system==='generated-core-scenario'&&n.source_partition===source.slice(9))),
   term=$('map-search').value.trim().toLocaleLowerCase();
  const matching=all.filter(n=>!term||[n.display_name,n.source_system,typeOf(n.entity_type).label,n.entity_type,
   ...Object.values(n.attributes||{})].join(' ').toLocaleLowerCase().includes(term));
  const scenario=source.startsWith('scenario:');$('map-view').hidden=mode!=='entities'||!(source.startsWith('demo:')||scenario);
  $('map-unknown').hidden=!unknownFile();
  $('map-view').querySelector('option[value=network]').hidden=!scenario;
  if(!scenario&&$('map-view').value==='network')$('map-view').value='core';
  $('map-legend-resolved').hidden=scenario;$('map-legend-candidate').textContent=scenario?'数据关联':'待核实关系';
  let nodes=matching;
  if(mode==='entities'&&source.startsWith('demo:')&&$('map-view').value==='core'&&!typeFilter)
   nodes=matching.filter(n=>['host','network_function','service','process'].includes(n.entity_type));
  const hierarchical=mode==='entities'&&scenario&&!typeFilter&&!focusedEntity&&!showEvidence&&!showCounter&&!showQueried&&!term&&$('map-view').value==='core'&&
   [...relations.values()].some(e=>e.relation_type==='zone_contains_host');
  if(mode==='entities'&&scenario&&!typeFilter&&$('map-view').value==='core')
   nodes=matching.filter(n=>(hierarchical?['network_zone','host','workload','network_function']:['resource_pool','host','workload','network_function']).includes(n.entity_type));
  if(mode==='entities'&&scenario&&!typeFilter&&$('map-view').value==='network')
   nodes=matching.filter(n=>['network_zone','subnet','security_control'].includes(n.entity_type));
  if(typeFilter){const seeds=new Set(matching.filter(n=>n.entity_type===typeFilter).map(n=>n.entity_ref)),neighbors=new Set(seeds);
   for(const edge of relations.values())if(seeds.has(edge.source_entity_ref)||seeds.has(edge.target_entity_ref)){
    neighbors.add(edge.source_entity_ref);neighbors.add(edge.target_entity_ref)}
   nodes=all.filter(n=>neighbors.has(n.entity_ref))}
  if(mode==='entities'&&scenario&&focusedEntity){const neighbors=new Set([focusedEntity]);
   for(const edge of relations.values())if(edge.source_entity_ref===focusedEntity||edge.target_entity_ref===focusedEntity){
    neighbors.add(edge.source_entity_ref);neighbors.add(edge.target_entity_ref)}
   nodes=all.filter(n=>neighbors.has(n.entity_ref))}
  const overlayRecords=showEvidence?(caseResult?.evidence||[]):showCounter?(caseResult?.counter_evidence_records||[]):[];
  const overlayRefs=(showEvidence||showCounter)&&caseResult?.report?overlayRecords.map(e=>e.activity_ref):showQueried?(caseResult?.queried_activity_refs||[]):[];
  const activityIds=new Set(overlayRefs),overlayNodes=new Set(overlayRecords.flatMap(e=>e.entity_refs));
  for(const edge of relations.values())if((edge.supporting_activity_refs||[]).some(ref=>activityIds.has(ref))){overlayNodes.add(edge.source_entity_ref);overlayNodes.add(edge.target_entity_ref)}
  const overlayActive=(showEvidence||showCounter||showQueried)&&overlayNodes.size>0;
  $('map-legend').classList.toggle('is-overlay',overlayActive);
  if(overlayActive)nodes=all.filter(n=>overlayNodes.has(n.entity_ref));
  const ids=new Set(nodes.map(n=>n.entity_ref));
  const edges=[...relations.values()].filter(r=>ids.has(r.source_entity_ref)&&ids.has(r.target_entity_ref)&&
   (!hierarchical||overlayActive||['zone_contains_host','hosts_workload','function_on_workload'].includes(r.relation_type)));
  if(overlayActive){$('map-legend-resolved').hidden=false;$('map-legend-primary').textContent=showCounter?'引用的反证':showEvidence?'引用的证据':'已查询活动';$('map-legend-candidate').textContent='背景关联'}
  else{$('map-legend-primary').textContent='有活动支持'}
  $('map-type-count').textContent=String(new Set(all.map(n=>n.entity_type)).size);$('map-entity-count').textContent=String(all.length);
  const scopeIds=new Set(all.map(n=>n.entity_ref));
  $('map-relation-count').textContent=String([...relations.values()].filter(r=>scopeIds.has(r.source_entity_ref)&&scopeIds.has(r.target_entity_ref)).length);
  $('map-clear-focus').hidden=!typeFilter&&!focusedEntity;
  $('map-clear-focus').textContent=focusedEntity?'返回概览':'显示全部实体';
  $('map-scope').textContent='当前已加载 '+all.length+' 个来源实体'+(nextCursor?'，还有更多数据可加载。':'。')+
   (typeFilter?' 当前聚焦：'+typeOf(typeFilter).label+'及其关联实体。':focusedEntity?' 已展开所选实体的直接关联。':'');
  if(mode==='types'){
   const kinds=scenario?[...new Set(nodes.map(n=>n.entity_type))]:[...new Set([...Object.keys(types),...nodes.map(n=>n.entity_type)])];
   visibleNodes=kinds.map(kind=>{const t=typeOf(kind),count=nodes.filter(n=>n.entity_type===kind).length;
    return {id:kind,kind,title:t.label,count,color:t.color,label:t.label+'\n'+(count?count+' 个实体':'暂无数据'),
     listLabel:t.label+'，'+count+' 个来源实体'}}).filter(n=>!term||n.count||n.title.toLocaleLowerCase().includes(term));
   const visibleKinds=new Set(visibleNodes.map(n=>n.id)),grouped=new Map();
   for(const edge of edges){const a=entities.get(edge.source_entity_ref)?.entity_type,b=entities.get(edge.target_entity_ref)?.entity_type;
    if(!visibleKinds.has(a)||!visibleKinds.has(b))continue;const key=JSON.stringify([a,b,edge.resolution_status]);
    const item=grouped.get(key)||{source_entity_ref:a,target_entity_ref:b,relation_names:[],resolution_status:edge.resolution_status,count:0};
    const name=relationLabels[edge.relation_type]||edge.relation_type;if(!item.relation_names.includes(name))item.relation_names.push(name);
    item.count++;grouped.set(key,item)}
   visibleEdges=[...grouped.values()];
  }else{
   visibleNodes=nodes.map(n=>{const t=typeOf(n.entity_type),name=friendlyName(n),attr=n.attributes||{};
    const displayName=n.entity_type==='workload'?name.replace(/\s*工作负载$/,''):name;
    let label=t.label+'\n'+(displayName.length>(n.entity_type==='host'?14:22)
     ?displayName.slice(0,(n.entity_type==='host'?13:21))+'…':displayName);
    if(n.entity_type==='security_control'&&name.endsWith('访问控制'))label=t.label+'\n'+name.replace('访问控制','\n访问控制');
    if(n.entity_type==='process'&&attr.pid!=null&&(attr.process_name||attr.executable)){
     const processName=String(attr.process_name||attr.executable).replace(/\\/g,'/').split('/').pop();
     label=t.label+'\n'+(processName.length>16?processName.slice(0,15)+'…':processName)+'\nPID '+attr.pid;
    }
    return {id:n.entity_ref,kind:n.entity_type,title:name,color:t.color,
     label,
     listLabel:t.label+' '+name+'，来源 '+n.source_system}});
   visibleEdges=groupRelations(edges,activityIds);
   recordNodes.clear();
   if(showCounter)for(const record of overlayRecords){
    const task=record.raw?.data?.task_id;if(!task)continue;
    const id='record:'+record.activity_ref;recordNodes.set(id,record);
    visibleNodes.push({id,kind:'maintenance_record',title:'维护任务 '+task,color:'#8a66aa',label:'维护任务\n'+task,listLabel:'维护任务 '+task+'，报告引用记录'});
    for(const entityRef of record.entity_refs||[])if(ids.has(entityRef))visibleEdges.push({source_entity_ref:id,target_entity_ref:entityRef,relation_names:['涉及'],resolution_status:'resolved',highlighted:true,count:1});
   }
  }
  $('map-empty').hidden=visibleNodes.length>0;updateNodeList();
  if(network){network.destroy();network=null}
  // The library calculates positions from the actual relationships; no scenario-specific coordinates.
  const degree=new Map(visibleNodes.map(n=>[n.id,0]));
  for(const edge of visibleEdges){degree.set(edge.source_entity_ref,(degree.get(edge.source_entity_ref)||0)+1);degree.set(edge.target_entity_ref,(degree.get(edge.target_entity_ref)||0)+1)}
  const levels={network_zone:0,host:1,workload:2,network_function:3};
  const boxed=hierarchical||overlayActive;
  const graphNodes=visibleNodes.map(n=>({id:n.id,label:n.label,title:tooltipText(n.listLabel),
   ...(boxed?{...(hierarchical?{level:levels[n.kind]}:{}),shape:'box',margin:{top:10,bottom:10,left:14,right:14},shapeProperties:{borderRadius:7}}:{shape:'dot',size:Math.min(34,17+Math.sqrt(degree.get(n.id)||0)*4)}),
   color:boxed?{background:'#ffffff',border:n.color,highlight:{background:'#e8f5f2',border:n.color},hover:{background:'#f1faf7',border:n.color}}:{background:n.count===0?'#c8d6d3':n.color,border:'#ffffff',highlight:{background:n.color,border:'#124e47'},hover:{background:n.color,border:'#16665c'}},
   borderWidth:boxed?2:3,borderWidthSelected:4,
   font:{face:'Microsoft YaHei UI, sans-serif',size:boxed?17:mode==='types'?20:15,color:n.count===0?'#95aaa5':'#21443e',strokeWidth:boxed?0:4,strokeColor:'#f8fcfb',multi:false},
   chosen:true}));
  const showLabels=hierarchical||visibleEdges.length<=18;
  const graphEdges=visibleEdges.map((e,i)=>({id:'edge:'+i,from:e.source_entity_ref,to:e.target_entity_ref,
   title:tooltipText(relationName(e)+(e.count>1?' · '+e.count+' 条':'')),label:(overlayActive?e.highlighted:showLabels)?(e.display_label||relationName(e)):'',
   color:{color:overlayActive?(e.highlighted?'#168678':'#a7b8b4'):(e.resolution_status==='resolved'?'#6aaca3':'#c29a59'),highlight:'#137d70',hover:'#137d70',opacity:overlayActive&&!e.highlighted ? .35 : .85},
   dashes:overlayActive?!e.highlighted:e.resolution_status!=='resolved',arrows:{to:{enabled:true,scaleFactor:.55}},
   width:overlayActive&&e.highlighted?2.5:1.5,font:{face:'Microsoft YaHei UI, sans-serif',size:11,color:'#567870',background:'#f9fcfb',strokeWidth:0},
   smooth:{enabled:true,type:'continuous',roundness:.2}}));
  network=new vis.Network($('map-canvas'),{nodes:new vis.DataSet(graphNodes),edges:new vis.DataSet(graphEdges)},{
   autoResize:true,layout:hierarchical?{hierarchical:{enabled:true,direction:'LR',sortMethod:'directed',levelSeparation:210,nodeSpacing:78,treeSpacing:90}}:{randomSeed:19,improvedLayout:true},
   interaction:{hover:true,tooltipDelay:180,navigationButtons:false,keyboard:{enabled:true,bindToWindow:false},multiselect:false},
   physics:hierarchical?{enabled:false}:{solver:'forceAtlas2Based',forceAtlas2Based:{gravitationalConstant:-90,centralGravity:.01,springLength:overlayActive?150:185,springConstant:.06,damping:.6,avoidOverlap:1},
    stabilization:{enabled:true,iterations:400,fit:true},minVelocity:.75},
   nodes:{shadow:{enabled:true,color:'rgba(20,65,57,.16)',size:8,x:0,y:3}},
   edges:{selectionWidth:2,hoverWidth:1.5}});
  network.once('stabilizationIterationsDone',()=>{if(network)network.setOptions({physics:{enabled:false}})});
  network.on('click',event=>{if(event.nodes.length)choose(event.nodes[0]);else if(selected){selected=null;focusedEntity=null;render()}});
  highlight();
 }
 load(null);
 void (async()=>{const reply=await safeFetch('/api/data/graph-alerts');if(reply.ok){graphAlerts=reply.data.alerts||[];if(entities.size)render()}})();
 void (async()=>{const reply=await safeFetch('/api/case-demo');if(reply.ok&&reply.data.available){$('case-start').hidden=false;$('case-latest').hidden=!reply.data.latest_run_id;const id=reply.data.active_run_id;if(id)void pollCase(id)}})();
})();
</script>
"""
