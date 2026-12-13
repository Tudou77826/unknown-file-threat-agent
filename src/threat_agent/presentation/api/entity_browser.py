"""Entity-oriented explorer embedded in the workbench data page."""


def render_entity_explorer() -> str:
    return r"""
<style>
.entity-search{display:flex;gap:10px;align-items:end;flex-wrap:wrap;margin:16px 0}
.entity-search label{display:flex;flex-direction:column;gap:5px;font-size:12px;color:var(--muted)}
.entity-search label:first-child{flex:1;min-width:180px}.entity-search input,.entity-search select{width:100%}
.entity-grid{display:grid;grid-template-columns:minmax(230px,.8fr) minmax(0,1.4fr);gap:16px;align-items:start}
.entity-list,.entity-detail{border:1px solid var(--line);border-radius:var(--radius);background:#fff;min-width:0}
.entity-detail{position:sticky;top:78px;max-height:calc(100vh - 100px);overflow-y:auto}
.entity-list-head,.entity-detail-head{padding:14px 16px;border-bottom:1px solid var(--line)}
.entity-list-head h3,.entity-detail-head h3{margin:0;font-size:14px}
.entity-list-body{padding:7px}.entity-result{display:block;width:100%;text-align:left;background:transparent;
 border:1px solid transparent;border-radius:9px;padding:10px;cursor:pointer;color:inherit}
.entity-result:hover,.entity-result[aria-pressed=true]{background:#eff9f8;border-color:#a6dcd8}
.entity-result strong,.entity-result small{display:block;overflow-wrap:anywhere}.entity-result small{color:var(--muted);margin-top:4px}
.entity-detail-body{padding:14px 16px}.entity-detail-body h4{margin:18px 0 8px;font-size:13px}
.entity-detail-body h4:first-child{margin-top:0}.entity-facts{display:grid;grid-template-columns:minmax(80px,.4fr) minmax(0,1fr);gap:5px 10px}
.entity-facts dt{color:var(--muted)}.entity-facts dd{margin:0;overflow-wrap:anywhere}.entity-item{padding:9px 0;border-bottom:1px solid var(--line)}
.entity-item:last-child{border-bottom:0}.entity-item button{background:none;border:0;color:var(--accent);padding:0;cursor:pointer;text-align:left}
.entity-item small{display:block;color:var(--muted);margin-top:4px;overflow-wrap:anywhere}.entity-more{margin:8px 0}
.entity-more[hidden]{display:none}
.entity-empty{padding:18px;color:var(--muted);font-size:13px}.entity-type{font-size:11px;color:var(--accent);font-weight:600}
@media(max-width:850px){.entity-grid{grid-template-columns:1fr}.entity-detail{position:static;max-height:none}}
</style>
<section class="card" aria-labelledby="entity-title">
  <h2 id="entity-title">安全实体 <span class="hint">从实体查看关系和来源活动</span></h2>
  <p class="muted">查找主机、进程、文件等对象，查看它们的关系和相关记录。同名来源仅作为待核实线索。</p>
  <form id="entity-search-form" class="entity-search" role="search">
    <label>关键词<input id="entity-search-text" type="search" placeholder="输入主机、文件路径或实体标识"></label>
    <label>实体类型<select id="entity-search-type"><option value="">全部类型</option>
      <option value="host">主机</option><option value="process">进程</option><option value="file">文件</option>
      <option value="user">账号</option><option value="network_endpoint">网络端点</option>
      <option value="service">服务</option><option value="package">软件包</option><option value="business_asset">业务资产</option>
    </select></label>
    <button class="btn" type="submit">查找实体</button>
  </form>
  <div id="entity-error" role="alert"></div>
  <div class="entity-grid">
    <section class="entity-list" aria-labelledby="entity-list-title">
      <div class="entity-list-head"><h3 id="entity-list-title">实体列表</h3><span id="entity-list-status" class="muted" aria-live="polite">正在加载…</span></div>
      <div id="entity-results" class="entity-list-body"></div>
      <button id="entity-more" class="btn ghost small entity-more" type="button" hidden>加载更多实体</button>
    </section>
    <section class="entity-detail" aria-labelledby="entity-detail-title">
      <div class="entity-detail-head"><h3 id="entity-detail-title">实体详情</h3></div>
      <div id="entity-detail-body" class="entity-empty">选择一个实体，查看关联关系和来源记录。</div>
    </section>
  </div>
</section>
<script>
const entityTypeLabels={host:'主机',process:'进程',file:'文件',user:'账号',network_endpoint:'网络端点',service:'服务',package:'软件包',business_asset:'业务资产'};
const entityRelationLabels={hosts:'承载',parent_of:'父子进程',executes:'执行',acts_on:'操作',connects_to:'连接',uses_socket:'使用套接字',configured_to_execute:'配置执行',owns:'归属',authentication_observed_on:'认证记录涉及'};
const entityActivityLabels={process:'进程活动',network:'网络连接',socket:'网络收发',file:'文件活动',service:'服务活动',package:'软件包活动',asset:'资产活动',authentication:'认证活动',extension:'扩展活动'};
const entityAttributeLabels={host_ref:'主机',host_id:'主机',record_kind:'资料类型',file_path:'文件路径',sha256:'文件摘要',pid:'进程号',started_at:'启动时间',path:'路径',digest:'文件摘要',asset_name:'资产名称',environment:'环境',business_system:'业务系统',criticality:'重要程度',business_owner:'业务负责人',security_owner:'安全负责人',maintenance_window:'维护窗口',isolation_policy:'隔离策略',isolation_impact:'隔离影响'};
let entityRows=[],entityNext=null,entitySelected=null,entityDetailState=null;
function entityEl(tag,cls,value){const el=document.createElement(tag);if(cls)el.className=cls;if(value!==undefined)el.textContent=String(value);return el}
function entityWhen(value){if(!value)return '时间未知';const date=new Date(value);return Number.isNaN(date.getTime())?String(value):date.toLocaleString()}
function entityValue(value){if(value===null||value===undefined)return '未知';if(Array.isArray(value))return value.map(entityValue).join('、');if(typeof value==='object')return Object.entries(value).map(([k,v])=>k+'：'+entityValue(v)).join('；');return String(value)}
function entityError(error,retry){showError('entity-error',error,retry)}
async function loadEntityList(cursor){
  const params=new URLSearchParams();params.set('text',document.getElementById('entity-search-text').value.trim());
  const type=document.getElementById('entity-search-type').value;if(type)params.set('entity_type',type);if(cursor)params.set('cursor',cursor);
  const reply=await safeFetch('/api/data/entities?'+params.toString());if(!reply.ok){entityError(reply.error,()=>loadEntityList(cursor));return}
  document.getElementById('entity-error').innerHTML='';entityRows=cursor?entityRows.concat(reply.data.entities||[]):(reply.data.entities||[]);
  entityNext=reply.data.next_cursor||null;renderEntityList();
}
function renderEntityList(){
  const box=document.getElementById('entity-results');box.replaceChildren();
  document.getElementById('entity-list-status').textContent=entityRows.length?'已显示 '+entityRows.length+' 个来源实体':'没有匹配的实体';
  for(const item of entityRows){const button=entityEl('button','entity-result');button.type='button';button.setAttribute('aria-pressed',String(item.entity_ref===entitySelected));
    button.append(entityEl('span','entity-type',entityTypeLabels[item.entity_type]||item.entity_type),entityEl('strong','',item.display_name),
      entityEl('small','','来源：'+item.source_system+' · '+item.observation_count+' 条关联活动'+(item.snapshot_count?' · '+item.snapshot_count+' 份资料':'')));
    button.addEventListener('click',()=>openEntity(item.entity_ref));box.appendChild(button)}
  document.getElementById('entity-more').hidden=!entityNext;
}
async function openEntity(ref){
  const params=new URLSearchParams({entity_ref:ref});const reply=await safeFetch('/api/data/entity?'+params.toString());
  if(!reply.ok){entityError(reply.error,()=>openEntity(ref));return}document.getElementById('entity-error').innerHTML='';
  entitySelected=ref;entityDetailState=reply.data;renderEntityList();renderEntityDetail();
  if(window.matchMedia('(max-width: 850px)').matches)document.querySelector('.entity-detail').scrollIntoView({block:'start'});
}
function entitySection(box,title){const section=entityEl('section','');section.appendChild(entityEl('h4','',title));box.appendChild(section);return section}
function entityMore(section,label,kind){const button=entityEl('button','btn ghost small entity-more',label);button.type='button';button.addEventListener('click',()=>loadEntityMore(kind));section.appendChild(button)}
function renderEntityDetail(){
  const data=entityDetailState;if(!data)return;const box=document.getElementById('entity-detail-body');box.className='entity-detail-body';box.replaceChildren();
  document.getElementById('entity-detail-title').textContent=(data.display_names||[])[0]||'实体详情';
  const intro=entityEl('p','muted',(entityTypeLabels[data.identity.entity_type]||data.identity.entity_type)+' · 关系按来源记录呈现');box.appendChild(intro);
  const relations=entitySection(box,'关联关系');
  if(!(data.relations||[]).length)relations.appendChild(entityEl('p','muted','暂无关联关系。'));
  for(const relation of data.relations||[]){const row=entityEl('div','entity-item');const arrow=relation.source_entity_ref===entitySelected?' → ':' ← ';
    const button=entityEl('button','',(entityRelationLabels[relation.relation_type]||relation.relation_type)+arrow+relation.other_name);button.type='button';button.addEventListener('click',()=>openEntity(relation.other_ref));row.appendChild(button);
    row.appendChild(entityEl('small','',relation.resolution_status==='resolved'?'有来源活动支持':'待核实'));relations.appendChild(row)}
  const candidates=entitySection(box,'其他来源中的同名线索');
  if(!(data.candidates||[]).length)candidates.appendChild(entityEl('p','muted','暂无同名线索。'));
  for(const item of data.candidates||[]){const row=entityEl('div','entity-item');const button=entityEl('button','',item.matched_alias);button.type='button';button.addEventListener('click',()=>openEntity(item.entity_ref));row.appendChild(button);
    row.appendChild(entityEl('small','','来源：'+item.source_system+' · 是否同一实体待核实'));candidates.appendChild(row)}
  if(data.candidates_next_cursor)entityMore(candidates,'加载更多线索','candidates');
  const snapshots=entitySection(box,'实体资料');
  if(!(data.snapshots||[]).length)snapshots.appendChild(entityEl('p','muted','暂无实体资料。'));
  for(const snapshot of data.snapshots||[]){const row=entityEl('div','entity-item');row.appendChild(entityEl('strong','','来源：'+snapshot.source_system));
    row.appendChild(entityEl('small','','资料标识：'+snapshot.source_record_id+' · 来源未提供记录时间'));
    const list=entityEl('dl','entity-facts');for(const [key,value] of Object.entries(snapshot.attributes||{})){list.append(entityEl('dt','',entityAttributeLabels[key]||key),entityEl('dd','',entityValue(value)))}row.appendChild(list);snapshots.appendChild(row)}
  if(data.snapshots_next_cursor)entityMore(snapshots,'加载更多资料','snapshots');
  const alerts=entitySection(box,'相关告警线索');
  if(!(data.related_alerts||[]).length)alerts.appendChild(entityEl('p','muted','暂无相关告警线索。'));
  for(const alert of data.related_alerts||[]){const row=entityEl('div','entity-item');
    row.appendChild(entityEl('strong','',alert.file_path||'未知文件告警'));
    row.appendChild(entityEl('small','',entityWhen(alert.detected_at)+' · 来源：'+alert.source_system+' · 相同主机标识，需核实'));
    if(alert.file_hash&&alert.file_hash.digest)row.appendChild(entityEl('small','','文件摘要：'+alert.file_hash.digest));alerts.appendChild(row)}
  if(data.related_alerts_next_cursor)entityMore(alerts,'加载更多告警线索','related_alerts');
  const facts=entitySection(box,'来源记录');
  if(!(data.observations||[]).length)facts.appendChild(entityEl('p','muted','暂无实体来源记录。'));
  for(const observation of data.observations||[]){const row=entityEl('div','entity-item');row.appendChild(entityEl('strong','',entityWhen(observation.observed_at)+' · '+observation.source_system));
    const attrs=Object.entries(observation.attributes||{});if(attrs.length){const list=entityEl('dl','entity-facts');for(const [key,value] of attrs){list.append(entityEl('dt','',entityAttributeLabels[key]||key),entityEl('dd','',entityValue(value)))}row.appendChild(list)}
    facts.appendChild(row)}
  if(data.observations_next_cursor)entityMore(facts,'加载更多来源记录','observations');
  const activities=entitySection(box,'关联活动');
  if(!(data.activities||[]).length)activities.appendChild(entityEl('p','muted','暂无关联活动。'));
  for(const item of data.activities||[]){const row=entityEl('div','entity-item');row.appendChild(entityEl('strong','',entityActivityLabels[item.activity_type]||item.activity_type));
    row.appendChild(entityEl('small','',entityWhen(item.observed_at)+' · '+item.source_system+' · 来源记录 '+item.source_record_id));activities.appendChild(row)}
  if(data.activities_next_cursor)entityMore(activities,'加载更多活动','activities');
}
async function loadEntityMore(kind){
  if(!entityDetailState||!entitySelected)return;const names={activities:'cursor',observations:'observation_cursor',snapshots:'snapshot_cursor',related_alerts:'alert_cursor',candidates:'candidate_cursor'};
  const next=entityDetailState[kind+'_next_cursor'];if(!next)return;const params=new URLSearchParams({entity_ref:entitySelected});params.set(names[kind],next);
  const reply=await safeFetch('/api/data/entity?'+params.toString());if(!reply.ok){entityError(reply.error,()=>loadEntityMore(kind));return}
  entityDetailState[kind]=(entityDetailState[kind]||[]).concat(reply.data[kind]||[]);entityDetailState[kind+'_next_cursor']=reply.data[kind+'_next_cursor'];renderEntityDetail();
}
document.getElementById('entity-search-form').addEventListener('submit',event=>{event.preventDefault();entitySelected=null;entityDetailState=null;document.getElementById('entity-detail-title').textContent='实体详情';document.getElementById('entity-detail-body').className='entity-empty';document.getElementById('entity-detail-body').textContent='选择一个实体，查看关联关系和来源记录。';loadEntityList(null)});
document.getElementById('entity-more').addEventListener('click',()=>loadEntityList(entityNext));
loadEntityList(null);
</script>
"""
