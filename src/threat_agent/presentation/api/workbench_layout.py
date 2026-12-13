"""Shared navigation and investigation workspace layout."""

SHARED_LAYOUT_CSS = r"""
html,body{height:auto;min-height:100%}body{min-height:100vh}
.sidebar{z-index:7;transition:width .2s ease,flex-basis .2s ease}
.sidebar .brand,.sidebar .foot{flex-shrink:0}.sidebar .nav{min-height:0}
.sidebar-toggle{position:absolute;right:-12px;top:24px;width:25px;height:25px;border:1px solid #d8e6e3;
 border-radius:50%;background:#fff;color:#176f68;display:grid;place-items:center;cursor:pointer;
 box-shadow:0 2px 8px #102f3020;z-index:8;font-size:17px;line-height:1}
.sidebar-toggle:hover{background:#e8f8f5}.sidebar .nav{overflow:auto;overflow-x:hidden}
.nav-label{white-space:nowrap}.sidebar-collapsed .sidebar{width:64px;flex-basis:64px}
.sidebar-collapsed .brand{padding:18px 14px 14px;justify-content:center}
.sidebar-collapsed .brand .name,.sidebar-collapsed .nav-label,.sidebar-collapsed .nav .sep,
.sidebar-collapsed .nav .count,.sidebar-collapsed .foot,.sidebar-collapsed .nav a.soon::after{display:none}
.sidebar-collapsed .nav a{justify-content:center;padding:10px 8px}.sidebar-collapsed .nav{padding:14px 8px}
.sidebar-collapsed .sidebar-toggle span{display:inline-block;transform:rotate(180deg)}
@media(prefers-reduced-motion:reduce){.sidebar{transition:none}}
"""

SIDEBAR_EARLY_JS = r"""
try{if(localStorage.getItem('secagent-sidebar-collapsed')==='1'||
 (localStorage.getItem('secagent-sidebar-collapsed')===null&&matchMedia('(max-width:760px)').matches))
 document.body.classList.add('sidebar-collapsed')}catch(_error){}
"""

SIDEBAR_JS = r"""
(function(){
 const button=document.getElementById('sidebar-toggle');if(!button)return;
 function update(){const collapsed=document.body.classList.contains('sidebar-collapsed');
   button.setAttribute('aria-expanded',String(!collapsed));button.setAttribute('aria-label',collapsed?'展开导航栏':'收起导航栏');
   button.title=collapsed?'展开导航栏':'收起导航栏'}
 button.addEventListener('click',()=>{document.body.classList.toggle('sidebar-collapsed');update();
   try{localStorage.setItem('secagent-sidebar-collapsed',document.body.classList.contains('sidebar-collapsed')?'1':'0')}catch(_error){}});
 update();
})();
"""

RUN_LAYOUT_CSS = r"""
.content.run-page{padding-bottom:12px}
.run-layout-tools{display:flex;justify-content:flex-end;align-items:center;gap:8px;margin:0 0 10px}
.run-layout-tools span{font-size:11px;color:var(--muted)}
.run-layout{display:grid;grid-template-columns:240px 10px minmax(0,1fr) 10px 300px;gap:0;align-items:start}
.run-panel{position:relative;min-width:0}.run-panel-content{min-width:0}.run-panel .card{min-width:0}
.run-panel[data-panel="right"] .righttabs{padding-right:28px;gap:0;flex-wrap:wrap}
.run-panel[data-panel="right"] .righttabs button{padding-left:8px;padding-right:8px}
.run-panel-toggle{position:absolute;top:11px;right:10px;z-index:2;width:28px;height:28px;display:grid;place-items:center;
 border:1px solid #dfe9e8;border-radius:8px;background:#fff;color:#5d7773;cursor:pointer;font-size:17px;line-height:1}
.run-panel-toggle:hover{background:#eef9f6;color:#0f766e}.run-panel-stub-label{display:none}
.run-panel.is-collapsed .run-panel-content{display:none}
.run-panel.is-collapsed .run-panel-toggle{position:static;width:42px;height:144px;display:flex;flex-direction:column;
 justify-content:flex-start;gap:12px;padding:10px 5px;border-radius:12px;background:#fff;box-shadow:var(--shadow)}
.run-panel.is-collapsed .run-panel-stub-label{display:block;writing-mode:vertical-rl;font-size:12px;letter-spacing:.1em;color:#607a76}
.run-divider{position:sticky;top:84px;align-self:start;height:min(65vh,520px);min-height:140px;cursor:col-resize;
 touch-action:none;outline-offset:-1px;display:flex;justify-content:center;align-items:center}
.run-divider::before{content:"";height:56px;width:3px;border-radius:5px;background:#d7e4e2;transition:background .15s,height .15s}
.run-divider:hover::before,.run-divider:focus-visible::before,.run-divider.is-dragging::before{height:90px;background:#43aa9f}
.run-divider[aria-disabled="true"]{cursor:default;opacity:.25}
.run-main-tabs{display:flex;align-items:center;gap:5px;padding:7px 38px 7px 8px;margin-bottom:14px;
 background:#fff;border:1px solid var(--line);border-radius:12px;box-shadow:0 2px 12px #0f172a08;overflow-x:auto}
.run-main-tabs button{border:0;border-radius:8px;padding:8px 13px;background:transparent;color:#61746f;
 cursor:pointer;white-space:nowrap;font-size:13px;font-weight:600}
.run-main-tabs button[aria-selected="true"]{background:#e4f5f1;color:#0b746a}
.run-main-tabs button:hover{background:#eff8f6}.run-panel [hidden]{display:none!important}
.run-tab-panel .card:first-child{margin-top:0!important}.run-panel .conversation-head h2{margin:0;font-size:16px}
@media(min-width:1001px){
 .run-panel[data-panel="left"],.run-panel[data-panel="right"]{position:sticky;top:76px;max-height:calc(100vh - 88px)}
 .run-panel[data-panel="left"] .run-panel-content,.run-panel[data-panel="right"] .run-panel-content{
  max-height:calc(100vh - 88px);overflow-y:auto;scrollbar-width:thin;scrollbar-color:#b9d2ce transparent}
 .run-panel[data-panel="right"] .righttabs{position:sticky;top:0;z-index:1;background:var(--surface)}
}
@media(max-width:1000px){.run-layout{display:flex!important;flex-direction:column;gap:8px}
 .run-layout>.run-panel{width:100%}.run-divider{display:none}
 .run-panel.is-collapsed .run-panel-toggle{height:42px;width:100%;flex-direction:row;justify-content:flex-start;align-items:center}
 .run-panel.is-collapsed .run-panel-stub-label{writing-mode:initial;letter-spacing:normal}}
"""

RUN_LAYOUT_JS = r"""
(function(){
 const layout=document.getElementById('run-layout');if(!layout)return;
 const storageKey='secagent-run-layout-v1', defaultState={left:240,right:300,collapsed:{left:false,center:false,right:false}};
 let state=JSON.parse(JSON.stringify(defaultState));
 try{const saved=JSON.parse(localStorage.getItem(storageKey)||'null');
   if(saved&&Number.isFinite(saved.left)&&Number.isFinite(saved.right)){
     state.left=saved.left;state.right=saved.right;
     for(const key of ['left','center','right'])state.collapsed[key]=saved.collapsed?.[key]===true;
   }}catch(_error){}
 const panels=Object.fromEntries([...layout.querySelectorAll('[data-panel]')].map(p=>[p.dataset.panel,p]));
 const clamp=(n,min,max)=>Math.min(Math.max(n,min),Math.max(min,max));
 const save=()=>{try{localStorage.setItem(storageKey,JSON.stringify(state))}catch(_error){}};
 function apply(){
   const width=layout.clientWidth,available=Math.max(0,width-20), c=state.collapsed;
   let left=c.left?42:clamp(state.left,170,Math.min(480,available-300-(c.right?42:200)));
   let right=c.right?42:clamp(state.right,190,Math.min(540,available-300-left));
   if(c.center){
     if(!c.left&&!c.right){left=clamp(state.left,170,available-42-190);right=Math.max(190,available-42-left)}
     else if(!c.left&&c.right)left=Math.max(170,available-84);
     else if(c.left&&!c.right)right=Math.max(190,available-84);
   }
   layout.style.gridTemplateColumns=left+'px 10px '+(c.center?'42px':'minmax(0,1fr)')+' 10px '+right+'px';
   for(const [name,panel] of Object.entries(panels)){
     panel.classList.toggle('is-collapsed',c[name]);const button=panel.querySelector('.run-panel-toggle');
     const label=button.dataset.label;button.setAttribute('aria-expanded',String(!c[name]));
     button.setAttribute('aria-label',(c[name]?'展开':'收起')+label);button.title=(c[name]?'展开':'收起')+label;
     button.querySelector('.run-panel-toggle-icon').textContent=name==='right'?(c[name]?'‹':'›'):(c[name]?'›':'‹');
   }
   for(const divider of layout.querySelectorAll('.run-divider')){
     const side=divider.dataset.divider;const disabled=c.center||c[side];
     const value=Math.round(side==='left'?left:right);divider.setAttribute('aria-disabled',String(disabled));
     divider.setAttribute('aria-valuemin',String(c[side]?42:(side==='left'?170:190)));
     divider.setAttribute('aria-valuemax',String(Math.max(value,side==='left'?480:540)));
     divider.setAttribute('aria-valuenow',String(value));
   }
 }
 layout.querySelectorAll('.run-panel-toggle').forEach(button=>button.addEventListener('click',()=>{
   const name=button.closest('[data-panel]').dataset.panel;state.collapsed[name]=!state.collapsed[name];apply();save();
 }));
 window.openRunPanel=function(name){if(state.collapsed[name]){state.collapsed[name]=false;apply();save()}};
 layout.querySelectorAll('.run-divider').forEach(divider=>{
   const side=divider.dataset.divider;
   function adjust(delta){if(state.collapsed.center||state.collapsed[side])return;
     const available=Math.max(0,layout.clientWidth-20);
     const other=side==='left'?panels.right.getBoundingClientRect().width:panels.left.getBoundingClientRect().width;
     const min=side==='left'?170:190,max=Math.min(side==='left'?480:540,available-300-other);
     const current=panels[side].getBoundingClientRect().width;
     state[side]=clamp(current+delta,min,max);apply()}
   divider.addEventListener('pointerdown',event=>{
     if(event.button!==0||state.collapsed.center||state.collapsed[side])return;
     event.preventDefault();divider.setPointerCapture(event.pointerId);divider.classList.add('is-dragging');let last=event.clientX;
     function move(e){const delta=e.clientX-last;last=e.clientX;adjust(side==='left'?delta:-delta)}
     function end(){divider.classList.remove('is-dragging');divider.removeEventListener('pointermove',move);
       divider.removeEventListener('pointerup',end);divider.removeEventListener('pointercancel',end);save()}
     divider.addEventListener('pointermove',move);divider.addEventListener('pointerup',end,{once:true});
     divider.addEventListener('pointercancel',end,{once:true});
   });
   divider.addEventListener('keydown',event=>{
     if(!['ArrowLeft','ArrowRight'].includes(event.key))return;event.preventDefault();
     let delta=event.key==='ArrowRight'?20:-20;if(side==='right')delta=-delta;adjust(delta);save();
   });
 });
 document.getElementById('reset-run-layout').addEventListener('click',()=>{state=JSON.parse(JSON.stringify(defaultState));apply();save()});
 window.addEventListener('resize',apply);
 if(window.ResizeObserver){let lastWidth=0;new ResizeObserver(()=>{const width=layout.clientWidth;
   if(width!==lastWidth){lastWidth=width;apply()}}).observe(layout)}
 apply();
 const buttons=[...document.querySelectorAll('.run-main-tabs [role="tab"]')];
 function selectTab(name,focus){
   for(const button of buttons){const active=button.dataset.runTab===name;button.setAttribute('aria-selected',String(active));
     button.tabIndex=active?0:-1;document.getElementById('run-pane-'+button.dataset.runTab).hidden=!active;
     if(active&&focus)button.focus();}
   if(name==='conversation'&&(!conversationLoaded||['running','queued','awaiting_approval'].includes(STATUS)))refreshConversation();
   try{sessionStorage.setItem('secagent-run-tab:'+RUN,name)}catch(_error){}
 }
 buttons.forEach((button,index)=>{
   button.addEventListener('click',()=>selectTab(button.dataset.runTab,false));
   button.addEventListener('keydown',event=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
     event.preventDefault();let next=event.key==='Home'?0:event.key==='End'?buttons.length-1:
       (index+(event.key==='ArrowRight'?1:-1)+buttons.length)%buttons.length;selectTab(buttons[next].dataset.runTab,true)});
 });
 let loadingConversation=false,conversationLoaded=false;
 async function refreshConversation(){if(loadingConversation)return;loadingConversation=true;
   try{const response=await fetch('/workbench/runs/'+encodeURIComponent(RUN)+'/conversation?embedded=true');
     if(!response.ok)throw new Error('读取失败');
     document.getElementById('run-conversation').innerHTML=await response.text();conversationLoaded=true;
   }catch(_error){if(!conversationLoaded)document.getElementById('run-conversation').textContent='对话记录加载失败，请重新选择此标签重试。'}
   finally{loadingConversation=false}}
 if(['running','queued','awaiting_approval'].includes(STATUS))setInterval(()=>{
   if(!document.hidden&&document.getElementById('run-pane-conversation').hidden===false&&
      !document.querySelector('#run-conversation .conv-root[data-touched]'))refreshConversation();
 },7000);
 try{const remembered=sessionStorage.getItem('secagent-run-tab:'+RUN);
   if(buttons.some(button=>button.dataset.runTab===remembered))selectTab(remembered,false)}catch(_error){}
})();
"""
