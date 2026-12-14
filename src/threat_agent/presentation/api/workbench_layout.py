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
.run-main-tabs{display:flex;align-items:center;gap:5px;padding:7px 38px 7px 8px;margin-bottom:14px;
 background:#fff;border:1px solid var(--line);border-radius:12px;box-shadow:0 2px 12px #0f172a08;overflow-x:auto}
.run-main-tabs button{border:0;border-radius:8px;padding:8px 13px;background:transparent;color:#61746f;
 cursor:pointer;white-space:nowrap;font-size:13px;font-weight:600}
.run-main-tabs button[aria-selected="true"]{background:#e4f5f1;color:#0b746a}
.run-main-tabs button:hover{background:#eff8f6}
.run-tab-panel .card:first-child{margin-top:0!important}
"""
