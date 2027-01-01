(function(){'use strict';function boot(){
 if(location.pathname!=='/port-shield')return;
 const h=document.getElementById('ice-r20-header');if(!h)return;
 const forms=Array.from(document.querySelectorAll('form')).filter(f=>f.method.toLowerCase()==='post'&&f.querySelector('select[name="site"]')&&f.querySelector('input[name="mac"]'));
 if(forms.length!==1)return;
 const f=forms[0]; const u=new URL(f.getAttribute('action')||location.href,location.href);if(u.origin!==location.origin||u.pathname!=='/port-shield')return;
 const brand=h.querySelector('.ice-r20-brand');const home=new URL('/',location.origin).href;
 // The old HTML wrapper can rewrite literal href="/". Reassert an absolute same-origin URL after render.
 brand.setAttribute('href',home);brand.removeAttribute('target');
 window.addEventListener('click',function(e){if(!brand.contains(e.target)||e.button!==0||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;e.preventDefault();e.stopImmediatePropagation();location.assign(home);},true);
 const before=e=>!!(e.compareDocumentPosition(f)&Node.DOCUMENT_POSITION_FOLLOWING)&&!e.contains(f)&&!f.contains(e)&&!h.contains(e);
 const norm=s=>String(s||'').toUpperCase().replace(/[^A-ZА-ЯЁ0-9]+/g,' ').trim();
 const hide=e=>{e.classList.add('ice-r20-hide');e.style.setProperty('display','none','important');};
 for(const a of document.querySelectorAll('a[href]')){if(!before(a))continue;const label=norm(a.textContent);let url;try{url=new URL(a.getAttribute('href'),location.href);}catch(e){continue;}if(url.origin!==location.origin||url.search||url.hash)continue;
 const oldhome=['/','/port-shield'].includes(url.pathname)&&['PORTSEC','PORT SECURITY','НА ГЛАВНУЮ','ГЛАВНАЯ','ВЫХОД','PORT SHIELD'].includes(label);
 const map=url.pathname==='/switch-map'&&['SWITCH MAP','NETWORK ATLAS'].includes(label);
 const audit=url.pathname==='/audit'&&['ЖУРНАЛ','AUDIT','ЖУРНАЛ ДЕЙСТВИЙ'].includes(label);
 const intel=['INTEL','PENTIUM','INTEL PENTIUM'].includes(label);
 if(oldhome||map||audit||intel)hide(a);}
 for(const e of document.querySelectorAll('h1,h2'))if(before(e)&&!e.querySelector('a,button,input,select')&&['PORT SHIELD','PORTSEC','PORT SECURITY'].includes(norm(e.textContent)))hide(e);
 // The live legacy banner may contain an icon, split words, or hidden links.
 // Find the actual brand by a substring, not equality of the entire header text.
 const compact=s=>norm(s).replace(/ /g,'');
 const brandText=s=>compact(s).includes('PORTSECASTRANEXUS');
 const textOf=e=>[e.textContent,e.getAttribute('aria-label'),e.getAttribute('title'),...Array.from(e.querySelectorAll('img')).map(x=>x.alt)].filter(Boolean).join(' ');
 const hidden=e=>!!e.closest('.ice-r20-hide,[hidden]')||getComputedStyle(e).display==='none';
 const removable=e=>before(e)&&!e.querySelector('form,input,select,textarea,button,table,[role="button"]')&&Array.from(e.querySelectorAll('a[href]')).every(a=>hidden(a)||brandText(textOf(a))||!norm(a.textContent)&&!!a.querySelector('img'));
 const candidates=Array.from(document.querySelectorAll('header,nav,div,section,a,h1,h2,p,span')).filter(e=>removable(e)&&brandText(textOf(e)));
 // Highest safe banner only. Never hide an ancestor of the native form or any result controls.
 for(const e of candidates)if(!candidates.some(p=>p!==e&&p.contains(e)))hide(e);
 // If the brand link is in a header with other links, hide the brand leaf only.
 for(const e of document.querySelectorAll('a,h1,h2,span'))if(before(e)&&brandText(textOf(e))&&!e.querySelector('form,button,input,select,table'))hide(e);
 // Clear is a search-form UI control, not a port operation; leave original node and handlers intact.
 for(const e of f.querySelectorAll('button,a,input[type="button"],input[type="reset"],input[type="submit"]'))if(norm(e.tagName==='INPUT'?e.value:e.textContent)==='ОЧИСТИТЬ')hide(e);
 const site=f.querySelector('select[name="site"]'),mac=f.querySelector('input[name="mac"]');
 const submits=Array.from(f.querySelectorAll('button,input[type="submit"]')).filter(e=>e.type==='submit'&&!e.closest('.ice-r20-hide'));
 f.classList.add('ice-r20-native-form');
 // A legacy panel surrounding only the search form gets the same glass treatment.
 const frame=f.parentElement;
 if(frame&&frame!==document.body&&frame.matches('div,section')&&Array.from(frame.children).every(e=>e===f||e.matches('.ice-r20-hide,script,style,input[type="hidden"]'))&&!Array.from(frame.childNodes).some(n=>n.nodeType===3&&n.textContent.trim())){frame.classList.add('ice-r20-search-frame');f.classList.add('ice-r20-inside-frame');}
 for(const e of [site,mac])e.classList.add('ice-r20-search-control');
 if(submits.length===1){const submit=submits[0];submit.classList.add('ice-r20-submit');
   // Grid only if three distinct direct child branches contain the original controls, with no other visible content.
   let grid=site.parentElement;while(grid!==f&&(!grid.contains(mac)||!grid.contains(submit)))grid=grid.parentElement;
   const branch=e=>{while(e.parentElement!==grid)e=e.parentElement;return e;};const cells=[site,mac,submit].map(branch);
   const other=Array.from(grid.children).filter(e=>!cells.includes(e));
   const inert=e=>e.matches('input[type="hidden"],script,style,.ice-r20-hide')||(!e.matches('input,button,a,select,textarea,[role="button"]')&&Array.from(e.children).length>0&&Array.from(e.children).every(c=>c.matches('.ice-r20-hide,input[type="hidden"],script,style'))&&!Array.from(e.childNodes).some(n=>n.nodeType===3&&n.textContent.trim()));
   if(new Set(cells).size===3&&other.every(inert)){
     for(const e of other)if(!e.matches('input[type="hidden"],script,style'))hide(e);
     grid.classList.add('ice-r20-search-grid');for(const e of cells)e.classList.add('ice-r20-search-cell');
   }
 }
 // Runtime inline important properties win over later legacy stylesheet overlays,
 // including old inline !important backgrounds. Do not replace or move any native control.
 const set=(e,props)=>{for(const [k,v] of Object.entries(props))if(e.style.getPropertyValue(k)!==v||e.style.getPropertyPriority(k)!=='important')e.style.setProperty(k,v,'important');};
 const panel={'background':"url('/static/portsec2-ice-shield-r20/frost.webp') left top/150px 112px no-repeat, linear-gradient(155deg,rgba(77,184,224,.13),rgba(6,39,61,.16) 48%,rgba(24,113,156,.15))",'border':'1.5px solid #a4efff','border-radius':'26px','box-shadow':'0 0 20px #36cfff66, inset 0 0 21px #63dfff5e, inset 0 1px 2px #e6fcff9c','padding':'clamp(16px,2.4vw,36px)','box-sizing':'border-box','margin':'0 0 2.65vh'};
 const plain={'background':'transparent','border':'0','box-shadow':'none','padding':'0','margin':'0'};
 // A dedicated parent wrapper can carry the old purple panel. Only style ancestors
 // whose sole visible content is the search form, never the main results container.
 let outer=f;
 for(let p=f.parentElement;p&&p!==document.body&&p.matches('div,section,main');p=p.parentElement){
   if(Array.from(p.children).some(c=>!c.contains(f)&&!hidden(c)&&!c.matches('script,style,input[type="hidden"]')))break;
   if(Array.from(p.childNodes).some(n=>n.nodeType===3&&n.textContent.trim()))break;
   outer=p;
 }
 for(let e=f;e!==outer;e=e.parentElement)set(e,plain);
 set(outer,panel);
 const control={'background':'#04243bd9','color':'#effaff','border':'1.5px solid #85e7ff','border-radius':'15px','box-shadow':'0 0 11px #36d8ff64, inset 0 0 9px #65d8ff28','min-height':'clamp(46px,4.2vw,64px)','font-size':'clamp(14px,1.1vw,22px)','box-sizing':'border-box','padding':'10px 16px','outline-color':'#5aeaff'};
 const submitStyle={...control,'background':'linear-gradient(150deg,#1aaad5,#075582 65%,#165c92)','border':'1.5px solid #a7f4ff','box-shadow':'0 0 15px #43e5ff9c, inset 0 0 13px #85efff90','font-weight':'700','font-size':'clamp(16px,1.3vw,24px)','white-space':'nowrap'};
 function paint(){set(outer,panel);for(let e=f;e!==outer;e=e.parentElement)set(e,plain);set(site,control);set(mac,control);if(submits.length===1)set(submits[0],submitStyle);}
 paint();window.addEventListener('load',paint,{once:true});setTimeout(paint,350);setTimeout(paint,1200);
 const empty=document.getElementById('ice-r20-empty');
 if(empty){const msg='Выберите объект и введите MAC';for(const e of document.querySelectorAll('p,div,span'))if(!empty.contains(e)&&!e.contains(empty)&&!f.contains(e)&&e.children.length===0&&e.textContent.trim()===msg)hide(e);outer.insertAdjacentElement('afterend',empty);empty.hidden=false;}
 document.body.insertBefore(h,document.body.firstChild);document.documentElement.classList.add('ice-r20');h.hidden=false;
 const t=document.getElementById('ice-r20-time'),d=document.getElementById('ice-r20-date');function clock(){const n=new Date();t.textContent=n.toLocaleTimeString('ru-RU',{hour12:false});t.dateTime=n.toISOString();if(d)d.textContent=n.toLocaleDateString('ru-RU');}clock();setInterval(clock,1000);
 }if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();})();
