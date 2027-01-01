(function(){'use strict';function boot(){
 if(location.pathname!=='/port-shield')return;
 const h=document.getElementById('ice-r22-header');if(!h)return;
 const forms=Array.from(document.querySelectorAll('form')).filter(f=>f.method.toLowerCase()==='post'&&f.querySelector('select[name="site"]')&&f.querySelector('input[name="mac"]'));
 if(forms.length!==1)return;
 const f=forms[0]; const u=new URL(f.getAttribute('action')||location.href,location.href);if(u.origin!==location.origin||u.pathname!=='/port-shield')return;
 const brand=h.querySelector('.ice-r22-brand');const home=new URL('/',location.origin).href;
 // The old HTML wrapper can rewrite literal href="/". Reassert an absolute same-origin URL after render.
 brand.setAttribute('href',home);brand.removeAttribute('target');
 window.addEventListener('click',function(e){if(!brand.contains(e.target)||e.button!==0||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;e.preventDefault();e.stopImmediatePropagation();location.assign(home);},true);
 const before=e=>!!(e.compareDocumentPosition(f)&Node.DOCUMENT_POSITION_FOLLOWING)&&!e.contains(f)&&!f.contains(e)&&!h.contains(e);
 const norm=s=>String(s||'').toUpperCase().replace(/[^A-ZА-ЯЁ0-9]+/g,' ').trim();
 const hide=e=>{if(!e.classList.contains('ice-r22-hide'))e.classList.add('ice-r22-hide');if(e.style.getPropertyValue('display')!=='none'||e.style.getPropertyPriority('display')!=='important')e.style.setProperty('display','none','important');};
 for(const a of document.querySelectorAll('a[href]')){if(!before(a))continue;const label=norm(a.textContent);let url;try{url=new URL(a.getAttribute('href'),location.href);}catch(e){continue;}if(url.origin!==location.origin||url.search||url.hash)continue;
 const oldhome=['/','/port-shield'].includes(url.pathname)&&['PORTSEC','PORT SECURITY','НА ГЛАВНУЮ','ГЛАВНАЯ','ВЫХОД','PORT SHIELD'].includes(label);
 const map=url.pathname==='/switch-map'&&['SWITCH MAP','NETWORK ATLAS'].includes(label);
 const audit=url.pathname==='/audit'&&['ЖУРНАЛ','AUDIT','ЖУРНАЛ ДЕЙСТВИЙ'].includes(label);
 const intel=['INTEL','PENTIUM','INTEL PENTIUM'].includes(label);
 if(oldhome||map||audit||intel)hide(a);}
 for(const e of document.querySelectorAll('h1,h2'))if(before(e)&&!e.querySelector('a,button,input,select')&&['PORT SHIELD','PORTSEC','PORT SECURITY'].includes(norm(e.textContent)))hide(e);
 // Remove only the obsolete brand, including markup injected after initial render.
 const compact=s=>norm(s).replace(/ /g,'');
 const brandText=s=>compact(s).includes('PORTSECASTRANEXUS');
 const tagline=s=>compact(s).includes('NETWORKSECURITYCONTROLCENTER');
 const hidden=e=>!!e.closest('.ice-r22-hide,[hidden]')||getComputedStyle(e).display==='none';
 const textOf=e=>[e.textContent,e.innerText,e.getAttribute('aria-label'),e.getAttribute('title'),e.getAttribute('alt'),...Array.from(e.querySelectorAll('img,svg')).map(x=>[x.getAttribute('alt'),x.getAttribute('aria-label'),x.getAttribute('title')].filter(Boolean).join(' '))].filter(Boolean).join(' ');
 const controlSelector='form,input,select,textarea,button,table,[role="button"],[contenteditable],[data-action],[data-token]';
 const above=e=>{if(e===h||e.contains(h)||h.contains(e)||e.contains(f)||f.contains(e)||e===document.body||e===document.documentElement)return false;
   if(before(e))return true;
   const r=e.getBoundingClientRect(),q=f.getBoundingClientRect();return r.height>0&&r.width>0&&r.bottom<=q.top+2;};
 const legacyLink=a=>{if(hidden(a)||brandText(textOf(a))||tagline(textOf(a)))return true;
   const label=norm(a.textContent);if(!label&&a.querySelector('img,svg'))return true;
   let u;try{u=new URL(a.getAttribute('href'),location.href);}catch(e){return false;}
   return u.origin===location.origin&&!u.search&&!u.hash&&['/','/port-shield','/switch-map','/audit','/intel','/pentium'].includes(u.pathname)&&['PORTSEC','PORT SECURITY','PORT SHIELD','НА ГЛАВНУЮ','ГЛАВНАЯ','ВЫХОД','SWITCH MAP','NETWORK ATLAS','ЖУРНАЛ','AUDIT','ЖУРНАЛ ДЕЙСТВИЙ','INTEL','PENTIUM','INTEL PENTIUM'].includes(label);};
 const safe=e=>above(e)&&!e.matches(controlSelector)&&!e.querySelector(controlSelector)&&Array.from(e.querySelectorAll('a[href]')).every(legacyLink);
 function scanLegacy(){
   // Include arbitrary wrapper tags, split SVG/text labels, and the distinctive old subtitle.
   const elements=Array.from(document.body.querySelectorAll('*')).filter(e=>!e.closest('script,style,template,noscript,.ice-r22-hide')&&above(e));
   const matches=elements.filter(e=>{if(!safe(e))return false;const t=textOf(e);return brandText(t)||tagline(t);});
   // Prefer a complete banner with both signatures. A subtitle alone must be exact;
   // do not hide a mixed container just because it has an incidental reference.
   const eligible=matches.filter(e=>{const t=textOf(e),plain=compact(e.innerText||e.textContent);if(brandText(t))return tagline(t)||plain==='PORTSECASTRANEXUS'||e.matches('header,nav,[role="banner"],a')||!plain;return plain==='NETWORKSECURITYCONTROLCENTER'||tagline(t)&&e.matches('header,nav,[role="banner"]');});
   for(const e of eligible)if(!eligible.some(p=>p!==e&&p.contains(e)))hide(e);
   // If the brand consists of separate labels in a shared header with unrelated
   // controls, preserve the controls and hide just those labels.
   for(const e of elements){if(!safe(e)||hidden(e))continue;const t=compact(e.innerText||e.textContent);if(['PORTSECASTRANEXUS','NETWORKSECURITYCONTROLCENTER'].includes(t))hide(e);}
   // Collapse a decorative wrapper left empty after hiding its labels, without
   // touching containers that include search/results or unrelated controls.
   for(const e of eligible){let p=e.parentElement;while(p&&safe(p)&&!hidden(p)){
     const children=Array.from(p.children);const direct=Array.from(p.childNodes).filter(n=>n.nodeType===3).map(n=>n.textContent).join('').trim();
     if(direct||children.some(c=>!hidden(c)&&!c.matches('script,style,svg,img,i,[aria-hidden="true"]')&&!(!c.textContent.trim()&&!c.querySelector('a,button,input,select,table'))))break;
     hide(p);p=p.parentElement;
   }}
   // R22: the old brand can be hidden in a nested flex/header wrapper with a
   // fixed height. Walk from the hidden brand itself (not just visible matches).
   // Collapse only wrappers above the search, with no remaining visible content.
   const protectedNodes='form,table,dialog,[role="dialog"],input,select,textarea,button,[role="button"],[data-action],[data-token]';
   function hasVisibleContent(e){
     if(hidden(e)||e.matches('script,style,template,noscript'))return false;
     if(e.matches(protectedNodes+',a[href],iframe,video,canvas'))return true;
     if(e.matches('img,svg,i,[aria-hidden="true"]'))return false;
     if(Array.from(e.childNodes).some(n=>n.nodeType===3&&n.textContent.trim()))return true;
     return Array.from(e.children).some(hasVisibleContent);
   }
   const seeds=Array.from(document.querySelectorAll('.ice-r22-hide')).filter(e=>above(e)&&(brandText(textOf(e))||tagline(textOf(e))));
   for(const e of seeds){
     for(let p=e.parentElement;p&&above(p)&&!hidden(p);p=p.parentElement){
       if(!p.matches('header,nav,div,section,aside,article,[role="banner"]')||p.querySelector('form,table,dialog,[role="dialog"],input:not([type="hidden"]),select,textarea,[data-action],[data-token]'))break;
       if(hasVisibleContent(p))break;
       hide(p);
     }
   }
 }
 scanLegacy();
 // Clear is a search-form UI control, not a port operation; leave original node and handlers intact.
 for(const e of f.querySelectorAll('button,a,input[type="button"],input[type="reset"],input[type="submit"]'))if(norm(e.tagName==='INPUT'?e.value:e.textContent)==='ОЧИСТИТЬ')hide(e);
 const site=f.querySelector('select[name="site"]'),mac=f.querySelector('input[name="mac"]');
 const submits=Array.from(f.querySelectorAll('button,input[type="submit"]')).filter(e=>e.type==='submit'&&!e.closest('.ice-r22-hide'));
 f.classList.add('ice-r22-native-form');
 // A legacy panel surrounding only the search form gets the same glass treatment.
 const frame=f.parentElement;
 if(frame&&frame!==document.body&&frame.matches('div,section')&&Array.from(frame.children).every(e=>e===f||e.matches('.ice-r22-hide,script,style,input[type="hidden"]'))&&!Array.from(frame.childNodes).some(n=>n.nodeType===3&&n.textContent.trim())){frame.classList.add('ice-r22-search-frame');f.classList.add('ice-r22-inside-frame');}
 for(const e of [site,mac])e.classList.add('ice-r22-search-control');
 if(submits.length===1){const submit=submits[0];submit.classList.add('ice-r22-submit');
   // Grid only if three distinct direct child branches contain the original controls, with no other visible content.
   let grid=site.parentElement;while(grid!==f&&(!grid.contains(mac)||!grid.contains(submit)))grid=grid.parentElement;
   const branch=e=>{while(e.parentElement!==grid)e=e.parentElement;return e;};const cells=[site,mac,submit].map(branch);
   const other=Array.from(grid.children).filter(e=>!cells.includes(e));
   const inert=e=>e.matches('input[type="hidden"],script,style,.ice-r22-hide')||(!e.matches('input,button,a,select,textarea,[role="button"]')&&Array.from(e.children).length>0&&Array.from(e.children).every(c=>c.matches('.ice-r22-hide,input[type="hidden"],script,style'))&&!Array.from(e.childNodes).some(n=>n.nodeType===3&&n.textContent.trim()));
   if(new Set(cells).size===3&&other.every(inert)){
     for(const e of other)if(!e.matches('input[type="hidden"],script,style'))hide(e);
     grid.classList.add('ice-r22-search-grid');for(const e of cells)e.classList.add('ice-r22-search-cell');
   }
 }
 // Runtime inline important properties win over later legacy stylesheet overlays,
 // including old inline !important backgrounds. Do not replace or move any native control.
 const set=(e,props)=>{for(const [k,v] of Object.entries(props))if(e.style.getPropertyValue(k)!==v||e.style.getPropertyPriority(k)!=='important')e.style.setProperty(k,v,'important');};
 const panel={'background':"url('/static/portsec2-ice-shield-r22/frost.webp') left top/150px 112px no-repeat, linear-gradient(155deg,rgba(77,184,224,.13),rgba(6,39,61,.16) 48%,rgba(24,113,156,.15))",'border':'1.5px solid #a4efff','border-radius':'26px','box-shadow':'0 0 20px #36cfff66, inset 0 0 21px #63dfff5e, inset 0 1px 2px #e6fcff9c','padding':'clamp(16px,2.4vw,36px)','box-sizing':'border-box','margin':'0 0 2.65vh'};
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
 // Style result surfaces and original actions; never rebuild result HTML or dispatch actions.
 const resultActions='button,input[type="submit"],input[type="button"],a.btn,a.button,[role="button"]';
 const inDialog=e=>!!e.closest('dialog,[role="dialog"],[aria-modal="true"],.modal,.modal-overlay,.modal-backdrop');
 const resultSide=e=>!h.contains(e)&&!outer.contains(e)&&!e.contains(outer)&&!e.closest('#ice-r22-empty')&&!before(e)&&!inDialog(e);
 const clearSurface=e=>{e.classList.add('ice-r22-result-surface');set(e,{'background':'transparent','backdrop-filter':'none','-webkit-backdrop-filter':'none','box-shadow':'none'});};
 function paintResults(){
   for(const e of document.querySelectorAll('table,article,.card,.panel,.result-card,.results,.table-wrap,.table-container,'+resultActions)){
     if(!resultSide(e))continue;
     if(e.matches(resultActions)){
       e.classList.add('ice-r22-result-action');
       // Match the search button finish without changing layout, size or disabled state.
       const props={};for(const k of ['background','border','border-radius','box-shadow','color','font-weight'])props[k]=submitStyle[k];set(e,props);
     }else clearSurface(e);
     for(let p=e.parentElement;p&&p!==document.body&&p!==document.documentElement;p=p.parentElement){
       if(p===outer||h.contains(p)||p.contains(h)||inDialog(p))break;
       if(p.matches('div,section,article,main,table,thead,tbody,tfoot,tr,td,th,fieldset'))clearSurface(p);
     }
     if(e.matches('table'))for(const cell of e.querySelectorAll('thead,tbody,tfoot,tr,th,td'))if(!inDialog(cell))clearSurface(cell);
   }
 }
 function paint(){set(outer,panel);for(let e=f;e!==outer;e=e.parentElement)set(e,plain);set(site,control);set(mac,control);if(submits.length===1)set(submits[0],submitStyle);paintResults();}
 paint();window.addEventListener('load',paint,{once:true});setTimeout(paint,350);setTimeout(paint,1200);
 const empty=document.getElementById('ice-r22-empty');
 if(empty){const msg='Выберите объект и введите MAC';for(const e of document.querySelectorAll('p,div,span'))if(!empty.contains(e)&&!e.contains(empty)&&!f.contains(e)&&e.children.length===0&&e.textContent.trim()===msg)hide(e);outer.insertAdjacentElement('afterend',empty);empty.hidden=false;}
 document.body.insertBefore(h,document.body.firstChild);document.documentElement.classList.add('ice-r22');h.hidden=false;
 // A legacy overlay can be appended after DOMContentLoaded; watch content changes, not clock ticks.
 let queued=false;const schedule=()=>{if(queued)return;queued=true;requestAnimationFrame(()=>{queued=false;scanLegacy();paintResults();});};
 const observer=new MutationObserver(records=>{if(records.some(r=>!h.contains(r.target)&&!(r.target.nodeType===1&&r.target.closest('.ice-r22-hide'))))schedule();});
 observer.observe(document.body,{childList:true,subtree:true,characterData:true});
 window.addEventListener('load',schedule,{once:true});[100,500,1500,3500].forEach(ms=>setTimeout(schedule,ms));schedule();
 const t=document.getElementById('ice-r22-time'),d=document.getElementById('ice-r22-date');function clock(){const n=new Date();t.textContent=n.toLocaleTimeString('ru-RU',{hour12:false});t.dateTime=n.toISOString();if(d)d.textContent=n.toLocaleDateString('ru-RU');}clock();setInterval(clock,1000);
 }if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();})();
