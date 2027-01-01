(function(){'use strict';function boot(){
 if(location.pathname!=='/port-shield')return;
 const h=document.getElementById('ice-r19-header');if(!h)return;
 const forms=Array.from(document.querySelectorAll('form')).filter(f=>f.method.toLowerCase()==='post'&&f.querySelector('select[name="site"]')&&f.querySelector('input[name="mac"]'));
 if(forms.length!==1)return;
 const f=forms[0]; const u=new URL(f.getAttribute('action')||location.href,location.href);if(u.origin!==location.origin||u.pathname!=='/port-shield')return;
 const brand=h.querySelector('.ice-r19-brand');const home=new URL('/',location.origin).href;
 // The old HTML wrapper can rewrite literal href="/". Reassert an absolute same-origin URL after render.
 brand.setAttribute('href',home);brand.removeAttribute('target');
 window.addEventListener('click',function(e){if(!brand.contains(e.target)||e.button!==0||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;e.preventDefault();e.stopImmediatePropagation();location.assign(home);},true);
 const before=e=>!!(e.compareDocumentPosition(f)&Node.DOCUMENT_POSITION_FOLLOWING)&&!e.contains(f)&&!f.contains(e)&&!h.contains(e);
 const norm=s=>String(s||'').toUpperCase().replace(/[^A-ZА-ЯЁ0-9]+/g,' ').trim();
 const hide=e=>{e.classList.add('ice-r19-hide');e.style.setProperty('display','none','important');};
 for(const a of document.querySelectorAll('a[href]')){if(!before(a))continue;const label=norm(a.textContent);let url;try{url=new URL(a.getAttribute('href'),location.href);}catch(e){continue;}if(url.origin!==location.origin||url.search||url.hash)continue;
 const oldhome=['/','/port-shield'].includes(url.pathname)&&['PORTSEC','PORT SECURITY','НА ГЛАВНУЮ','ГЛАВНАЯ','ВЫХОД','PORT SHIELD'].includes(label);
 const map=url.pathname==='/switch-map'&&['SWITCH MAP','NETWORK ATLAS'].includes(label);
 const audit=url.pathname==='/audit'&&['ЖУРНАЛ','AUDIT','ЖУРНАЛ ДЕЙСТВИЙ'].includes(label);
 const intel=['INTEL','PENTIUM','INTEL PENTIUM'].includes(label);
 if(oldhome||map||audit||intel)hide(a);}
 for(const e of document.querySelectorAll('h1,h2'))if(before(e)&&!e.querySelector('a,button,input,select')&&['PORT SHIELD','PORTSEC','PORT SECURITY'].includes(norm(e.textContent)))hide(e);
 // Remove only the pre-search old brand and optional exact subtitle, not an arbitrary container.
 const brandText=s=>['PORTSECASTRANEXUS','PORTSECASTRANEXUSNETWORKSECURITYCONTROLCENTER'].includes(norm(s).replace(/ /g,''));
 const shownText=e=>e.innerText||e.textContent;
 const visibleControl=e=>Array.from(e.querySelectorAll('a[href],button,input,select,textarea,form,[role="button"]')).some(c=>!c.closest('.ice-r19-hide')&&!(c.tagName==='A'&&brandText(shownText(c))));
 for(const e of Array.from(document.querySelectorAll('header,nav,div,section,a,h1,h2,p,span')).filter(e=>before(e)&&brandText(shownText(e))&&!visibleControl(e))){
   let top=e;while(top.parentElement&&before(top.parentElement)&&brandText(shownText(top.parentElement))&&!visibleControl(top.parentElement))top=top.parentElement;hide(top);
 }
 // Clear is a search-form UI control, not a port operation; leave original node and handlers intact.
 for(const e of f.querySelectorAll('button,a,input[type="button"],input[type="reset"],input[type="submit"]'))if(norm(e.tagName==='INPUT'?e.value:e.textContent)==='ОЧИСТИТЬ')hide(e);
 const site=f.querySelector('select[name="site"]'),mac=f.querySelector('input[name="mac"]');
 const submits=Array.from(f.querySelectorAll('button,input[type="submit"]')).filter(e=>e.type==='submit'&&!e.closest('.ice-r19-hide'));
 f.classList.add('ice-r19-native-form');
 // A legacy panel surrounding only the search form gets the same glass treatment.
 const frame=f.parentElement;
 if(frame&&frame!==document.body&&frame.matches('div,section')&&Array.from(frame.children).every(e=>e===f||e.matches('.ice-r19-hide,script,style,input[type="hidden"]'))&&!Array.from(frame.childNodes).some(n=>n.nodeType===3&&n.textContent.trim())){frame.classList.add('ice-r19-search-frame');f.classList.add('ice-r19-inside-frame');}
 for(const e of [site,mac])e.classList.add('ice-r19-search-control');
 if(submits.length===1){const submit=submits[0];submit.classList.add('ice-r19-submit');
   // Grid only if three distinct direct child branches contain the original controls, with no other visible content.
   let grid=site.parentElement;while(grid!==f&&(!grid.contains(mac)||!grid.contains(submit)))grid=grid.parentElement;
   const branch=e=>{while(e.parentElement!==grid)e=e.parentElement;return e;};const cells=[site,mac,submit].map(branch);
   const other=Array.from(grid.children).filter(e=>!cells.includes(e));
   const inert=e=>e.matches('input[type="hidden"],script,style,.ice-r19-hide')||(!e.matches('input,button,a,select,textarea,[role="button"]')&&Array.from(e.children).length>0&&Array.from(e.children).every(c=>c.matches('.ice-r19-hide,input[type="hidden"],script,style'))&&!Array.from(e.childNodes).some(n=>n.nodeType===3&&n.textContent.trim()));
   if(new Set(cells).size===3&&other.every(inert)){
     for(const e of other)if(!e.matches('input[type="hidden"],script,style'))hide(e);
     grid.classList.add('ice-r19-search-grid');for(const e of cells)e.classList.add('ice-r19-search-cell');
   }
 }
 const empty=document.getElementById('ice-r19-empty');
 if(empty){const msg='Выберите объект и введите MAC';for(const e of document.querySelectorAll('p,div,span'))if(!empty.contains(e)&&!e.contains(empty)&&!f.contains(e)&&e.children.length===0&&e.textContent.trim()===msg)hide(e);(f.classList.contains('ice-r19-inside-frame')?frame:f).insertAdjacentElement('afterend',empty);empty.hidden=false;}
 document.body.insertBefore(h,document.body.firstChild);document.documentElement.classList.add('ice-r19');h.hidden=false;
 const t=document.getElementById('ice-r19-time'),d=document.getElementById('ice-r19-date');function clock(){const n=new Date();t.textContent=n.toLocaleTimeString('ru-RU',{hour12:false});t.dateTime=n.toISOString();if(d)d.textContent=n.toLocaleDateString('ru-RU');}clock();setInterval(clock,1000);
 }if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();})();
