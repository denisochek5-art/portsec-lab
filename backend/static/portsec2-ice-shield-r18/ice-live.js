(function(){'use strict';function boot(){
 if(location.pathname!=='/port-shield')return;
 const h=document.getElementById('ice-r18-header');if(!h)return;
 const forms=Array.from(document.querySelectorAll('form')).filter(f=>f.method.toLowerCase()==='post'&&f.querySelector('select[name="site"]')&&f.querySelector('input[name="mac"]'));
 if(forms.length!==1)return;
 const f=forms[0]; const u=new URL(f.getAttribute('action')||location.href,location.href);if(u.origin!==location.origin||u.pathname!=='/port-shield')return;
 const before=e=>!!(e.compareDocumentPosition(f)&Node.DOCUMENT_POSITION_FOLLOWING)&&!e.contains(f)&&!f.contains(e)&&!h.contains(e);
 const norm=s=>s.toUpperCase().replace(/[^A-ZА-ЯЁ0-9]+/g,' ').trim();
 // Only hide exact old navigation links before the search form. Never hide operational controls or result rows.
 for(const a of document.querySelectorAll('a[href]')){if(!before(a))continue;const label=norm(a.textContent);let url;try{url=new URL(a.getAttribute('href'),location.href);}catch(e){continue;}if(url.origin!==location.origin||url.search||url.hash)continue;
 const home=url.pathname==='/'&&['PORTSEC','PORT SECURITY','НА ГЛАВНУЮ','ГЛАВНАЯ','ВЫХОД','PORT SHIELD'].includes(label);
 const map=url.pathname==='/switch-map'&&['SWITCH MAP','NETWORK ATLAS'].includes(label);
 const audit=url.pathname==='/audit'&&['ЖУРНАЛ','AUDIT','ЖУРНАЛ ДЕЙСТВИЙ'].includes(label);
 const intel=['INTEL','PENTIUM','INTEL PENTIUM'].includes(label);
 if(home||map||audit||intel)a.classList.add('ice-r18-hide');}
 for(const e of document.querySelectorAll('h1,h2'))if(before(e)&&!e.querySelector('a,button,input,select')&&['PORT SHIELD','PORTSEC','PORT SECURITY'].includes(norm(e.textContent)))e.classList.add('ice-r18-hide');
 f.classList.add('ice-r18-native-form');
 const empty=document.getElementById('ice-r18-empty');
 if(empty){
   // Only decorate the initial, non-searched state. Never conceal a result, warning or action.
   const msg='Выберите объект и введите MAC';
   for(const e of document.querySelectorAll('p,div,span')){
     if(!empty.contains(e)&&!e.contains(empty)&&!f.contains(e)&&e.children.length===0&&e.textContent.trim()===msg)e.classList.add('ice-r18-hide');
   }
   f.insertAdjacentElement('afterend',empty);empty.hidden=false;
 }
 document.body.insertBefore(h,document.body.firstChild);document.documentElement.classList.add('ice-r18');h.hidden=false;
 const t=document.getElementById('ice-r18-time'),d=document.getElementById('ice-r18-date');function clock(){const n=new Date();t.textContent=n.toLocaleTimeString('ru-RU',{hour12:false});t.dateTime=n.toISOString();if(d)d.textContent=n.toLocaleDateString('ru-RU');}clock();setInterval(clock,1000);
 }if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();})();
