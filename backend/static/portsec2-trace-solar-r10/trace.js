(function(){'use strict';
  function boot(){
    const $=id=>document.getElementById(id), view=$('ts-r10'), data=$('ts-data');
    if(!view||!data) return;
    // The existing form is the only form that actually submits to Flask. Preserve hidden inputs, validation, handlers and CSRF.
    const originals=Array.from(document.querySelectorAll('form')).filter(f=>!view.contains(f)&&f.method.toLowerCase()==='post'&&f.querySelector('select[name="site"]')&&f.querySelector('input[name="mac"]'));
    if(originals.length!==1) return;
    const old=originals[0], oldSite=old.querySelector('select[name="site"]'), oldMac=old.querySelector('input[name="mac"]');
    const submitters=Array.from(old.querySelectorAll('button[type="submit"],input[type="submit"],button:not([type])')).filter(b=>b.form===old);
    if(submitters.length!==1) return;
    const originalSubmit=submitters[0], mirror=$('ts-site'), query=$('ts-query'), form=$('ts-query-form'), submit=$('ts-submit');
    const msg=$('ts-message'), match=$('ts-matches'), legacy=$('ts-legacy'), returnButton=$('ts-return'), toast=$('ts-toast');
    if(!mirror||!query||!form||!submit||!msg||!match||!legacy||!returnButton||!toast) return;
    // Do not expose the new view if its style or assets were blocked by CSP.
    if(getComputedStyle(view).position!=='fixed') return;
    if(!oldSite.options.length) return;
    for(const o of oldSite.options){const n=document.createElement('option');n.value=o.value;n.textContent=o.textContent;n.disabled=o.disabled;mirror.appendChild(n);}
    mirror.value=oldSite.value;query.value=oldMac.value;mirror.disabled=oldSite.disabled;query.disabled=oldMac.disabled;submit.disabled=originalSubmit.disabled||oldMac.disabled;
    const rows=Array.from(data.querySelectorAll('[data-row]')).map(x=>x.dataset);
    const fallback='Нет данных', prefix='/static/portsec2-trace-solar-r10/';
    let toastTimer=0, busy=false, originalOverflow='', priorFocus=null;const covered=[];
    function notify(s){toast.textContent=s;toast.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>{toast.hidden=true;},1600);}
    async function copy(v){
      try{if(navigator.clipboard&&navigator.clipboard.writeText){await navigator.clipboard.writeText(v);notify('Скопировано');return;}}catch(e){}
      const a=document.createElement('textarea');a.value=v;a.setAttribute('readonly','');a.style.cssText='position:fixed;left:0;top:0;opacity:0;';view.appendChild(a);a.select();let ok=false;try{ok=document.execCommand('copy');}catch(e){}a.remove();notify(ok?'Скопировано':'Не удалось скопировать');
    }
    function values(id,entries,asset){
      const tile=view.querySelector('[data-id="'+id+'"]'), container=tile.querySelector('.trace-values');
      if(asset)tile.querySelector('img').src=prefix+asset;
      while(container.firstChild)container.removeChild(container.firstChild);
      const present=entries.filter(x=>x&&x.v&&x.v!=='—'&&x.v!=='-');
      if(!present.length)present.push({v:fallback,copy:false});
      for(const x of present){const b=document.createElement('button');b.type='button';b.className='trace-value';b.textContent=x.v;b.disabled=x.copy===false;b.title=b.disabled?'Нет подтверждённых данных':'Клик — копировать';if(x.kind)b.dataset.kind=x.kind;if(!b.disabled)b.addEventListener('click',()=>copy(x.v));container.appendChild(b);}
    }
    const clean=x=>{const t=(x||'').trim();return /^(?:-|—|n\/a|none|null|unknown|нет данных)$/i.test(t)?'':t;};
    const v=x=>({v:clean(x)});
    const uniq=a=>a.filter((x,i)=>x.v&&a.findIndex(y=>y.v===x.v)===i);
    function render(r){
      if(!r){['site','core','switch','device','port','mac','vlan','vendor','status','seen'].forEach(k=>values(k,[],k==='device'?'unknown.svg':k==='status'?'neutralStatus.svg':undefined));return;}
      values('site',[v(r.siteLabel)]);
      // host is the core query source. Never substitute client IP for it.
      values('core',[v(r.host),v(r.switch&&r.row==='l2'?r.switch:'')]);
      values('switch',uniq([v(r.switchName),v(r.switchIp)]));
      values('device',[v(r.ip),{v:'Тип не определён',copy:false}],'unknown.svg'); // No confirmed hostname or endpoint type in the current backend.
      let port='';
      if(clean(r.switchIp)||clean(r.switchName)) port=clean(r.endpointPort)||clean(r.l2Port)||'';
      // A raw source port is not necessarily the endpoint's port. Preserve the raw legacy result without relabelling it.
      if(port)values('port',[v(port)]);else if(r.port||r.l2Port||r.l3Interface)values('port',[v(r.port||r.l2Port||r.l3Interface),{v:'На источнике',copy:false}]);else values('port',[]);
      values('mac',[v(r.mac)]); let vl=clean(r.vlan);if(!vl&&clean(r.mac)&&clean(r.host)){const same=Array.from(new Set(rows.filter(x=>x.mac===r.mac&&x.host===r.host&&x.siteLabel===r.siteLabel).map(x=>clean(x.vlan)).filter(Boolean)));if(same.length===1)vl=same[0];}values('vlan',[v(vl)]);
      values('vendor',[],'genericVendor.svg');
      values('status',[{v:r.row==='l2'?'L2 · частично':'Найдено',copy:true,kind:r.row==='l2'?'negative':'positive'}],r.row==='l2'?'neutralStatus.svg':'status.webp');
      values('seen',[]);
    }
    for(let i=0;i<rows.length;i++){const r=rows[i],o=document.createElement('option');o.value=String(i);o.textContent=(i+1)+' · '+(r.ip||r.mac||'Совпадение')+(r.row==='l2'?' · L2':'')+(r.host?' · '+r.host:'');match.appendChild(o);}
    match.hidden=rows.length<2;match.addEventListener('change',()=>render(rows[Number(match.value)]));render(rows[0]);
    const failed=Number(data.dataset.failed)||0, checked=Number(data.dataset.checked)||0;
    if(data.dataset.error==='1')msg.textContent='Ошибка поиска · исходный вывод содержит детали';
    else if(data.dataset.searched==='1')msg.textContent='Совпадений: '+rows.length+' · проверено: '+checked+(failed?' · ошибок: '+failed:'')+(!rows.length&&failed?' · поиск неполный':'');
    else msg.textContent='Введите IP или MAC';
    function show(){originalOverflow=document.body.style.overflow;priorFocus=document.activeElement;view.hidden=false;returnButton.hidden=true;document.body.style.overflow='hidden';for(const el of document.body.children){if(el===view||el.contains(view)||el===returnButton||['SCRIPT','STYLE','LINK','TEMPLATE'].includes(el.tagName))continue;covered.push([el,el.hasAttribute('inert'),el.getAttribute('aria-hidden')]);el.setAttribute('inert','');el.setAttribute('aria-hidden','true');}query.focus({preventScroll:true});}
    function hide(){view.hidden=true;returnButton.hidden=false;document.body.style.overflow=originalOverflow;for(const [el,inert,aria] of covered.splice(0)){if(!inert)el.removeAttribute('inert');if(aria===null)el.removeAttribute('aria-hidden');else el.setAttribute('aria-hidden',aria);}if(priorFocus&&priorFocus!==document.body&&!view.contains(priorFocus))priorFocus.focus();else returnButton.focus();}
    legacy.addEventListener('click',hide);returnButton.addEventListener('click',show);
    form.addEventListener('submit',e=>{
      e.preventDefault();if(busy||submit.disabled)return;
      const q=query.value.trim();if(!q){query.focus();return;}
      // Preserve the server's own IP/MAC normalization and authorization. No new AJAX endpoints.
      if(oldSite.value!==mirror.value){oldSite.value=mirror.value;oldSite.dispatchEvent(new Event('change',{bubbles:true}));}
      oldMac.value=q;oldMac.dispatchEvent(new Event('input',{bubbles:true}));oldMac.dispatchEvent(new Event('change',{bubbles:true}));
      if(!old.checkValidity()){hide();old.reportValidity();return;}
      busy=true;msg.textContent='Поиск…';submit.disabled=true;
      try{if(typeof old.requestSubmit==='function')old.requestSubmit(originalSubmit);else originalSubmit.click();}catch(e){busy=false;submit.disabled=false;hide();notify('Используйте исходную форму');}
    });
    window.addEventListener('pageshow',()=>{busy=false;submit.disabled=originalSubmit.disabled||oldMac.disabled;});
    function clock(){const n=new Date();$('ts-time').textContent=n.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});$('ts-date').textContent=n.toLocaleDateString('ru-RU',{day:'numeric',month:'short',year:'numeric'});}
    clock();setInterval(clock,1000);show();
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();
})();
