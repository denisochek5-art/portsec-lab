"""ACTIONS-136 SET STICKY preview; deliberately no write API."""
import portsec_device_profiles as device_profiles
import ipaddress
import re
import json
import subprocess
import sys
import threading
from pathlib import Path
from flask import jsonify, render_template_string, request

SCAN_LOCK=threading.Lock()
PAGE=r'''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SET STICKY</title><style>
*{box-sizing:border-box}html{color-scheme:dark}body{margin:0;background:#04101c;color:#e8f4ff;font:14px system-ui,sans-serif}button,select,input{font:inherit;color:inherit}button,a,select,input[type=search]{background:#10283c;border:1px solid #305c79;border-radius:7px;padding:9px 10px;color:#e8f4ff;text-decoration:none}button{cursor:pointer}button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible,a:focus-visible,select:focus-visible,input:focus-visible{outline:2px solid #26e5ff;outline-offset:2px}.primary{border-color:#1bdcf8;background:#07526c;box-shadow:0 0 12px #12b6e644}.topbar{min-height:62px;background:#071b2a;border-bottom:1px solid #28627a;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 18px}.brand{font-size:20px;font-weight:750;letter-spacing:.04em}.brand span{color:#27e6ee}.topnav{display:flex;gap:8px;align-items:center}.activeNav{color:#6af5ff;border-color:#26c8e6}.shell{display:grid;grid-template-columns:220px minmax(0,1fr) 280px;gap:10px;padding:10px;max-width:1920px;margin:auto;align-items:start}.side,.maincol,.rightcol{min-width:0}.panel{border:1px solid #285a76;border-radius:10px;background:linear-gradient(145deg,#0b2234,#081724);padding:12px;margin-bottom:10px;min-width:0}.side .panel{padding:12px}.side h2{font-size:19px;margin:0 0 14px}.stickyTitle{display:block;border:1px solid #70f048;box-shadow:0 0 12px #59ec4750;color:#b1ff81;padding:11px;text-align:center;font-weight:750;border-radius:8px;margin:12px 0}.side label{display:block;margin:9px 0;line-height:1.4}.side select{width:100%;margin:5px 0 9px}.side input[type=radio]{accent-color:#20d9eb}.actions{display:grid;gap:8px;margin-top:14px}.actions button{width:100%}.hint{color:#9bb4c8;font-size:12px;line-height:1.5}.titlebar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}h1{font-size:22px;margin:0;color:#e8f4ff}h2{font-size:16px;margin:0 0 10px}h3{font-size:14px;margin:0 0 8px}.mode{border:1px solid #345c75;border-radius:5px;padding:5px 8px;color:#e0bb76;font-size:12px}.tabs{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0 0}.tabs button{flex:1 1 auto;white-space:nowrap;font-size:12px}.tabs button[aria-pressed=true]{background:#07516b;color:#78f5ff;border-color:#1edff7;box-shadow:0 0 10px #21b4da44}.summary{font-size:12px;color:#b9d5e7;margin:0 0 8px;overflow-wrap:anywhere}.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}.metric{min-width:0;border:1px solid #315c75;background:#0a2032;border-radius:8px;padding:11px 8px;color:#b4cadd;font-size:12px;overflow-wrap:anywhere}.metric b{display:block;color:#f4faff;font-size:25px;font-variant-numeric:tabular-nums;margin-top:5px}.metric[data-k=up] b,.metric[data-k=ready] b{color:#6bf68e}.metric[data-k=unverified] b{color:#ffd36b}.vendorGrid{display:grid;grid-template-columns:minmax(160px,.75fr) minmax(0,1.6fr);gap:10px;margin-top:10px}.vendorCard{min-width:0;border:1px solid #2c536d;background:#081d2e;border-radius:8px;padding:10px}.chartBody{display:flex;align-items:center;justify-content:center;gap:12px;flex-wrap:wrap}.ring{display:grid;place-items:center;width:118px;height:118px;border-radius:50%;background:#26394c;flex:none}.ringCenter{display:grid;place-content:center;text-align:center;background:#081d2e;border-radius:50%;width:88px;height:88px;font-size:10px;color:#b9d5e7}.ringCenter b{font-size:23px;color:#fff}.legend div{display:flex;align-items:center;gap:6px;font-size:12px;margin:6px 0;overflow-wrap:anywhere}.legend i{width:10px;height:10px;border-radius:50%;flex:none}.scroll{overflow:auto;max-height:420px;max-width:100%;border:1px solid #24455c;border-radius:6px}table{width:100%;border-collapse:collapse;white-space:nowrap;font-size:12px}th,td{text-align:left;padding:8px;border-bottom:1px solid #234153;border-right:1px solid #1d394b}th{position:sticky;top:0;background:#15354a;color:#d5e8f5;z-index:1}td:last-child,th:last-child{border-right:0}tr:nth-child(even){background:#0d2435}.ready{color:#74ed9a}.excluded{color:#b7c5d4}.unverified{color:#ffd08a}#results table{min-width:1200px}#results th,#results td{padding:7px 6px}#results td:first-child{white-space:normal;min-width:125px;max-width:150px}#results td:nth-child(3){white-space:nowrap}.vendorTable th,.vendorTable td{white-space:normal;padding:6px 4px;font-size:11px;overflow-wrap:normal}.vendorTable table{min-width:330px}#results td:nth-child(9){white-space:normal;min-width:190px;max-width:300px}#devices table{min-width:750px}.tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:9px}.tools h2{margin:0 auto 0 0}.tools select,.tools input{max-width:100%;min-width:0}.tools input{flex:1 1 180px}.pagination{display:flex;align-items:center;justify-content:flex-end;gap:8px;flex-wrap:wrap;margin-top:10px}.pagination label{margin-right:auto}.pagination button{padding:6px 12px}.rightcol pre{font:12px/1.55 Consolas,monospace;min-height:210px;max-height:510px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;background:#040e19;border:1px solid #24465d;border-radius:6px;padding:10px;color:#98e8c2;margin:0}.rightcol details{border:1px solid #2d5169;border-radius:7px;padding:9px;margin:8px 0;background:#0d2638}.rightcol summary{cursor:pointer;font-weight:650}.rightcol code{display:block;font:11px/1.6 Consolas,monospace;overflow-wrap:anywhere;margin-top:7px;color:#b1c6d7}.side .policy{color:#b7cbd9;font-size:12px;line-height:1.5;margin:8px 0}.policy span{color:#66e6ef}.notice{color:#ffd38b}[hidden]{display:none!important}
@media(min-width:1550px){.metrics{grid-template-columns:repeat(8,minmax(0,1fr))}}@media(max-width:1190px){.shell{grid-template-columns:190px minmax(0,1fr)}.rightcol{grid-column:2}.vendorGrid{grid-template-columns:1fr}.rightcol{display:grid;grid-template-columns:1fr 1fr;gap:10px}}@media(max-width:760px){.shell{grid-template-columns:minmax(0,1fr)}.rightcol{grid-column:auto;display:block}.topbar{align-items:flex-start;flex-wrap:wrap}.topnav{flex-wrap:wrap}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.side .actions{grid-template-columns:1fr 1fr}}@media(max-width:350px){.shell{padding:6px}.panel{padding:8px}.tabs button{white-space:normal}.pagination{justify-content:flex-start}}
</style></head><body>
<header class="topbar"><div class="brand">PORTSEC <span>// ASTRA</span></div><nav class="topnav"><a href="/switch-map?site={{ selected_site|urlencode }}" class="activeNav">← SWITCH MAP</a></nav></header>
<div class="shell"><aside class="side"><section class="panel"><h2>SWITCH MAP</h2><div class="stickyTitle">SET STICKY</div><h3>Охват</h3><label><input type="radio" name="scope" value="one" checked> Один коммутатор</label><label><input type="radio" name="scope" value="site"> Весь объект</label><label><input type="radio" name="scope" value="all"> Все объекты</label><label for="site">Объект</label><select id="site" aria-label="Объект">{% for site in sites %}<option value="{{site}}" {% if site==selected_site %}selected{% endif %}>{{site}}</option>{% endfor %}</select><select id="host" aria-label="Коммутатор"></select><div class="actions"><button class="primary" id="scan">Проверить</button><button disabled title="Запись включается после испытания">Применить</button></div><h3>Условия допуска</h3><div class="policy"><span>✓</span> Только свободные DOWN-порты<br><span>✓</span> Защита уже настроена<br><span>✓</span> Без существующих MAC<br><span>✓</span> Лимит MAC = 1<br><span>✓</span> Исключить транки и LAG</div><p class="hint">Условия обязательны, отключить их нельзя. Правила допуска Cisco неизменны. Extreme и Huawei — исследование, не кандидаты на запись.</p><p class="hint">ACTIONS-136 · Только проверка</p></section></aside>
<main class="maincol"><section class="panel"><div class="titlebar"><h1>SET STICKY</h1><span class="mode">Исследование · без изменений</span></div><div class="tabs"><button data-view="summary" aria-pressed="true">Сводка</button><button data-view="devices">По коммутаторам</button><button data-view="ports">По портам</button><button data-view="excluded">Исключения</button><button data-view="log">Журнал команд</button><button id="export" disabled>Отчёт CSV</button></div></section>
<section class="panel" data-panel="summary"><div id="summary" class="summary" aria-live="polite">Проверка ещё не запускалась</div><div class="metrics" id="metrics"></div><div class="vendorGrid"><div class="vendorCard"><h3>По производителям</h3><div class="chartBody"><div id="ring" class="ring"><div class="ringCenter"><b id="ringTotal">—</b>выбрано</div></div><div class="legend" id="legend"></div></div></div><div class="vendorCard vendorTable"><div class="scroll"><table><thead><tr><th>Производитель</th><th>Выбрано</th><th>Опрос OK</th><th>Портов</th><th>DOWN</th><th>Подходят<br>(Cisco)</th><th>Не проверено</th></tr></thead><tbody id="vendorRows"></tbody></table></div></div></div><p class="hint">Диаграмма — выбранные устройства, таблица — полученные результаты. Неопрошенные порты не считаются проверенными.</p></section>
<section class="panel" data-panel="devices"><h2>По коммутаторам</h2><div class="scroll" id="devices"><table><thead><tr><th>Объект / коммутатор</th><th>Производитель</th><th>Статус</th><th>Всего</th><th>UP</th><th>DOWN</th><th>Прочие</th><th>Подходят</th><th>Исключено</th><th>Не проверено</th></tr></thead><tbody id="deviceRows"></tbody></table></div></section>
<section class="panel" data-panel="ports excluded"><div class="tools"><h2>Детализация по портам</h2><input type="search" id="query" placeholder="Поиск: порт, IP, коммутатор…" aria-label="Поиск по отчёту"><select id="filter" aria-label="Фильтр портов"><option value="all">Все порты</option><option value="ready">Подходящие</option><option value="excluded">Исключённые</option><option value="unverified">Не проверенные</option><option value="down">Только DOWN</option></select><select id="vendorFilter" aria-label="Производитель"><option value="all">Все производители</option><option value="cisco">Cisco</option><option value="extreme">Extreme</option><option value="huawei">Huawei</option></select></div><p class="hint">Прочерк — неизвестно или неприменимо. EXOS — MAC security/FDB, не Cisco sticky. Extreme/Huawei не разрешены к записи. Фильтры меняют только отображение.</p><div class="scroll" id="results"><table><thead><tr><th>Объект / коммутатор</th><th>Порт</th><th>Линк</th><th>VLAN</th><th>Строк PS</th><th>Sticky<br>в конфиге</th><th>Sticky<br>фактически</th><th>MAC /<br>лимит</th><th>Решение и причина</th><th>Производитель</th><th>Port Security / режим</th><th>Исходное состояние</th><th>Режим порта</th><th>EXOS learned / locked / blackholed</th><th>Secure MAC обнаружено</th><th>Static MAC обнаружено</th></tr></thead><tbody id="rows"></tbody></table></div><div class="pagination"><label>Показывать <select id="pageSize"><option>12</option><option>25</option><option>50</option><option>100</option></select></label><button id="prev" aria-label="Предыдущая страница" disabled>‹</button><span id="pageInfo" aria-live="polite">0 из 0</span><button id="next" aria-label="Следующая страница" disabled>›</button></div></section><section class="panel" data-panel="log" hidden><h2>Журнал команд</h2><p class="hint">Журнал справа пополняется после ответа каждого устройства; отдельные команды в процессе SSH не транслируются.</p></section></main>
<aside class="rightcol"><section class="panel"><h2>Журнал выполнения</h2><pre id="log" role="log">Ожидание проверки...</pre></section><section class="panel"><h2>Справка по производителям</h2><details open><summary>Cisco IOS / IOS XE</summary><code>show interfaces status<br>show running-config interface …<br>show port-security interface …<br>show interfaces … switchport</code></details><details open><summary>Extreme EXOS</summary><code>show ports configuration no-refresh<br>show configuration<br>show fdb<br>show sharing<br>show mac-locking stations<br>show vlan … security</code></details><details open><summary>Huawei VRP</summary><code>display interface brief<br>display current-configuration<br>display port-security<br>display mac-address sticky<br>display mac-address security<br>display port vlan</code></details><p class="hint">Поддержка команд зависит от ПО. Отказы сохраняются в журнале. Extreme detail исключён.</p></section></aside></div><script>
const inventory={{ inventory|tojson }};const site=document.getElementById('site'),host=document.getElementById('host'),scan=document.getElementById('scan'),log=document.getElementById('log'),rows=document.getElementById('rows'),summary=document.getElementById('summary'),metrics=document.getElementById('metrics'),deviceRows=document.getElementById('deviceRows'),filter=document.getElementById('filter');
const vendorFilter=document.getElementById('vendorFilter'),vendorRows=document.getElementById('vendorRows');const vendorNames={cisco:'Cisco',extreme:'Extreme',huawei:'Huawei'};let busy=false,records=[];const exportButton=document.getElementById('export');exportButton.onclick=()=>{if(!records.length||busy)return;const fields=['device','vendor','port','state','raw_state','vlan','security_lines','sticky_configured','sticky_mac','total_mac','maximum','security','violation','mode','learned','locked','blackholed','secure_observed','static_observed','decision','reason'];const quote=x=>{let v=x==null?'':String(x);if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'};const csv=[fields.join(';'),...records.map(p=>fields.map(k=>quote(p[k])).join(';'))].join('\r\n');const url=URL.createObjectURL(new Blob(['\ufeff'+csv],{type:'text/csv;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='set_sticky_report.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}; const names={physical:'Физических портов',up:'UP',down:'DOWN',other:'Другие состояния',examined:'Подробно опрошено',ready:'Подходят (Cisco)',excluded:'Исключено',unverified:'Требуют проверки'};const decisions={ready:'Подходит',excluded:'Исключён',unverified:'Не проверен'};
function mode(){return document.querySelector('[name=scope]:checked').value}function refresh(){const m=mode();site.disabled=busy||m==='all';host.hidden=m!=='one';const old=host.value;host.replaceChildren();for(const d of inventory[site.value]||[]){const o=document.createElement('option');o.value=d.host;o.textContent=d.name+' · '+d.host;host.append(o)}if([...host.options].some(o=>o.value===old))host.value=old;scan.disabled=busy||(m==='one'&&!host.value)}function append(s){log.textContent+='\n'+s;log.scrollTop=log.scrollHeight}site.onchange=refresh;document.querySelectorAll('[name=scope]').forEach(e=>e.onchange=refresh);refresh();
function val(x){return x===undefined||x===null||x===''?'—':String(x)}function addRow(t,values,cls){const tr=document.createElement('tr');if(cls)tr.className=cls;for(const x of values){const td=document.createElement('td');td.textContent=val(x);tr.append(td)}t.append(tr)}
function render(){rows.replaceChildren();const q=document.getElementById('query').value.trim().toLowerCase();const filtered=records.filter(p=>(vendorFilter.value==='all'||p.vendor===vendorFilter.value)&&(filter.value==='all'||(filter.value==='down'?p.state==='notconnect':p.decision===filter.value))&&(!q||[p.device,p.port,p.vendor,p.reason,p.vlan,p.state,p.raw_state].some(v=>String(v??'').toLowerCase().includes(q))));const size=Number(document.getElementById('pageSize').value);const pages=Math.max(1,Math.ceil(filtered.length/size));pageIndex=Math.min(pageIndex,pages-1);for(const p of filtered.slice(pageIndex*size,(pageIndex+1)*size)){addRow(rows,[p.device,p.port,({notconnect:'DOWN',connected:'UP',other:'Прочее'})[p.state]||p.state,p.vlan,p.security_lines,p.sticky_configured,p.sticky_mac,val(p.total_mac)+' / '+val(p.maximum),val(decisions[p.decision])+': '+p.reason,vendorNames[p.vendor]||p.vendor,val(p.security)+' / '+val(p.violation),p.raw_state,p.mode,[p.learned,p.locked,p.blackholed].map(val).join(' / '),p.secure_observed,p.static_observed],p.decision)}document.getElementById('pageInfo').textContent=filtered.length?(pageIndex*size+1)+'–'+Math.min((pageIndex+1)*size,filtered.length)+' из '+filtered.length:'0 из 0';document.getElementById('prev').disabled=pageIndex===0;document.getElementById('next').disabled=pageIndex>=pages-1;}let pageIndex=0;function resetPage(){pageIndex=0;render()}filter.onchange=resetPage;vendorFilter.onchange=resetPage;document.getElementById('query').oninput=resetPage;document.getElementById('pageSize').onchange=resetPage;document.getElementById('prev').onclick=()=>{pageIndex--;render()};document.getElementById('next').onclick=()=>{pageIndex++;render()};
scan.onclick=async()=>{if(busy)return;const m=mode();let jobs=[];for(const [s,ds] of Object.entries(inventory)){if(m!=='all'&&s!==site.value)continue;for(const d of ds){if(m==='one'&&d.host!==host.value)continue;jobs.push([s,d])}}if(!jobs.length)return;busy=true;exportButton.disabled=true;const controls=[...document.querySelectorAll('input,#site,#host,#scan')];controls.forEach(e=>e.disabled=true);log.textContent='Запуск проверки: '+jobs.length+' устройств';rows.replaceChildren();deviceRows.replaceChildren();records=[];pageIndex=0;render();let done=0,unsupported=0,failed=0,received=0;const vendors={};for(const [s,d] of jobs){const k=d.vendor||'cisco';if(!vendors[k])vendors[k]={selected:0,done:0,received:0,physical:0,down:0,ready:0,unverified:0};vendors[k].selected++}const counts=Object.fromEntries(Object.keys(names).map(k=>[k,0]));
function update(){drawVendors(vendors);vendorRows.replaceChildren();for(const [k,v] of Object.entries(vendors)){addRow(vendorRows,[vendorNames[k]||k,v.selected,v.done,...['physical','down','ready','unverified'].map(n=>v.received?v[n]:null)])}summary.textContent='Проверено: '+done+'/'+jobs.length+' · Неподдерживаемых: '+unsupported+' · Не завершено: '+failed+' · Ожидают: '+(jobs.length-done-unsupported-failed);metrics.replaceChildren();for(const [k,n] of Object.entries(names)){const el=document.createElement('div');el.className='metric';el.dataset.k=k;el.append(n);const b=document.createElement('b');b.textContent=received?counts[k]:'—';el.append(b);metrics.append(el)}}update();
try{for(const [s,d] of jobs){const device=s+' / '+d.name+' · '+d.host;const vendor=d.vendor||'cisco',vs=vendors[vendor];append('['+s+'] '+d.name+' — проверка');try{const res=await fetch('/api/switch-map/device',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({site:s,host:d.host,sticky_scan:true})});const v=await res.json();let status;if(v.unsupported&&res.ok){unsupported++;status='Пропуск: '+v.reason}else if(!res.ok||!v.ok||!v.complete||!v.counts||!Array.isArray(v.ports)){failed++;status='Не завершено: '+(v.reason||'Нет полного отчёта')}else{done++;vs.done++;status='Проверен'}const c=v.counts||{};if(res.ok&&v.ok&&Array.isArray(v.ports)&&v.counts){received++;vs.received++;for(const k of ['physical','down','ready','unverified'])if(Number.isSafeInteger(c[k])&&c[k]>=0)vs[k]+=c[k];for(const k of Object.keys(names)){if(Number.isSafeInteger(c[k])&&c[k]>=0)counts[k]+=c[k]}for(const p of v.ports)records.push({...p,device,vendor});render()}addRow(deviceRows,[device,vendorNames[vendor]||vendor,status,c.physical,c.up,c.down,c.other,c.ready,c.excluded,c.unverified],status==='Проверен'?'ready':'unverified');if(Array.isArray(v.commands))for(const cmd of v.commands)append('  ['+cmd.status+'] '+cmd.command);append('  '+status+(v.counts?' · DOWN: '+c.down+' · Подходят: '+c.ready:''))}catch(e){failed++;addRow(deviceRows,[device,vendorNames[vendor]||vendor,'Сервер не вернул ответ'],'unverified');append('  ОШИБКА: сервер не вернул ответ')}update()}}finally{busy=false;exportButton.disabled=!records.length;update();append('Проверка завершена. Конфигурация не изменялась.');controls.forEach(e=>e.disabled=false);refresh()}};

const tabs=[...document.querySelectorAll('[data-view]')];const panels=[...document.querySelectorAll('[data-panel]')];function selectView(view){tabs.forEach(b=>{const active=b.dataset.view===view;b.setAttribute('aria-pressed',String(active))});panels.forEach(el=>{const keys=el.dataset.panel.split(' ');el.hidden=view==='summary'?(keys.includes('log')||keys.includes('devices')):!keys.includes(view)});if(view==='excluded'){filter.value='excluded';resetPage()}else if(view==='ports'||view==='summary'){filter.value='all';resetPage()}}
tabs.forEach(b=>b.onclick=()=>selectView(b.dataset.view));
const colors={cisco:'#19c9f7',extreme:'#a76bf5',huawei:'#ff5673',unknown:'#8192a3'};function drawVendors(v){const entries=Object.entries(v),total=entries.reduce((s,[k,x])=>s+x.selected,0);let start=0;const arcs=[];const legend=document.getElementById('legend');legend.replaceChildren();for(const [k,x] of entries){const end=start+(total?100*x.selected/total:0);const color=colors[k]||colors.unknown;arcs.push(color+' '+start+'% '+end+'%');start=end;const line=document.createElement('div');const dot=document.createElement('i');dot.style.background=color;line.append(dot, (vendorNames[k]||k)+' · '+x.selected+' ('+(total?(100*x.selected/total).toFixed(1):'0')+'%)');legend.append(line)}const ring=document.getElementById('ring');ring.style.background=total?'conic-gradient('+arcs.join(',')+')':'#26394c';document.getElementById('ringTotal').textContent=total||'—';}
// No fabricated values in initial display. The legend is populated from selected jobs only.
selectView('summary');for(const [k,n] of Object.entries(names)){const el=document.createElement('div');el.className='metric';el.dataset.k=k;el.append(n);const b=document.createElement('b');b.textContent='—';el.append(b);metrics.append(el)}
</script></body></html>'''


def public_inventory(inventory):
    return {s:[{'host':str(d['host']),'name':str(d['name']),'vendor':str(d.get('vendor','cisco'))} for d in ds] for s,ds in inventory.items()}


def room(app,inventory,selected,no_cache):
    r=app.make_response(render_template_string(PAGE,sites=list(inventory),selected_site=selected,inventory=public_inventory(inventory)))
    r.headers['Cache-Control']='no-store';return no_cache(r) if no_cache else r


def preview(root, inventory, site, host, load_password, read_yaml, protected_map, port=None):
    matches=[d for s,ds in inventory.items() for d in ds if str(d['host']).strip()==host]
    selected=[d for d in inventory.get(site,[]) if str(d['host']).strip()==host]
    if len(matches)!=1 or len(selected)!=1:return {'ok':False,'reason':'Неоднозначное устройство Inventory'},400
    d=selected[0]
    try:ipaddress.IPv4Address(host)
    except ValueError:return {'ok':False,'reason':'Некорректный IPv4 Inventory'},400
    try:
        core=read_yaml(Path(root)/'ansible/inventory/core_devices.yml')['core_devices']
        if not isinstance(core,list) or not core or any(not isinstance(x,dict) or not x.get('host') for x in core):raise ValueError()
        if host in {str(x['host']).strip() for x in core}:return {'ok':True,'unsupported':True,'reason':'Ядро исключено'},200
    except Exception:return {'ok':False,'reason':'Не удалось подтвердить список ядер'},503
    vendor=str(d.get('vendor','cisco')).strip().lower()
    if vendor not in ('cisco','extreme','huawei'):return {'ok':True,'unsupported':True,'reason':'Платформа пока не поддерживается'},200
    if port is not None:
        patterns={'cisco':r'(?i)(?:Fa|Gi|Ge|Te|Eth|FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet)\d+(?:/\d+){0,2}', 'extreme':r'\d{1,4}(?::\d{1,4})?', 'huawei':r'(?i)(?:GE|XGE|10GE|25GE|40GE|100GE|GigabitEthernet|XGigabitEthernet|Ethernet|Eth)\d+(?:/\d+){1,3}'}
        if not isinstance(port,str) or not re.fullmatch(patterns[vendor],port):return {'ok':False,'reason':'Недопустимый физический порт'},400
    if not SCAN_LOCK.acquire(blocking=False):return {'ok':False,'reason':'Другой опрос SET STICKY уже выполняется'},409
    try:
        p,pin=device_profiles.resolve(d,load_password)
        if not isinstance(p,str) or not p or '\n' in p or '\r' in p:raise ValueError()
        proc=subprocess.run([sys.executable,'-B',str(Path(root)/'ansible/scripts/switch_map_cli.py'),'--security-check','--vendor',vendor,'--host',host,'--user',str(d['user']),'--protected',json.dumps(list(protected_map(d)))]+(['--port',port] if port is not None else []),input=p+'\n',env=device_profiles.env(d,pin),stdout=subprocess.PIPE,stderr=subprocess.PIPE,universal_newlines=True,timeout=120,check=False)
        data=json.loads(proc.stdout)
        if pin:data=device_profiles.redact(data,p)
        if not isinstance(data,dict):return {'ok':False,'reason':'Неверный формат ответа адаптера'},502
        if not data.get('ok') or proc.returncode!=0:
            # The pinned local scanner emits only safe reasons and command names.
            return {'ok':False,'reason':data.get('reason','SSH или формат CLI не подтверждён'),'commands':data.get('commands',[])},502
        return data,200
    except subprocess.TimeoutExpired:return {'ok':False,'reason':'Истёк лимит опроса'},504
    except Exception:return {'ok':False,'reason':'Vault или локальный адаптер недоступен'},502
    finally:SCAN_LOCK.release()

# ACTIONS-140 r2: explicit per-host opt-in, strict TLS and independent admin secret.
# Files are never created by the web application; local administrator owns policy.
WRITE_POLICY=Path('/etc/portsec/sticky-production.json')
KNOWN_HOSTS=Path('/etc/portsec/sticky-production-known-hosts')

def _root_file(path):
    import stat
    p=Path(path);st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022:raise ValueError('Unsafe policy file')
    return p

def _write_policy(host):
    try:
        p=json.loads(_root_file(WRITE_POLICY).read_text())
        _root_file(KNOWN_HOSTS)
        if p.get('hosts',{}).get(host) not in ('cisco','huawei','extreme') or not re.fullmatch(r'[0-9a-f]{64}',p.get('admin_sha256','')):return None
        return p
    except Exception:return None

def sticky_enabled(host,vendor):
    p=_write_policy(host)
    return bool(p and p['hosts'].get(host)==vendor)

def inspect_port(root, inventory, site, host, load_password, read_yaml, port):
    """Live port diagnostics; no writes, no full configuration and no password in response."""
    import fcntl,os,stat
    def fail(reason,status=409):return {'ok':False,'reason':reason,'commands':[],'read_only':True},status
    try:
        ipaddress.IPv4Address(host)
        matches=[d for ds in inventory.values() for d in ds if str(d.get('host','')).strip()==host]
        selected=[d for d in inventory.get(site,[]) if str(d.get('host','')).strip()==host]
        if len(matches)!=1 or len(selected)!=1:return fail('Неоднозначное устройство Inventory',400)
        d=selected[0];vendor=str(d.get('vendor','cisco')).lower()
        patterns={'cisco':r'(?i)(?:fa|gi|te|eth|fastethernet|gigabitethernet|tengigabitethernet|ethernet|twe|fo|twentyfivegige|fortygigabitethernet)\d+(?:/\d+){0,3}','huawei':r'(?i)(?:eth|ethernet|gi|ge|gigabitethernet|xge|xgigabitethernet|10ge|25ge|40ge|100ge)\d+(?:/\d+){1,3}','extreme':r'\d{1,4}(?::\d{1,4})?'}
        if vendor not in patterns or not isinstance(port,str) or not re.fullmatch(patterns[vendor],port):return fail('Недопустимый физический порт',400)
        core=read_yaml(Path(root)/'ansible/inventory/core_devices.yml')['core_devices']
        if not isinstance(core,list) or not core or any(not isinstance(x,dict) or not x.get('host') for x in core) or host in {str(x['host']).strip() for x in core}:return fail('Ядро или список исключений не подтверждены',400)
        policy=_write_policy(host)
        if not policy or policy.get('hosts',{}).get(host)!=vendor:return fail('Нет SSH-профиля для устройства',403)
        lockdir=Path(root)/'runtime'/'sticky-write-locks';lockdir.mkdir(parents=True,exist_ok=True,mode=0o700)
        st=lockdir.lstat()
        if lockdir.is_symlink() or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError()
        with (lockdir/(host+'.lock')).open('a') as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return fail('Другая операция на коммутаторе выполняется')
            password,pin=device_profiles.resolve(d,load_password)
            if not isinstance(password,str) or not password or '\n' in password or '\r' in password:raise ValueError()
            keyfile=KNOWN_HOSTS
            if policy.get('operator_mode') is True and host not in policy.get('pinned_hosts',[]):
                keyfile=lockdir/(host+'.known-hosts')
                fd=os.open(keyfile,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
                try:
                    kst=os.fstat(fd)
                    if not stat.S_ISREG(kst.st_mode) or kst.st_uid!=os.geteuid() or kst.st_mode&0o077:raise ValueError()
                finally:os.close(fd)
            if pin:keyfile=Path(pin)
            cmd=[sys.executable,'-B',str(Path(root)/'ansible/scripts/switch_map_cli.py'),'--port-inspection','--vendor',vendor,'--host',host,'--user',str(d['user']),'--port',port,'--known-hosts',str(keyfile)]
            proc=subprocess.run(cmd,input=password+'\n',env=device_profiles.env(d,pin),stdout=subprocess.PIPE,stderr=subprocess.PIPE,universal_newlines=True,timeout=145,check=False)
            data=json.loads(proc.stdout)
            if pin:data=device_profiles.redact(data,password)
            if not isinstance(data,dict) or data.get('read_only') is not True or not isinstance(data.get('commands'),list):raise ValueError()
            # The local adapter emits only targeted command results and redacts secrets.
            # Do not forward stderr or exception strings (SSH may include credentials).
            return data,200 if data.get('ok') is True and proc.returncode==0 else 502
    except subprocess.TimeoutExpired:return fail('Истёк лимит SSH-опроса',504)
    except Exception:return fail('SSH, Vault или локальный адаптер недоступен',502)


def sticky_operation(root, inventory, site, host, load_password, read_yaml, protected_map, body, secret, secure):
    import hashlib,hmac,time,base64,fcntl,os
    def fail(reason,status=409,**kw):return {'ok':False,'reason':reason,**kw},status
    policy=_write_policy(host)
    if not policy or not secure:return fail('Запись не разрешена: политика устройства или HTTPS отсутствует',403)
    if secret is not True:return fail('Авторизация записи не подтверждена',403)
    operator=policy.get('operator_mode') is True
    if not operator and 'pinned_hosts' in policy and host not in policy['pinned_hosts']:return fail('Нет доверенного SSH-ключа устройства; запись не выполнялась',409)
    matches=[d for ds in inventory.values() for d in ds if str(d.get('host','')).strip()==host]
    selected=[d for d in inventory.get(site,[]) if str(d.get('host','')).strip()==host]
    if len(matches)!=1 or len(selected)!=1:return fail('Неоднозначное устройство Inventory',400)
    d=selected[0];port=body.get('port');action=body.get('action')
    try:
        ipaddress.IPv4Address(host)
        if d.get('vendor')!=policy['hosts'].get(host) or not isinstance(port,str) or not re.fullmatch(r'\d{1,4}(?::\d{1,4})?' if d.get('vendor')=='extreme' else r'(?i)(?:Fa|Gi|Ge|Te|Eth|FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet)\d+(?:/\d+){0,2}',port) or action not in (('write','save','save-current','enable-security') if operator else ('write','save')):raise ValueError()
        core=read_yaml(Path(root)/'ansible/inventory/core_devices.yml')['core_devices']
        if not isinstance(core,list) or not core or any(not isinstance(x,dict) or not x.get('host') for x in core) or host in {str(x['host']).strip() for x in core}:raise ValueError()
        raw=d.get('protected_ports',[])
        if not isinstance(raw,(dict,list)) or (isinstance(raw,list) and any(not isinstance(x,(str,dict)) or isinstance(x,dict) and not (x.get('port') or x.get('name') or x.get('interface')) for x in raw)):raise ValueError()
    except Exception:return fail('Устройство, порт или список исключений не подтверждены',400)
    # Save permit is bound to host/site/port and exact post-write configuration hash.
    key=bytes.fromhex(policy['admin_sha256'])
    def sign(value):
        data=base64.urlsafe_b64encode(json.dumps(value,separators=(',',':')).encode()).decode()
        return data+'.'+hmac.new(key,data.encode(),hashlib.sha256).hexdigest()
    extra=[]
    huawei=d.get('vendor')=='huawei'
    extreme=d.get('vendor')=='extreme'
    if action=='enable-security' and (not huawei or not operator or body.get('enable_confirmation') is not True):return fail('Включение защиты не разрешено или не подтверждено',400)
    if extreme and (not operator or action not in ('write','save-current') or action=='write' and (body.get('replace_confirmation') is not True or body.get('replace_macs','missing') is not None)):return fail('EXOS: подтверждение операции отсутствует',400)
    if action=='write':
        old=body.get('replace_macs',[])
        if operator and old is None and body.get('replace_confirmation') is True:extra=['--replace-macs','null']
        elif not isinstance(old,list) or len(old)>(3 if huawei else 2) or any(not isinstance(m,str) or not re.fullmatch(r'[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}',m) for m in old) or len(set(old))!=len(old):return fail('Некорректный список заменяемых MAC',400)
        if old and body.get('replace_confirmation') is not True:return fail('Замена существующих MAC не подтверждена',400)
        extra=['--replace-macs',json.dumps(old)]
    if action=='save':
        try:
            token=body['permit'];data,sig=token.split('.')
            if len(token)>4096 or not hmac.compare_digest(sig,hmac.new(key,data.encode(),hashlib.sha256).hexdigest()):raise ValueError()
            permit=json.loads(base64.urlsafe_b64decode(data))
            if [permit[k] for k in ('site','host','port')]!=[site,host,port] or not time.time()<permit['expires']:raise ValueError()
            if not re.fullmatch(r'[0-9a-f]{64}',permit.get('startup_digest','')) or not re.fullmatch(r'[0-9a-f]{64}',permit.get('before_digest','')) or type(permit.get('save_blocked')) is not bool:raise ValueError()
            if permit['save_blocked'] and body.get('full_save_confirmation')!='СОХРАНИТЬ ВСЮ КОНФИГУРАЦИЮ':return fail('Сначала проверьте прежние изменения и подтвердите сохранение ВСЕЙ конфигурации')
            extra=['--mac',permit['mac'],'--digest',permit['digest'],'--startup-digest',permit['startup_digest'],'--before-digest',permit['before_digest']]
            if permit['save_blocked']:extra.append('--allow-existing')
        except Exception:return fail('Подтверждение записи отсутствует или устарело',403)
    # File lock across WSGI workers; private service-owned existing runtime location.
    try:
        lockdir=Path(root)/'runtime'/'sticky-write-locks';lockdir.mkdir(parents=True,exist_ok=True,mode=0o700)
        st=lockdir.lstat()
        if lockdir.is_symlink() or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError()
        with (lockdir/(host+'.lock')).open('a') as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return fail('Другая операция на коммутаторе выполняется')
            if _write_policy(host)!=policy:return fail('Политика доступа изменилась',403)
            # Huawei's separate write transport is not yet verified for individual profiles.
            if huawei:
                password=device_profiles.legacy_only(d,load_password);pin=None
            else:
                password,pin=device_profiles.resolve(d,load_password)
            profile_id=Path(pin).parent.name if pin else None
            if action=='save' and permit.get('profile_id')!=profile_id:
                return fail('SSH-профиль изменился после записи; повторите проверку',403)
            if not isinstance(password,str) or not password or '\n' in password or '\r' in password:raise ValueError()
            keyfile=Path(pin) if pin else KNOWN_HOSTS
            if not pin and operator and host not in policy.get('pinned_hosts',[]):
                keyfile=lockdir/(host+'.known-hosts')
                fd=os.open(keyfile,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
                try:
                    import stat
                    kst=os.fstat(fd)
                    if not stat.S_ISREG(kst.st_mode) or kst.st_uid!=os.geteuid() or kst.st_mode&0o077:raise ValueError('Unsafe runtime known_hosts')
                finally:os.close(fd)
            cmd=[sys.executable,'-B',str(Path(root)/'ansible/scripts/switch_map_cli.py'),'--sticky-write',action,'--host',host,'--user',str(d['user']),'--port',port,'--protected',json.dumps(list(protected_map(d))),'--known-hosts',str(keyfile)]+extra
            if extreme:cmd+=['--vendor','extreme']
            if huawei:
                cmd[2]=str(Path(root)/'ansible/scripts/portsec_huawei_write/huawei_web_cli.py')
            try:proc=subprocess.run(cmd,input=password+'\n',env=device_profiles.env(d,pin),stdout=subprocess.PIPE,stderr=subprocess.PIPE,universal_newlines=True,timeout=950 if huawei else (240 if extreme else 150),check=False)
            except subprocess.TimeoutExpired:return fail('Операция прервана: состояние неизвестно, проверьте вручную',504,uncertain=True)
            result=json.loads(proc.stdout)
            if pin:result=device_profiles.redact(result,password)
            if not isinstance(result,dict) or not result.get('ok') or proc.returncode:return fail(result.get('reason','Операция не подтверждена'),409,uncertain=result.get('uncertain',True),commands=result.get('commands',[]))
            if action=='write' and extreme:
                entries=result.get('macs')
                if result.get('written') is not True or not isinstance(entries,list) or not entries or len(entries)>64 or any(not isinstance(e,dict) or not re.fullmatch(r'1211\.[0-9a-f]{4}\.[0-9a-f]{4}',str(e.get('mac',''))) or type(e.get('vlan')) is not int or not 1<=e['vlan']<=4094 for e in entries) or len({e['mac'] for e in entries})!=len(entries):return fail('EXOS: запись не подтверждена',502,uncertain=True)
            elif action=='write':
                if result.get('written') is not True or not re.fullmatch(r'[0-9a-f]{64}',result.get('digest','')):return fail('Не подтверждена запись',502,uncertain=True)
                if not re.fullmatch(r'[0-9a-f]{64}',result.get('startup_digest','')) or not re.fullmatch(r'[0-9a-f]{64}',result.get('before_digest','')) or type(result.get('save_blocked')) is not bool:return fail('Не подтверждена исходная конфигурация',502,uncertain=True)
                result['permit']=sign(dict(site=site,host=host,port=port,mac=result['mac'],digest=result.pop('digest'),startup_digest=result.pop('startup_digest'),before_digest=result.pop('before_digest'),save_blocked=result['save_blocked'],expires=time.time()+600,**({'profile_id':profile_id} if pin else {})))
            elif action=='enable-security' and (result.get('enabled') is not True or result.get('saved') is not True or result.get('maximum')!=3):return fail('Включение и сохранение защиты не подтверждены',502,uncertain=True)
            elif result.get('saved') is not True:return fail('Сохранение не подтверждено',502,uncertain=True)
            return result,200
    except Exception:return fail('Локальная политика, Vault или результат операции не подтверждены; проверьте состояние вручную',502,uncertain=True)
