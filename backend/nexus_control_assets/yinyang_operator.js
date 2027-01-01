(function(){'use strict';
const $=id=>document.getElementById(id),root='/api/nexus-control/operator/';
let state={sites:[],ssh_profiles:{},default_profiles:{}},site='',group='',host='',busy=false,submitFn=null;
const banner=$('nxc-banner'),overlay=$('nxc-overlay'),form=$('nxc-dialog-form'),fields=$('nxc-dialog-fields'),err=$('nxc-dialog-error'),shell=$('nxc-shell'),gojoToggle=$('yy-gojo-toggle');
let editMode=false;
let nrArchitectBuilding='';
/* NEXUS NR HIERARCHY R1 — presentation of the existing catalog IDs. */
function nrHierarchy(groups){
 const roots=[], parents=new Map();
 const building=s=>/(?:^|\s)строение(?:\s|$)/iu.test(s);
 function parent(name){if(!parents.has(name)){const p={name,children:[]};parents.set(name,p);roots.push({parent:p});}return parents.get(name);}
 for(const g of groups){
  const name=g.name.trim();
  // Recognize explicit building/floor paths, never infer from device IP or name.
  const m=name.match(/^(.+?)(?:\s*[·/|—–]\s*|\s+-\s+|\s+)((?:\d+\s*этаж|этаж\s*\d+)(?:\s+.*)?)$/iu);
  if(m&&building(m[1].trim())){parent(m[1].trim()).children.push({group:g,label:m[2].trim()});}
  else if(building(name)&&!/этаж/iu.test(name)){parent(name).children.push({group:g,label:'Без этажа'});}
  else roots.push({group:g,label:g.name});
 }
 return {roots,parents,building};
}

function msg(s){banner.textContent=s||'';}
async function call(path,body){const controller=body?null:new AbortController();const timer=controller?setTimeout(()=>controller.abort(),15000):null;try{const r=await fetch(root+path,body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'}:{cache:'no-store',credentials:'same-origin',signal:controller.signal});const b=await r.json().catch(()=>({}));if(!r.ok)throw Error(b.error||('HTTP '+r.status));return b;}finally{if(timer!==null)clearTimeout(timer);}}
const current=()=>state.sites.find(x=>x.code===site), currentGroup=()=>current()?.groups.find(x=>x.id===group);
function item(list,title,sub,selected,fn,edit){const b=document.createElement('button');b.type='button';b.className='nxc-outline yy-item';b.setAttribute('aria-pressed',String(selected));b.append(document.createTextNode(title));if(sub){const s=document.createElement('small');s.textContent=sub;b.append(s);}b.onclick=()=>{if(!busy)fn();};b.disabled=busy;if(!edit){list.append(b);return;}const row=document.createElement('div');row.className='yy-edit-row';const e=document.createElement('button');e.type='button';e.className='nxc-outline yy-edit';e.textContent='✎';e.title='Редактировать';e.setAttribute('aria-label','Редактировать '+title);e.disabled=!canEditUI();e.onclick=edit;row.append(b,e);list.append(row);}
let stateLoaded=false, loadError='';
const canWrite=()=>stateLoaded&&!loadError&&!busy&&(state.layout_editable!==false)&&!state.read_only;
const canDeviceWrite=()=>canWrite()&&!state.legacy_mode;
const canEditUI=()=>editMode&&canWrite();
const canDeviceEditUI=()=>editMode&&canDeviceWrite();
function syncEditMode(){shell.dataset.editMode=editMode?'on':'off';gojoToggle.setAttribute('aria-pressed',String(editMode));gojoToggle.classList.toggle('is-active',editMode);gojoToggle.setAttribute('aria-label',editMode?'Выключить режим редактирования':'Включить режим редактирования');gojoToggle.title=editMode?'Выключить режим редактирования':'Включить режим редактирования';const c=gojoToggle.querySelector('.yy-gojo-caption');if(c)c.textContent=editMode?'ON':'EDIT';}
function paintMap(){}
/* YY_IP_LAST_OCTET_SORT_R4 */
function yyIpSorted(devices){
 const parse=host=>{const x=String(host||'').split('.');return x.length===4&&x.every(v=>/^[0-9]{1,3}$/.test(v)&&Number(v)<=255)?x.map(Number):null;};
 return devices.map(d=>({d,ip:parse(d.host)})).sort((a,b)=>{
  if(a.ip&&b.ip)return a.ip[3]-b.ip[3]||a.ip[0]-b.ip[0]||a.ip[1]-b.ip[1]||a.ip[2]-b.ip[2];
  if(a.ip||b.ip)return a.ip?-1:1;
  return String(a.d.host||'').localeCompare(String(b.d.host||''));
 }).map(x=>x.d);
}
function render(){let obj=current();if(!obj){site=state.sites[0]?.code||'';obj=current();group='';host='';}let gr=currentGroup();if(group&&!gr){group='';host='';gr=null;}const tree=site==='NR'?nrHierarchy(obj?.groups||[]):null; if(tree&&gr){const p=tree.roots.find(r=>r.parent&&r.parent.children.some(c=>c.group.id===gr.id));nrArchitectBuilding=p?p.parent.name:'';}if(!tree||!tree.parents.has(nrArchitectBuilding))nrArchitectBuilding='';const visible=yyIpSorted(gr?gr.devices:(nrArchitectBuilding?[]:(obj?.devices||[])));if(!visible.some(d=>d.host===host))host='';
 const totalSites=stateLoaded?state.sites.length:0,totalDevices=stateLoaded?state.sites.reduce((n,s)=>n+s.count,0):0;
 $('yy-sites-count').textContent=(stateLoaded?totalSites:'—')+' объектов';$('yy-devices-count').textContent=(stateLoaded?totalDevices:'—')+' коммутаторов';
 const sl=$('nxc-sites'),gl=$('nxc-groups'),dl=$('nxc-device-list');sl.replaceChildren();gl.replaceChildren();dl.replaceChildren();
 state.sites.forEach(s=>item(sl,s.label,s.code+' · '+s.count,s.code===site,()=>{site=s.code;group='';host='';nrArchitectBuilding='';$('yy-search').value='';render();},()=>editSite(s)));
 if(obj)item(gl,'Все коммутаторы',String(obj.count)+' устройств',group===''&&!nrArchitectBuilding,()=>{group='';host='';nrArchitectBuilding='';$('yy-search').value='';render();});
 if(tree){const leaf=(g,label)=>item(gl,label,String(g.count),g.id===group,()=>{group=g.id;host='';$('yy-search').value='';render();},()=>editGroup(g));
 tree.roots.forEach(r=>{if(r.parent){const p=r.parent;item(gl,p.name,'',nrArchitectBuilding===p.name,()=>{nrArchitectBuilding=nrArchitectBuilding===p.name?'':p.name;group='';host='';$('yy-search').value='';render();});if(nrArchitectBuilding===p.name)p.children.forEach(c=>leaf(c.group,'↳ '+c.label));}else leaf(r.group,r.label);});
 }else{(obj?.groups||[]).forEach(g=>item(gl,g.name,String(g.count),g.id===group,()=>{group=g.id;host='';$('yy-search').value='';render();},()=>editGroup(g)));}
 const q=$('yy-search').value.trim().toLowerCase();let shown=0;
 visible.forEach(d=>{const names=(obj.groups||[]).filter(g=>g.devices.some(x=>x.host===d.host)).map(g=>g.name).join(' · ');if(q&&![d.name,d.host,d.vendor,names].some(x=>String(x||'').toLowerCase().includes(q))){if(host===d.host)host='';return;}shown++;const tr=document.createElement('tr');tr.classList.toggle('yy-selected',d.host===host);const td=document.createElement('td');item(td,d.name,'',d.host===host,()=>{host=d.host;render();});tr.append(td);for(const [label,value] of [['IP-адрес',d.host],['Производитель',({cisco:'Cisco',huawei:'Huawei',extreme:'Extreme'})[d.vendor]||d.vendor],['Группа / этаж',names||'—']]){const cell=document.createElement('td');cell.dataset.label=label;cell.textContent=value;tr.append(cell);}const actions=document.createElement('td');actions.className='yy-row-actions';const e=document.createElement('button');e.type='button';e.className='nxc-outline yy-edit';e.textContent='✎';e.title='Редактировать';e.setAttribute('aria-label','Редактировать '+d.name);e.disabled=!canDeviceEditUI();e.onclick=()=>editDevice(d);actions.append(e);tr.append(actions);dl.append(tr);});
 $('yy-visible-count').textContent=(stateLoaded?shown:'—')+' коммутаторов показано';
 $('nxc-groups-title').textContent='Группы / этажи';$('nxc-devices-title').textContent=gr?'Коммутаторы · '+gr.name:nrArchitectBuilding?'Выберите этаж · '+nrArchitectBuilding:obj?'Все коммутаторы · '+obj.label:'Коммутаторы';
 for(const [id,disabled] of [['nxc-add-group',!obj],['nxc-create-device',!obj||!!(nrArchitectBuilding&&!gr)],['nxc-assign-device',!gr],['nxc-group-edit',!gr],['nxc-group-up',!gr],['nxc-group-down',!gr],['nxc-group-delete',!gr],['nxc-remove-device',!host||!obj],['nxc-reassign-device',!host||!obj?.groups.length]])$(id).disabled=!canEditUI()||disabled;
 $('nxc-add-site').disabled=!canDeviceEditUI();for(const id of ['nxc-create-device','nxc-assign-device','nxc-remove-device','nxc-reassign-device'])$(id).disabled=$(id).disabled||!canDeviceEditUI();gojoToggle.disabled=busy;syncEditMode();paintMap();
}
let generation=0;
let refreshing=false;
async function refresh(){if(busy||refreshing||!overlay.hidden)return;refreshing=true;const ticket=++generation;try{const next=await call('state');if(!Array.isArray(next.sites))throw Error('API вернул неверный формат данных');if(ticket===generation&&!busy&&overlay.hidden){const changed=!stateLoaded||!!loadError||JSON.stringify(next)!==JSON.stringify(state);const hadError=!!loadError;state=next;stateLoaded=true;loadError='';if(hadError)msg('');if(changed)render();}}catch(e){if(ticket===generation&&!busy&&overlay.hidden){loadError=e.message;stateLoaded=false;msg(e.message);render();}}finally{refreshing=false;}}
window.setInterval(()=>{if(!document.hidden)refresh();},10000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
async function change(action,extra){if(!editMode)throw Error('Включи режим редактирования GOJO');if(!canWrite()||((action.startsWith('device_')||action==='site_add')&&!canDeviceWrite()))throw Error('Изменения недоступны');generation++;busy=true;render();try{state=await call('change',Object.assign({action,site,group,host,revision:state.revision},extra));if(action==='site_add'){site=String(extra.code).trim().toUpperCase();group='';host='';}if(action==='group_add'){group=current()?.groups.find(g=>g.name===String(extra.name).trim())?.id||'';host='';}if(action==='group_delete'){group='';host='';nrArchitectBuilding='';}if(action==='device_edit'){host=extra.new_host;}render();const v=state.verified_device;msg(v?'SSH подтверждён · '+v.vendor+(v.model?' · '+v.model:'')+' · портов: '+v.port_count+'\n'+v.version_info.join('\n')+(state.ssh_profile_saved?'\nИндивидуальный SSH-профиль сохранён.':''):'Сохранено');return true;}finally{busy=false;render();}}
function dialog(title,inputs,fn){if(!canEditUI())return;$('nxc-dialog-title').textContent=title;fields.replaceChildren();err.hidden=true;err.textContent='';submitFn=fn;for(const f of inputs){const label=document.createElement('label');label.textContent=f.label;const el=document.createElement(f.options?'select':'input');el.name=f.name;el.required=f.required!==false;if(f.options){for(const v of f.options){const op=document.createElement('option');op.value=typeof v==='string'?v:v.value;op.textContent=typeof v==='string'?v:v.label;el.append(op);}}else{el.type=f.type||'text';el.value=f.value||'';el.maxLength=f.max||70;el.autocomplete=f.type==='password'?'new-password':'off';}label.append(el);if(f.hint){const hint=document.createElement('small');hint.textContent=f.hint;label.append(hint);}fields.append(label);}overlay.hidden=false;fields.querySelector('input,select')?.focus();}
form.onsubmit=async e=>{e.preventDefault();if(busy||!submitFn)return;err.hidden=true;const b=form.querySelector('[type=submit]');b.disabled=true;try{const data=Object.fromEntries(new FormData(form));if(data.ssh_password&&location.protocol!=='https:'&&!['localhost','127.0.0.1','[::1]','::1'].includes(location.hostname))throw Error('Для ручного SSH-пароля открой комнату через HTTPS или localhost');if(await submitFn(data)){overlay.hidden=true;submitFn=null;fields.replaceChildren();}}catch(ex){err.textContent=ex.message;err.hidden=false;}finally{const pass=form.elements.ssh_password;if(pass)pass.value='';b.disabled=false;}};
$('nxc-cancel').onclick=()=>{if(!busy){overlay.hidden=true;submitFn=null;fields.replaceChildren();refresh();}};
$('yy-search').oninput=render;window.addEventListener('focus',refresh);$('nxc-close').onclick=()=>location.assign('/');gojoToggle.onclick=()=>{if(busy)return;editMode=!editMode;if(!editMode){overlay.hidden=true;submitFn=null;fields.replaceChildren();err.hidden=true;if(state.legacy_mode)msg('');}else if(state.legacy_mode){msg(state.layout_editable?'Доступно изменение названий и групп; операции с оборудованием требуют исправного каталога.':'Изменения заблокированы: каталог требует проверки.');}syncEditMode();render();};
$('nxc-add-site').onclick=()=>dialog('Создать объект',[{name:'code',label:'Код объекта',max:12},{name:'name',label:'Название'}],d=>change('site_add',d));
$('nxc-add-group').onclick=()=>{if(site!=='NR')return dialog('Создать группу',[{name:'name',label:'Название'}],d=>change('group_add',d));dialog('Создать строение / этаж',[{name:'building',label:'Строение (для отдельной группы оставьте пустым)',value:nrArchitectBuilding,required:false,max:64},{name:'name',label:'Название группы или этажа',max:64,hint:'Например: 3 строение или 2 этаж'}],d=>{const b=d.building.trim(),n=d.name.trim();if(b&&(!nrHierarchy([]).building(b)||!/^(?:\d+\s*этаж|этаж\s*\d+)(?:\s+.*)?$/iu.test(n)))throw Error('Для вложенного этажа укажите строение и название этажа (например, 2 этаж)');const name=b?b+' · '+n:n;if(name.length>64)throw Error('Название пути длиннее 64 символов');return change('group_add',{name});});};
function editSite(s){dialog('Редактировать объект',[{name:'name',label:'Название объекта',value:s.label,max:64}],d=>change('site_rename',{...d,site:s.code}));}
function editGroup(g){const code=site;dialog('Редактировать группу / этаж',[{name:'name',label:'Название',value:g.name,max:64}],d=>change('group_rename',{...d,site:code,group:g.id}));}
function editDevice(device){const code=site;dialog('Редактировать коммутатор · '+device.host,[{name:'name',label:'Название коммутатора',value:device.name,max:70},{name:'new_host',label:'IP-адрес управления',value:device.host,max:45,hint:'SSH-профиль выбирается автоматически; смена IP требует успешной проверки ключа и SSH.'}],d=>{if(d.new_host!==device.host&&!confirm('Проверить новый IP с сохранённой учётной записью?'))return false;return change('device_edit',{...d,site:code,host:device.host});});}
$('nxc-group-edit').onclick=()=>{if(currentGroup())editGroup(currentGroup());};
function simple(a,x){change(a,x).catch(e=>msg(e.message));}
$('nxc-group-up').onclick=()=>simple('group_move',{direction:'up'});$('nxc-group-down').onclick=()=>simple('group_move',{direction:'down'});
$('nxc-group-delete').onclick=()=>{if(confirm('Удалить группу? Коммутаторы останутся в Inventory.'))simple('group_delete',{});};
$('nxc-create-device').onclick=()=>{if(!current()||!canDeviceWrite())return;const destination={site,group};dialog('Добавить коммутатор · SSH',[{name:'name',label:'Имя коммутатора'},{name:'host',label:'IP-адрес'},{name:'vendor',label:'Производитель',options:['cisco','huawei','extreme'],hint:'Используется универсальный SSH-профиль; ключ должен быть ранее подтверждён администратором.'}],d=>change('device_create',{...d,...destination}));};
$('nxc-assign-device').onclick=()=>dialog('Переместить коммутатор в группу',[{name:'host',label:'Коммутатор',options:yyIpSorted(current()?.devices||[]).map(d=>({value:d.host,label:d.name+' · '+d.host}))}],d=>change('device_assign',d));
$('nxc-remove-device').textContent='Удалить из Inventory';$('nxc-remove-device').onclick=()=>{if(!host||!current())return;if(confirm('Удалить коммутатор '+host+' из Inventory и всех комнат?'))simple('device_remove',{confirm_inventory_delete:true});};$('nxc-reassign-device').onclick=()=>dialog('Переместить коммутатор',[{name:'group',label:'Группа',options:(current()?.groups||[]).map(g=>({value:g.id,label:g.name}))}],d=>change('device_assign',d));
syncEditMode();render();refresh();
})();
