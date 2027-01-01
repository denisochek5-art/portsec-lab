(function(){
'use strict';
var csrf='',sites=[],siteCode='',groupId='',selectedHosts={},section='home',identity={username:'admin',is_primary:true},users=[];
function $(id){return document.getElementById(id);}
function elem(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e;}
function clear(e){while(e.firstChild)e.removeChild(e.firstChild);}
function banner(s,error){$('nxc-banner').textContent=s||'';$('nxc-banner').className=error?'error':'';var dlg=$('nxc-dialog-error');if(dlg&&(!$('nxc-overlay').hidden)){dlg.hidden=!error;dlg.textContent=error?(s||''):'';}}
function api(url, method, body){var opts={credentials:'same-origin',method:method,headers:{'Content-Type':'application/json'}};if(method!=='GET'){opts.headers['X-CSRF-Token']=csrf;opts.body=JSON.stringify(body||{});}return fetch(url,opts).then(function(r){return r.json().then(function(b){if(!r.ok)throw new Error(b.error||('HTTP '+r.status));return b;});});}
function current(){return sites.find(function(s){return s.code===siteCode;})||null;}
function chosen(){var s=current();return s&&s.groups.find(function(g){return g.id===groupId;})||null;}
function refresh(){api('/api/nexus-control/state','GET').then(function(data){csrf=data.csrf;sites=data.sites||[];identity=data.identity||identity;$('nxc-current-user').textContent=identity.username;var nexusUsersNav=$('nxc-users-nav');if(nexusUsersNav)nexusUsersNav.hidden=!identity.is_primary;if(!sites.some(function(s){return s.code===siteCode;}))siteCode=sites.length?sites[0].code:'';render();if(identity.is_primary)refreshUsers();}).catch(function(e){banner(e.message,true);});}
function apply(action,args){args=args||{};args.action=action;args.site=args.site||siteCode;return api('/api/nexus-control/change','POST',args).then(function(data){sites=data.sites;banner('Изменения сохранены');render();}).catch(function(e){banner(e.message,true);return null;});}
function dialog(title,fields,callback){
 $('nxc-dialog-title').textContent=title;var area=$('nxc-dialog-fields');clear(area);$('nxc-dialog-error').hidden=true;$('nxc-dialog-error').textContent='';
 fields.forEach(function(f){var label=elem('label','',f.label);var node;
 if(f.choices){node=elem('select');f.choices.forEach(function(o){var opt=elem('option','',o.label);opt.value=o.value;node.appendChild(opt);});}
 else{node=elem('input');node.type=f.type||'text';node.maxLength=f.limit||80;node.placeholder=f.placeholder||'';node.value=f.value||'';}
 node.name=f.name;node.required=f.required!==false;label.appendChild(node);area.appendChild(label);
 });
 $('nxc-overlay').hidden=false;
 $('nxc-dialog-form').onsubmit=function(e){e.preventDefault();var data={};area.querySelectorAll('input,select').forEach(function(el){data[el.name]=el.value;});callback(data);};
 setTimeout(function(){var input=area.querySelector('input,select');if(input)input.focus();},0);
}
function closeDialog(){$('nxc-overlay').hidden=true;$('nxc-dialog-form').onsubmit=null;}
function promiseDone(prom){prom.then(function(ok){if(ok!==null)closeDialog();});}
function renderSites(){var div=$('nxc-sites');clear(div);sites.forEach(function(s){var b=elem('button','nxc-item'+(siteCode===s.code?' selected':''));var ico=elem('span','nxc-icon','▥');var mid=elem('span');mid.appendChild(elem('span','main',s.label));mid.appendChild(elem('span','minor',s.code+(s.virtual?' · черновик':'')));b.appendChild(ico);b.appendChild(mid);b.appendChild(elem('span','count',String(s.groups.length)));b.addEventListener('click',function(){siteCode=s.code;groupId='';selectedHosts={};render();});div.appendChild(b);});}
function renderGroups(){var s=current(),list=$('nxc-groups');clear(list);$('nxc-groups-title').textContent=s?'Группы (кнопки): '+s.label:'Группы (кнопки)';if(!s){list.appendChild(elem('div','nxc-empty','Объект не выбран'));return;}
 var all=elem('button','nxc-item'+(groupId==='all'?' selected':''));all.appendChild(elem('span','nxc-icon','▦'));all.appendChild(elem('span','main','Общий вид'));all.appendChild(elem('span','count',String(s.devices.length)));all.addEventListener('click',function(){groupId=groupId==='all'?'':'all';selectedHosts={};render();});list.appendChild(all);
 s.groups.forEach(function(g){var btn=elem('button','nxc-item'+(groupId===g.id?' selected':''));btn.appendChild(elem('span','nxc-icon','⠿'));btn.appendChild(elem('span','main',g.name));btn.appendChild(elem('span','count',String(g.count)));btn.addEventListener('click',function(){groupId=groupId===g.id?'':g.id;selectedHosts={};render();});list.appendChild(btn);});
 var can=groupId&&groupId!=='all';['nxc-group-edit','nxc-group-up','nxc-group-down','nxc-group-delete'].forEach(function(id){$(id).disabled=!can;});}
function renderDevices(){var s=current(),g=chosen(),all=groupId==='all';var selected=s&&(all?s.devices:(g?g.devices:[]))||[];var title=all?'Все коммутаторы':g?'Коммутаторы в группе: '+g.name:'Коммутаторы в группе';$('nxc-devices-title').textContent=title;var list=$('nxc-device-list');clear(list);$('nxc-assign-device').disabled=!g||!!s.virtual;$('nxc-create-device').disabled=!g||!!s.virtual;
 if(!all&&!g){list.appendChild(elem('div','nxc-empty','Выберите кнопку'));return;}
 if(!selected.length)list.appendChild(elem('div','nxc-empty','Нет устройств'));
 selected.forEach(function(d){var lab=elem('label','nxc-item device');var inp=elem('input');inp.type='checkbox';inp.checked=!!selectedHosts[d.host];inp.disabled=all;inp.addEventListener('change',function(){if(inp.checked)selectedHosts[d.host]=1;else delete selectedHosts[d.host];});lab.appendChild(inp);lab.appendChild(elem('span','nxc-icon','▣'));var mid=elem('span');mid.appendChild(elem('span','main',d.name));mid.appendChild(elem('span','minor',d.host+' · '+d.vendor));lab.appendChild(mid);list.appendChild(lab);});
 $('nxc-remove-device').disabled=!g;$('nxc-reassign-device').disabled=!g;}
function renderDashboard(){
 var num=0,seen={};sites.forEach(function(s){(s.devices||[]).forEach(function(d){if(d.host&&!seen[d.host]){seen[d.host]=1;num++;}});});
 $('nxc-stat-sites').textContent=String(sites.length);
 $('nxc-stat-devices').textContent=String(num);
 $('nxc-stat-users-wrap').hidden=!identity.is_primary;
 if(identity.is_primary)$('nxc-stat-users').textContent=String(users.length+1);
}
function render(){
 var usersMode=section==='users'&&identity.is_primary,homeMode=section==='home',auditMode=section==='backups';
 $('nxc-columns').classList.toggle('users-mode',usersMode);
 $('nxc-columns').classList.toggle('dashboard-mode',homeMode);
 $('nxc-columns').classList.toggle('audit-mode',auditMode);
 $('nxc-audit-view').hidden=!auditMode;
 $('nxc-users-view').hidden=!usersMode;
 $('nxc-dashboard').hidden=!homeMode;
 if(auditMode){refreshJournal();refreshBackups();return;}
 if(usersMode){renderUsers();return;}
 if(homeMode){renderDashboard();return;}
 renderSites();renderGroups();renderDevices();
}

function refreshUsers(){if(!identity.is_primary)return;api('/api/nexus-control/users','GET').then(function(data){users=data.users||[];renderUsers();renderDashboard();}).catch(function(e){banner(e.message,true);});}
function accountAction(action,data){data=data||{};data.action=action;return api('/api/nexus-control/users','POST',data).then(function(result){users=result.users||[];renderUsers();banner('Изменения сохранены');return true;}).catch(function(e){banner(e.message,true);return null;});}
function renderUsers(){
 var list=$('nxc-user-list');clear(list);
 function cell(row,cls,value){var node=elem('span',cls,value);row.appendChild(node);return node;}
 var primary=elem('div','nxc-user-row');
 cell(primary,'nxc-user-main','♛  admin');
 cell(primary,'nxc-user-role','Главный администратор');
 cell(primary,'nxc-user-access','Все комнаты (полный доступ)');
 cell(primary,'nxc-user-state','Активна');
 cell(primary,'nxc-user-actions','—');list.appendChild(primary);
 users.forEach(function(user){
  var row=elem('div','nxc-user-row');
  cell(row,'nxc-user-main',user.username);
  cell(row,'nxc-user-role','Администратор');
  cell(row,'nxc-user-access','Все комнаты (полный доступ)');
  cell(row,'nxc-user-state'+(user.enabled?'':' disabled'),user.enabled?'Активна':'Заблокирована');
  var actions=elem('div','nxc-user-actions');
  var toggle=elem('button','',user.enabled?'⏸':'▶');toggle.type='button';toggle.title=user.enabled?'Заблокировать учётную запись':'Включить учётную запись';toggle.setAttribute('aria-label',toggle.title);
  toggle.addEventListener('click',function(){if(window.confirm((user.enabled?'Заблокировать':'Включить')+' учётную запись '+user.username+'?'))accountAction(user.enabled?'disable':'enable',{username:user.username});});actions.appendChild(toggle);
  var reset=elem('button','','✎');reset.type='button';reset.title='Задать новый пароль';reset.setAttribute('aria-label','Задать новый пароль');
  reset.addEventListener('click',function(){dialog('Пароль — '+user.username,[{name:'password',label:'Новый пароль (минимум 12 символов)',type:'password',limit:200},{name:'confirm',label:'Подтвердить пароль',type:'password',limit:200}],function(d){promiseDone(accountAction('reset_password',{username:user.username,password:d.password,confirm:d.confirm}));});});actions.appendChild(reset);
  var remove=elem('button','danger','▣');remove.type='button';remove.title='Удалить учётную запись';remove.setAttribute('aria-label','Удалить учётную запись');
  remove.addEventListener('click',function(){if(window.confirm('Удалить учётную запись '+user.username+'?'))accountAction('delete',{username:user.username});});actions.appendChild(remove);
  row.appendChild(actions);list.appendChild(row);
 });
}
$('nxc-user-add').addEventListener('click',function(){if(!identity.is_primary)return;dialog('Создать учётную запись',[{name:'username',label:'Логин (3–32 символа)',limit:32,placeholder:'operator'},{name:'password',label:'Первоначальный пароль (от 12 символов)',type:'password',limit:200},{name:'confirm',label:'Повтори пароль',type:'password',limit:200}],function(d){promiseDone(accountAction('create',d));});});

$('nxc-add-site').addEventListener('click',function(){dialog('Добавить объект',[{name:'code',label:'Код объекта (например, NEW)',limit:12},{name:'name',label:'Название объекта'}],function(d){promiseDone(apply('site_add',d));});});
$('nxc-add-group').addEventListener('click',function(){if(!current())return;dialog('Новая кнопка',[{name:'name',label:'Название кнопки'}],function(d){promiseDone(apply('group_add',d));});});
$('nxc-group-edit').addEventListener('click',function(){var g=chosen();if(!g)return;dialog('Переименовать кнопку',[{name:'name',label:'Название',value:g.name}],function(d){promiseDone(apply('group_rename',{group:g.id,name:d.name}));});});
$('nxc-group-delete').addEventListener('click',function(){var g=chosen();if(!g)return;if(window.confirm('Удалить кнопку «'+g.name+'»? Коммутаторы останутся в inventory.')){apply('group_delete',{group:g.id}).then(function(){groupId='';render();});}});
$('nxc-group-up').addEventListener('click',function(){var g=chosen();if(g)apply('group_move',{group:g.id,direction:'up'});});
$('nxc-group-down').addEventListener('click',function(){var g=chosen();if(g)apply('group_move',{group:g.id,direction:'down'});});
// ACTIONS-92 v2.1: creating inventory records is separate from moving existing ones.
$('nxc-create-device').addEventListener('click',function(){var s=current(),g=chosen();if(!s||!g||s.virtual)return;
 dialog('Новый коммутатор — '+s.label+' / '+g.name,[
 {name:'name',label:'Название коммутатора',limit:70,placeholder:'DM-C3560X-3-4'},
 {name:'host',label:'IPv4 управления',limit:45,placeholder:'198.51.100.45'},
 {name:'vendor',label:'Производитель',choices:[{value:'cisco',label:'Cisco'},{value:'huawei',label:'Huawei'},{value:'extreme',label:'Extreme'}]},
 {name:'user',label:'SSH-логин (пароль — из Ansible Vault)',limit:60,placeholder:'service'}
 ],function(d){promiseDone(apply('device_create',{group:g.id,name:d.name,host:d.host,vendor:d.vendor,user:d.user}));});
});
$('nxc-assign-device').addEventListener('click',function(){var s=current(),g=chosen();if(!s||!g)return;var taken={};s.groups.forEach(function(x){x.devices.forEach(function(d){if(x.id!==g.id)taken[d.host]=true;});});var choices=s.devices.map(function(d){return {value:d.host,label:d.name+' · '+d.host+(taken[d.host]?' (перенести)':'')};});if(!choices.length){banner('Нет коммутаторов в inventory этого объекта',true);return;}dialog('Назначить коммутатор',[{name:'host',label:'Выберите устройство',choices:choices}],function(d){promiseDone(apply('device_assign',{group:g.id,host:d.host}));});});
$('nxc-remove-device').addEventListener('click',function(){var g=chosen(),hosts=Object.keys(selectedHosts);if(!g||hosts.length!==1){banner('Выбери один коммутатор',true);return;}if(!confirm('Удалить коммутатор из Inventory и всех комнат?'))return;apply('device_remove',{group:g.id,host:hosts[0],confirm_inventory_delete:true}).then(function(){selectedHosts={};render();});});
$('nxc-reassign-device').addEventListener('click',function(){var s=current(),g=chosen(),hosts=Object.keys(selectedHosts);if(!s||!g||hosts.length!==1){banner('Выбери один коммутатор',true);return;}var choices=s.groups.filter(function(x){return x.id!==g.id;}).map(function(x){return {value:x.id,label:x.name};});if(!choices.length)return;dialog('Переместить коммутатор',[{name:'dest',label:'Новая группа',choices:choices}],function(d){promiseDone(apply('device_assign',{group:d.dest,host:hosts[0]}));});});
$('nxc-profile-toggle').addEventListener('click',function(){var pop=$('nxc-profile-dropdown');pop.hidden=!pop.hidden;this.setAttribute('aria-expanded',String(!pop.hidden));});
$('nxc-profile-password').addEventListener('click',function(){$('nxc-profile-dropdown').hidden=true;openPasswordDialog();});
$('nxc-profile-exit').addEventListener('click',function(){$('nxc-close').click();});
$('nxc-close').addEventListener('click',function(){api('/api/nexus-control/logout','POST',{}).finally(function(){window.location.assign('/');});});
$('nxc-cancel').addEventListener('click',closeDialog);
$('nxc-overlay').addEventListener('click',function(e){if(e.target===$('nxc-overlay'))closeDialog();});
document.addEventListener('keydown',function(e){if(e.key==='Escape')closeDialog();});
document.querySelectorAll('[data-section]').forEach(function(b){b.addEventListener('click',function(){document.querySelectorAll('[data-section]').forEach(function(x){x.classList.remove('selected');});b.classList.add('selected');section=b.getAttribute('data-section');if(section==='users'){if(!identity.is_primary){section='objects';return;}render();refreshUsers();return;}if(section==='backups'){render();banner('');}
 else if(section==='settings'){render();var s=current();if(s){dialog('Переименовать объект',[{name:'name',label:'Название объекта',value:s.label}],function(d){promiseDone(apply('site_rename',{name:d.name}));});}}
 else{render();banner('');}
 });});

// ACTIONS-94: live journal and backup controls (no mock rows or fake counters).
var auditPage=1,auditTotal=0,auditPageSize=20,auditLoading=false;
function openPasswordDialog(){
 dialog('Смена пароля',[{name:'old',label:'Текущий пароль',type:'password'},
 {name:'new',label:'Новый пароль (не менее 12 символов)',type:'password'},
 {name:'confirm',label:'Повтори новый пароль',type:'password'}],function(d){
 api('/api/nexus-control/change-password','POST',d).then(function(){
 window.location.assign(identity.is_primary?'/?admin=1':'/?admin=1&other=1');
 }).catch(function(e){banner(e.message,true);});});
}
function auditQuery(){var q=new URLSearchParams();
 [['search','nxc-audit-search'],['after','nxc-audit-after'],['before','nxc-audit-before'],['status','nxc-audit-status']].forEach(function(t){var v=$(t[1]).value.trim();if(v)q.set(t[0],v);});
 return q;}
function setText(id,v){$(id).textContent=String(v);}
function refreshJournal(){if(auditLoading)return;auditLoading=true;
 var q=auditQuery();q.set('page',String(auditPage));
 api('/api/nexus-control/journal?'+q.toString(),'GET').then(function(data){
 auditTotal=data.total||0;auditPageSize=data.page_size||20;
 var body=$('nxc-audit-rows');clear(body);
 if(!data.events.length){var r=elem('tr'),d=elem('td','nxc-audit-empty','Записей по заданным фильтрам пока нет');d.colSpan=6;r.appendChild(d);body.appendChild(r);}
 data.events.forEach(function(ev){var row=elem('tr');
 var cells=[ev.at||'—',ev.action||'—',Object.entries(ev.details||{}).map(function(p){return p[0]+': '+p[1];}).join(' · ')||'—',ev.actor||'—',ev.status||'—',ev.id||'—'];
 cells.forEach(function(value,i){var td=elem('td',i===4?'nxc-status-cell':'',i===4?statusLabel(value):value);if(i===4)td.classList.add('nxc-badge-'+String(value));row.appendChild(td);});
 body.appendChild(row);});
 setText('nxc-audit-total','Записей: '+auditTotal+(data.invalid_rows?' · повреждённых строк: '+data.invalid_rows:''));
 setText('nxc-audit-page',auditPage+' / '+Math.max(1,Math.ceil(auditTotal/auditPageSize)));
 $('nxc-audit-prev').disabled=auditPage<=1;$('nxc-audit-next').disabled=auditPage*auditPageSize>=auditTotal;
 }).catch(function(e){banner(e.message,true);var body=$('nxc-audit-rows');clear(body);var row=elem('tr'),d=elem('td','nxc-audit-empty',e.message);d.colSpan=6;row.appendChild(d);body.appendChild(row);}).finally(function(){auditLoading=false;});}
function statusLabel(v){return ({success:'Успешно',warning:'Предупреждение',error:'Ошибка',pending:'Не завершено',denied:'Отклонено'})[v]||v;}
function shortTime(value){return value?String(value).replace('T',' ').slice(0,19)+' UTC':'—';}
function formatBytes(n){return n<1048576?Math.round(n/1024)+' КБ':(n/1048576).toFixed(2)+' МБ';}
function refreshBackups(){var side=$('nxc-audit-side');
 if(!identity.is_primary){setText('nxc-last-backup','Только главный администратор');setText('nxc-auto-status','Автобэкапы: ограниченный доступ');$('nxc-backup-create').hidden=true;clear($('nxc-backup-list'));return;}
 $('nxc-backup-create').hidden=false;
 api('/api/nexus-control/backups','GET').then(function(data){
 setText('nxc-last-backup',data.last_backup?shortTime(data.last_backup.created_at):'Пока нет');
 setText('nxc-backup-count',data.total||0);
 setText('nxc-auto-status',data.auto_enabled?'Автобэкап включён':'Автобэкап выключен');
 setText('nxc-auto-sub',data.auto_enabled?'Ежедневно в '+data.schedule:'Включается systemd-таймером');
 setText('nxc-retention',data.retention_days+' дней · минимум 3 копии');
 var list=$('nxc-backup-list');clear(list);
 if(!data.backups.length){list.appendChild(elem('p','nxc-audit-empty','Резервных копий пока нет'));return;}
 data.backups.forEach(function(b){
 var card=elem('div','nxc-backup-card'),id=elem('strong','nxc-backup-id',b.id),time=elem('small','',shortTime(b.created_at)+' · '+formatBytes(b.size)+' · '+b.kind);
 card.appendChild(id);card.appendChild(time);
 var actions=elem('div','nxc-backup-actions'),download=elem('button','nxc-outline','↓ Скачать'),restore=elem('button','nxc-outline','↶ Восстановить');
 download.type='button';restore.type='button';
 download.addEventListener('click',function(){window.location.assign('/api/nexus-control/backup/download/'+encodeURIComponent(b.id));});
 restore.addEventListener('click',function(){restoreSnapshot(b.id);});actions.appendChild(download);actions.appendChild(restore);card.appendChild(actions);list.appendChild(card);
 });
 }).catch(function(e){banner(e.message,true);});}
function restoreSnapshot(id){if(!identity.is_primary)return;
 var answer=window.prompt('Восстановить layout и inventory из '+id+'?\nЖурнал и пользователи не откатываются.\nВведи ВОССТАНОВИТЬ для подтверждения:','');
 if(answer!=='ВОССТАНОВИТЬ')return;
 api('/api/nexus-control/backup/restore','POST',{backup_id:id,confirmation:answer}).then(function(r){
 banner('Восстановлено. Страховочный бэкап: '+r.safety_backup_id);refreshBackups();refreshJournal();refresh();
 }).catch(function(e){banner(e.message,true);});}
$('nxc-audit-filters').addEventListener('submit',function(e){e.preventDefault();auditPage=1;refreshJournal();});
$('nxc-audit-status').addEventListener('change',function(){auditPage=1;refreshJournal();});
$('nxc-audit-prev').addEventListener('click',function(){if(auditPage>1){auditPage--;refreshJournal();}});
$('nxc-audit-next').addEventListener('click',function(){if(auditPage*auditPageSize<auditTotal){auditPage++;refreshJournal();}});
$('nxc-audit-export').addEventListener('click',function(){window.location.assign('/api/nexus-control/journal/export?'+auditQuery().toString());});
$('nxc-backup-create').addEventListener('click',function(){if(!identity.is_primary)return;this.disabled=true;
 api('/api/nexus-control/backup/create','POST',{}).then(function(r){banner('Создан бэкап: '+r.backup.id);refreshBackups();refreshJournal();}).catch(function(e){banner(e.message,true);}).finally(function(){$('nxc-backup-create').disabled=false;});});
$('nxc-backup-refresh').addEventListener('click',refreshBackups);

// ACTIONS-104 GOJO NAVIGATION: direct access without extra authentication.
var gojoFab = $('nxc-gojo-fab');
if(gojoFab){gojoFab.addEventListener('click', function(){window.location.assign('/nexus-control/gojo');});}

refresh();
})();
