

// v0.9.2: no browser-native prompt/confirm; safe, non-blocking in-app forms.
const ATLAS_PANELS_KEY='network-atlas-panels-v092';
let atlasDialogFinish=null,atlasDialogPrevFocus=null,atlasOpenPopupAnchor=null;
function atlasDismissMenu(){const menu=document.getElementById('atlasPopup');menu.hidden=true;menu.replaceChildren();atlasOpenPopupAnchor=null;document.getElementById('atlasPanelsBtn')?.setAttribute('aria-expanded','false');}
function atlasPopup(anchor,items){const menu=document.getElementById('atlasPopup');if(!anchor||!items.length)return;const same=!menu.hidden&&atlasOpenPopupAnchor===anchor;atlasDismissMenu();if(same)return;
 for(const item of items){if(item.separator){const sep=document.createElement('div');sep.className='atlas-menu-divider';menu.append(sep);continue;}const b=document.createElement('button');b.type='button';b.setAttribute('role','menuitem');b.className=item.danger?'atlas-option-danger':'';b.textContent=item.label;b.onclick=()=>{atlasDismissMenu();item.action();};menu.append(b);}
 menu.hidden=false;atlasOpenPopupAnchor=anchor;const rect=anchor.getBoundingClientRect(),width=260;menu.style.left=Math.max(8,Math.min(innerWidth-width-8,rect.left))+'px';menu.style.top=Math.max(8,Math.min(innerHeight-Math.min(menu.offsetHeight,550)-8,rect.bottom+5))+'px';menu.querySelector('button')?.focus();if(anchor.id==='atlasPanelsBtn')anchor.setAttribute('aria-expanded','true');}
function atlasDialogClose(value){if(!atlasDialogFinish)return;const finish=atlasDialogFinish;atlasDialogFinish=null;document.getElementById('atlasUiOverlay').hidden=true;document.getElementById('atlasUiForm').onsubmit=null;finish(value);atlasDialogPrevFocus?.focus?.();atlasDialogPrevFocus=null;}
function atlasDialog({title,detail='',value='',kind='text',options=null,ok='Сохранить',danger=false}={}){atlasDismissMenu();if(atlasDialogFinish)atlasDialogClose(null);return new Promise(resolve=>{atlasDialogFinish=resolve;atlasDialogPrevFocus=document.activeElement;
 const overlay=document.getElementById('atlasUiOverlay'),input=document.getElementById('atlasUiInput'),select=document.getElementById('atlasUiSelect'),okButton=document.getElementById('atlasUiOk');document.getElementById('atlasUiTitle').textContent=title;document.getElementById('atlasUiMessage').textContent=detail;document.getElementById('atlasUiMessage').hidden=!detail;
 input.maxLength=/линии/i.test(title)?4000:240;input.hidden=kind!=='text';select.hidden=kind!=='select';input.value=String(value??'');select.replaceChildren();if(options)for(const o of options){const op=document.createElement('option');op.value=o.value;op.textContent=o.label;select.append(op);}
 okButton.textContent=ok;okButton.className=danger?'danger':'accept';document.getElementById('atlasUiForm').onsubmit=e=>{e.preventDefault();const result=kind==='text'?input.value:kind==='select'?select.value:true;if(kind==='text'&&!result.trim())return;atlasDialogClose(result);};overlay.hidden=false;requestAnimationFrame(()=>{if(kind==='text'){input.focus();input.select();}else if(kind==='select')select.focus();else okButton.focus();});});}
function atlasPrompt(title,value=''){return atlasDialog({title,value,kind:'text',ok:'Сохранить'});}
function atlasConfirm(message){return atlasDialog({title:'Подтвердить действие',detail:message,kind:'confirm',ok:'Подтвердить',danger:true}).then(Boolean);}
function atlasPick(title,options){return atlasDialog({title,kind:'select',options,ok:'Выбрать'});}
let atlasPanelState={};try{atlasPanelState=JSON.parse(localStorage.getItem(ATLAS_PANELS_KEY)||'{}')||{};}catch(_){atlasPanelState={};}
const atlasPanelList=[['sidebar','Схемы: дерево объектов'],['palette','Схемы: значки устройств'],['inspector','Схемы: инспектор'],['toolbar','Схемы: инструменты'],['minimap','Схемы: мини-карта'],['cityNav','Город: навигация'],['cityDetails','Город: сведения'],['cityStats','Город: показатели'],['districtAside','Район: левая панель'],['siteAside','Объект: левая панель'],['catalogFolders','Каталог: кнопки'],['catalogFiles','Каталог: файлы']];
function atlasPanelSet(key,visible){atlasPanelState[key]=!!visible;try{localStorage.setItem(ATLAS_PANELS_KEY,JSON.stringify(atlasPanelState));}catch(_){/* optional preference */}atlasApplyPanels();}
function atlasPanelVisible(key){return atlasPanelState[key]!==false;}
function atlasApplyPanels(){const get=id=>document.getElementById(id),toggle=(id,key)=>{if(get(id))get(id).classList.toggle('atlas-pane-hidden',!atlasPanelVisible(key));};
 const app=document.querySelector('.app'),left=document.querySelector('.app>.left'),right=document.querySelector('.app>.right'),city=document.querySelector('.city-layout'),cityNav=city?.querySelector('.city-side');
 app?.classList.toggle('atlas-hide-left',!atlasPanelVisible('sidebar'));app?.classList.toggle('atlas-hide-right',!atlasPanelVisible('inspector'));if(left)left.classList.toggle('atlas-pane-hidden',!atlasPanelVisible('sidebar'));if(right)right.classList.toggle('atlas-pane-hidden',!atlasPanelVisible('inspector'));
 toggle('atlasPaletteWrap','palette');document.querySelector('.app>.middle>.toolbar')?.classList.toggle('atlas-pane-hidden',!atlasPanelVisible('toolbar'));
 const mini=get('miniMapPanel');if(mini){mini.classList.toggle('atlas-pane-hidden',!atlasPanelVisible('minimap'));}
 city?.classList.toggle('atlas-hide-nav',!atlasPanelVisible('cityNav'));city?.classList.toggle('atlas-hide-details',!atlasPanelVisible('cityDetails'));cityNav?.classList.toggle('atlas-pane-hidden',!atlasPanelVisible('cityNav'));toggle('cityRightPanel','cityDetails');document.querySelector('.city-stats')?.classList.toggle('atlas-pane-hidden',!atlasPanelVisible('cityStats'));
 for(const [key,id] of [['districtAside','cityDistrictAside'],['siteAside','citySiteAside']]){const pane=get(id);pane?.classList.toggle('atlas-pane-hidden',!atlasPanelVisible(key));pane?.closest('.city-interior')?.classList.toggle('atlas-hide-aside',!atlasPanelVisible(key));}
 for(const [key,id] of [['catalogFolders','atlasCatalogFoldersSection'],['catalogFiles','atlasCatalogFilesSection']])toggle(id,key);
 document.querySelectorAll('[data-atlas-panel]').forEach(b=>{const k=b.dataset.atlasPanel;b.setAttribute('aria-expanded',String(atlasPanelVisible(k)));b.textContent=atlasPanelVisible(k)?'▾':'▸';b.title=atlasPanelVisible(k)?'Свернуть раздел':'Показать раздел';});
}
async function atlasInspectorQuickRename(){const g=selectedGraph();if(!g)return;const n=g.nodes.find(x=>x.id===selectedNode);const e=g.edges.find(x=>x.id===selectedEdge);if(n){const name=await atlasPrompt('Название устройства',n.label);if(!name?.trim())return;n.label=cleanText(name,160);}else if(e){const label=await atlasPrompt('Подпись на линии',e.label||'');if(label===null)return;e.label=cleanText(label,4000);}else if(selectedZone!==null&&g.zones?.[selectedZone]){const name=await atlasPrompt('Название группы',g.zones[selectedZone][0]);if(name===null)return;g.zones[selectedZone][0]=cleanText(name,800);}else return;save();renderGraphOnly();renderInspector();notice('Подпись сохранена');}
function atlasInspectorMenu(anchor){atlasPopup(anchor,[{label:'✎ Изменить подпись',action:atlasInspectorQuickRename},{label:'⚙ Редактировать параметры',action:()=>document.getElementById(selectedNode?'nodeLabel':'edgeLabel')?.focus()},{separator:true},{label:'× Удалить выбранное',danger:true,action:()=>removeSelected()}]);}
function atlasPanelButton(key){const b=document.createElement('button');b.type='button';b.className='atlas-panel-btn small';b.dataset.atlasPanel=key;b.onclick=()=>atlasPanelSet(key,!atlasPanelVisible(key));return b;}
function atlasSetupPanels(){const left=document.querySelector('.app>.left');if(left){const pal= document.createElement('div');pal.id='atlasPaletteWrap';const head=left.querySelector('.palette-head');const palette=left.querySelector('#devicePalette');const help=left.querySelector('.palette-help'),legend=left.querySelector('.palette-legend');if(head&&palette){left.insertBefore(pal,head);for(const e of [head,help,palette,legend])if(e)pal.append(e);head.append(atlasPanelButton('palette'));}}
 for(const [container,headId,key] of [[document.querySelector('.app>.left'),'.bar-title','sidebar']]){if(!container)continue;const title=container.querySelector(headId);if(title){const wrapper=document.createElement('div');wrapper.className='atlas-section-heading';title.parentNode.insertBefore(wrapper,title);wrapper.append(title,atlasPanelButton('sidebar'));}}
 const catalog=document.getElementById('catalogScreen');if(catalog){for(const [suffix,key] of [['Folders','catalogFolders'],['Files','catalogFiles']]){const grid=document.getElementById('catalog'+suffix);const header=grid?.previousElementSibling;if(!grid||!header)continue;const section=document.createElement('section');section.id='atlasCatalog'+suffix+'Section';header.parentNode.insertBefore(section,header);section.append(header,grid);header.append(atlasPanelButton(key));}}
 document.getElementById('inspector').addEventListener('click',e=>{const btn=e.target.closest('#atlasInspectorMore');if(btn)atlasInspectorMenu(btn);});
 const modeBtn=document.getElementById('atlasPanelsBtn');modeBtn.onclick=()=>{atlasPopup(modeBtn,[...atlasPanelList.map(([key,name])=>({label:(atlasPanelVisible(key)?'☑ ':'☐ ')+name,action:()=>atlasPanelSet(key,!atlasPanelVisible(key))})),{separator:true},{label:'Показать все панели',action:()=>{for(const [key] of atlasPanelList)atlasPanelState[key]=true;localStorage.setItem(ATLAS_PANELS_KEY,JSON.stringify(atlasPanelState));atlasApplyPanels();}}]);};
 atlasApplyPanels();
}
document.getElementById('atlasUiCancel').onclick=()=>atlasDialogClose(null);
document.getElementById('atlasUiOverlay').onclick=e=>{if(e.target.id==='atlasUiOverlay')atlasDialogClose(null);};
document.addEventListener('pointerdown',e=>{if(!e.target.closest('#atlasPopup')&&!e.target.closest('#atlasPanelsBtn')&&!e.target.closest('[data-atlas-more]'))atlasDismissMenu();},true);
document.addEventListener('keydown',e=>{if(e.key==='Escape'){if(atlasDialogFinish){e.preventDefault();e.stopImmediatePropagation();atlasDialogClose(null);}else atlasDismissMenu();}if(e.key==='Tab'&&atlasDialogFinish){const overlay=document.getElementById('atlasUiOverlay');const items=[...overlay.querySelectorAll('button:not([hidden]),input:not([hidden]),select:not([hidden])')].filter(x=>x.offsetParent!==null);if(!items.length)return;const first=items[0],last=items[items.length-1];if(e.shiftKey&&document.activeElement===first){last.focus();e.preventDefault();}else if(!e.shiftKey&&document.activeElement===last){first.focus();e.preventDefault();}}},true);

'use strict';
const SAMPLE={
  "schema": "network-atlas-v1",
  "name": "Корпоративная сеть — 6 зон",
  "width": 1600,
  "height": 1330,
  "nodes": [
    {
      "id": "isp1",
      "label": "ISP 1 / BGP",
      "ip": "203.0.113.1",
      "type": "cloud",
      "x": 630,
      "y": 72,
      "vlan": "",
      "site": "WAN"
    },
    {
      "id": "isp2",
      "label": "ISP 2 / BGP",
      "ip": "198.51.100.1",
      "type": "cloud",
      "x": 1000,
      "y": 72,
      "vlan": "",
      "site": "WAN"
    },
    {
      "id": "wan1",
      "label": "MPLS / SD-WAN",
      "ip": "198.51.100.5",
      "type": "router",
      "x": 820,
      "y": 178,
      "vlan": "",
      "site": "WAN"
    },
    {
      "id": "hq-fw1",
      "label": "FW-HA-01",
      "ip": "198.51.100.6",
      "type": "firewall",
      "x": 130,
      "y": 390,
      "vlan": "10",
      "site": "HQ"
    },
    {
      "id": "hq-fw2",
      "label": "FW-HA-02",
      "ip": "198.51.100.7",
      "type": "firewall",
      "x": 330,
      "y": 390,
      "vlan": "10",
      "site": "HQ"
    },
    {
      "id": "hq-core1",
      "label": "CORE-SW-01",
      "ip": "198.51.100.8",
      "type": "switch",
      "x": 110,
      "y": 510,
      "vlan": "10/20/30",
      "site": "HQ"
    },
    {
      "id": "hq-core2",
      "label": "CORE-SW-02",
      "ip": "198.51.100.9",
      "type": "switch",
      "x": 330,
      "y": 510,
      "vlan": "10/20/30",
      "site": "HQ"
    },
    {
      "id": "hq-dist1",
      "label": "DIST-A",
      "ip": "198.51.100.10",
      "type": "switch",
      "x": 110,
      "y": 632,
      "vlan": "20/30",
      "site": "HQ"
    },
    {
      "id": "hq-dist2",
      "label": "DIST-B",
      "ip": "198.51.100.11",
      "type": "switch",
      "x": 330,
      "y": 632,
      "vlan": "20/30",
      "site": "HQ"
    },
    {
      "id": "hq-acc1",
      "label": "ACCESS-01",
      "ip": "198.51.100.12",
      "type": "switch",
      "x": 110,
      "y": 754,
      "vlan": "20",
      "site": "HQ"
    },
    {
      "id": "hq-acc2",
      "label": "ACCESS-02",
      "ip": "198.51.100.13",
      "type": "switch",
      "x": 330,
      "y": 754,
      "vlan": "30",
      "site": "HQ"
    },
    {
      "id": "hq-ap",
      "label": "WIFI-CONTROLLER",
      "ip": "198.51.100.14",
      "type": "wifi",
      "x": 110,
      "y": 876,
      "vlan": "40",
      "site": "HQ"
    },
    {
      "id": "hq-cl",
      "label": "USER-VLAN-20",
      "ip": "198.51.100.15",
      "type": "client",
      "x": 330,
      "y": 876,
      "vlan": "20",
      "site": "HQ"
    },
    {
      "id": "dc1-r",
      "label": "DC1-EDGE",
      "ip": "198.51.100.16",
      "type": "router",
      "x": 635,
      "y": 390,
      "vlan": "",
      "site": "DC1"
    },
    {
      "id": "dc1-fw",
      "label": "DC1-FW",
      "ip": "198.51.100.17",
      "type": "firewall",
      "x": 855,
      "y": 390,
      "vlan": "",
      "site": "DC1"
    },
    {
      "id": "dc1-sp1",
      "label": "SPINE-01",
      "ip": "198.51.100.18",
      "type": "switch",
      "x": 635,
      "y": 510,
      "vlan": "101-120",
      "site": "DC1"
    },
    {
      "id": "dc1-sp2",
      "label": "SPINE-02",
      "ip": "198.51.100.19",
      "type": "switch",
      "x": 855,
      "y": 510,
      "vlan": "101-120",
      "site": "DC1"
    },
    {
      "id": "dc1-le1",
      "label": "LEAF-01",
      "ip": "198.51.100.20",
      "type": "switch",
      "x": 635,
      "y": 632,
      "vlan": "101/102",
      "site": "DC1"
    },
    {
      "id": "dc1-le2",
      "label": "LEAF-02",
      "ip": "198.51.100.21",
      "type": "switch",
      "x": 855,
      "y": 632,
      "vlan": "103/104",
      "site": "DC1"
    },
    {
      "id": "dc1-s1",
      "label": "VM-CLUSTER-A",
      "ip": "198.51.100.22",
      "type": "server",
      "x": 635,
      "y": 754,
      "vlan": "101",
      "site": "DC1"
    },
    {
      "id": "dc1-s2",
      "label": "VM-CLUSTER-B",
      "ip": "198.51.100.23",
      "type": "server",
      "x": 855,
      "y": 754,
      "vlan": "102",
      "site": "DC1"
    },
    {
      "id": "dc1-san",
      "label": "SAN-STORAGE",
      "ip": "198.51.100.24",
      "type": "server",
      "x": 755,
      "y": 876,
      "vlan": "110",
      "site": "DC1"
    },
    {
      "id": "dc2-r",
      "label": "DC2-EDGE",
      "ip": "198.51.100.25",
      "type": "router",
      "x": 1130,
      "y": 390,
      "vlan": "",
      "site": "DC2"
    },
    {
      "id": "dc2-fw",
      "label": "DC2-FW",
      "ip": "198.51.100.26",
      "type": "firewall",
      "x": 1350,
      "y": 390,
      "vlan": "",
      "site": "DC2"
    },
    {
      "id": "dc2-sp1",
      "label": "SPINE-03",
      "ip": "198.51.100.27",
      "type": "switch",
      "x": 1130,
      "y": 510,
      "vlan": "201-220",
      "site": "DC2"
    },
    {
      "id": "dc2-sp2",
      "label": "SPINE-04",
      "ip": "198.51.100.28",
      "type": "switch",
      "x": 1350,
      "y": 510,
      "vlan": "201-220",
      "site": "DC2"
    },
    {
      "id": "dc2-le1",
      "label": "LEAF-03",
      "ip": "198.51.100.29",
      "type": "switch",
      "x": 1130,
      "y": 632,
      "vlan": "201/202",
      "site": "DC2"
    },
    {
      "id": "dc2-le2",
      "label": "LEAF-04",
      "ip": "198.51.100.30",
      "type": "switch",
      "x": 1350,
      "y": 632,
      "vlan": "203/204",
      "site": "DC2"
    },
    {
      "id": "dc2-bkp",
      "label": "BACKUP-SERVER",
      "ip": "198.51.100.31",
      "type": "server",
      "x": 1130,
      "y": 754,
      "vlan": "201",
      "site": "DC2"
    },
    {
      "id": "dc2-db",
      "label": "DB-REPLICA",
      "ip": "198.51.100.32",
      "type": "server",
      "x": 1350,
      "y": 754,
      "vlan": "202",
      "site": "DC2"
    },
    {
      "id": "w-r",
      "label": "WEST-RTR",
      "ip": "198.51.100.33",
      "type": "router",
      "x": 110,
      "y": 1060,
      "vlan": "",
      "site": "WEST"
    },
    {
      "id": "w-sw",
      "label": "WEST-SW",
      "ip": "198.51.100.34",
      "type": "switch",
      "x": 310,
      "y": 1060,
      "vlan": "10/20",
      "site": "WEST"
    },
    {
      "id": "w-ap",
      "label": "WEST-WIFI",
      "ip": "198.51.100.35",
      "type": "wifi",
      "x": 110,
      "y": 1160,
      "vlan": "30",
      "site": "WEST"
    },
    {
      "id": "w-pc",
      "label": "WEST-USERS",
      "ip": "198.51.100.36",
      "type": "client",
      "x": 310,
      "y": 1160,
      "vlan": "20",
      "site": "WEST"
    },
    {
      "id": "e-r",
      "label": "EAST-RTR",
      "ip": "198.51.100.37",
      "type": "router",
      "x": 635,
      "y": 1060,
      "vlan": "",
      "site": "EAST"
    },
    {
      "id": "e-sw",
      "label": "EAST-SW",
      "ip": "198.51.100.38",
      "type": "switch",
      "x": 835,
      "y": 1060,
      "vlan": "10/20",
      "site": "EAST"
    },
    {
      "id": "e-ap",
      "label": "EAST-WIFI",
      "ip": "198.51.100.39",
      "type": "wifi",
      "x": 635,
      "y": 1160,
      "vlan": "30",
      "site": "EAST"
    },
    {
      "id": "e-pc",
      "label": "EAST-USERS",
      "ip": "198.51.100.40",
      "type": "client",
      "x": 835,
      "y": 1160,
      "vlan": "20",
      "site": "EAST"
    },
    {
      "id": "sec-r",
      "label": "NOC-ROUTER",
      "ip": "198.51.100.41",
      "type": "router",
      "x": 1130,
      "y": 1060,
      "vlan": "",
      "site": "NOC"
    },
    {
      "id": "sec-siem",
      "label": "SIEM / LOGS",
      "ip": "198.51.100.42",
      "type": "server",
      "x": 1350,
      "y": 1060,
      "vlan": "50",
      "site": "NOC"
    },
    {
      "id": "sec-nms",
      "label": "NMS / ZABBIX",
      "ip": "198.51.100.43",
      "type": "server",
      "x": 1130,
      "y": 1160,
      "vlan": "50",
      "site": "NOC"
    },
    {
      "id": "sec-bast",
      "label": "JUMP-HOST",
      "ip": "198.51.100.44",
      "type": "server",
      "x": 1350,
      "y": 1160,
      "vlan": "50",
      "site": "NOC"
    }
  ],
  "edges": [
    {
      "id": "e1",
      "from": "isp1",
      "to": "wan1",
      "label": "WAN"
    },
    {
      "id": "e2",
      "from": "isp2",
      "to": "wan1",
      "label": "WAN"
    },
    {
      "id": "e3",
      "from": "wan1",
      "to": "hq-fw1",
      "label": "WAN"
    },
    {
      "id": "e4",
      "from": "wan1",
      "to": "hq-fw2",
      "label": "WAN"
    },
    {
      "id": "e5",
      "from": "hq-fw1",
      "to": "hq-core1",
      "label": "10G"
    },
    {
      "id": "e6",
      "from": "hq-fw1",
      "to": "hq-core2",
      "label": "10G"
    },
    {
      "id": "e7",
      "from": "hq-fw2",
      "to": "hq-core1",
      "label": "10G"
    },
    {
      "id": "e8",
      "from": "hq-fw2",
      "to": "hq-core2",
      "label": "10G"
    },
    {
      "id": "e9",
      "from": "hq-core1",
      "to": "hq-dist1",
      "label": "LACP"
    },
    {
      "id": "e10",
      "from": "hq-core1",
      "to": "hq-dist2",
      "label": "LACP"
    },
    {
      "id": "e11",
      "from": "hq-core2",
      "to": "hq-dist1",
      "label": "LACP"
    },
    {
      "id": "e12",
      "from": "hq-core2",
      "to": "hq-dist2",
      "label": "LACP"
    },
    {
      "id": "e13",
      "from": "hq-dist1",
      "to": "hq-acc1",
      "label": "access"
    },
    {
      "id": "e14",
      "from": "hq-dist2",
      "to": "hq-acc2",
      "label": "access"
    },
    {
      "id": "e15",
      "from": "hq-acc1",
      "to": "hq-ap",
      "label": "access"
    },
    {
      "id": "e16",
      "from": "hq-acc2",
      "to": "hq-cl",
      "label": "access"
    },
    {
      "id": "e17",
      "from": "wan1",
      "to": "dc1-r",
      "label": "WAN/DMZ"
    },
    {
      "id": "e18",
      "from": "dc1-r",
      "to": "dc1-fw",
      "label": "WAN/DMZ"
    },
    {
      "id": "e19",
      "from": "dc1-fw",
      "to": "dc1-sp1",
      "label": "WAN/DMZ"
    },
    {
      "id": "e20",
      "from": "dc1-fw",
      "to": "dc1-sp2",
      "label": "WAN/DMZ"
    },
    {
      "id": "e21",
      "from": "dc1-sp1",
      "to": "dc1-le1",
      "label": "100G"
    },
    {
      "id": "e22",
      "from": "dc1-sp1",
      "to": "dc1-le2",
      "label": "100G"
    },
    {
      "id": "e23",
      "from": "dc1-sp2",
      "to": "dc1-le1",
      "label": "100G"
    },
    {
      "id": "e24",
      "from": "dc1-sp2",
      "to": "dc1-le2",
      "label": "100G"
    },
    {
      "id": "e25",
      "from": "dc1-le1",
      "to": "dc1-s1",
      "label": "25G"
    },
    {
      "id": "e26",
      "from": "dc1-le2",
      "to": "dc1-s2",
      "label": "25G"
    },
    {
      "id": "e27",
      "from": "dc1-le1",
      "to": "dc1-san",
      "label": "25G"
    },
    {
      "id": "e28",
      "from": "dc1-le2",
      "to": "dc1-san",
      "label": "25G"
    },
    {
      "id": "e29",
      "from": "wan1",
      "to": "dc2-r",
      "label": "WAN/DMZ"
    },
    {
      "id": "e30",
      "from": "dc2-r",
      "to": "dc2-fw",
      "label": "WAN/DMZ"
    },
    {
      "id": "e31",
      "from": "dc2-fw",
      "to": "dc2-sp1",
      "label": "WAN/DMZ"
    },
    {
      "id": "e32",
      "from": "dc2-fw",
      "to": "dc2-sp2",
      "label": "WAN/DMZ"
    },
    {
      "id": "e33",
      "from": "dc2-sp1",
      "to": "dc2-le1",
      "label": "100G"
    },
    {
      "id": "e34",
      "from": "dc2-sp1",
      "to": "dc2-le2",
      "label": "100G"
    },
    {
      "id": "e35",
      "from": "dc2-sp2",
      "to": "dc2-le1",
      "label": "100G"
    },
    {
      "id": "e36",
      "from": "dc2-sp2",
      "to": "dc2-le2",
      "label": "100G"
    },
    {
      "id": "e37",
      "from": "dc2-le1",
      "to": "dc2-bkp",
      "label": "25G"
    },
    {
      "id": "e38",
      "from": "dc2-le2",
      "to": "dc2-db",
      "label": "25G"
    },
    {
      "id": "e39",
      "from": "dc1-san",
      "to": "dc2-bkp",
      "label": "replication"
    },
    {
      "id": "e40",
      "from": "wan1",
      "to": "w-r",
      "label": "WAN"
    },
    {
      "id": "e41",
      "from": "w-r",
      "to": "w-sw",
      "label": "LAN"
    },
    {
      "id": "e42",
      "from": "w-sw",
      "to": "w-ap",
      "label": "LAN"
    },
    {
      "id": "e43",
      "from": "w-sw",
      "to": "w-pc",
      "label": "LAN"
    },
    {
      "id": "e44",
      "from": "wan1",
      "to": "e-r",
      "label": "WAN"
    },
    {
      "id": "e45",
      "from": "e-r",
      "to": "e-sw",
      "label": "LAN"
    },
    {
      "id": "e46",
      "from": "e-sw",
      "to": "e-ap",
      "label": "LAN"
    },
    {
      "id": "e47",
      "from": "e-sw",
      "to": "e-pc",
      "label": "LAN"
    },
    {
      "id": "e48",
      "from": "wan1",
      "to": "sec-r",
      "label": "WAN"
    },
    {
      "id": "e49",
      "from": "sec-r",
      "to": "sec-siem",
      "label": "LAN"
    },
    {
      "id": "e50",
      "from": "sec-r",
      "to": "sec-nms",
      "label": "LAN"
    },
    {
      "id": "e51",
      "from": "sec-r",
      "to": "sec-bast",
      "label": "LAN"
    }
  ]
};
let directDrawioEdit=null;let directDrawioTimer=null;let directDrawioQueue=Promise.resolve();
const KEY='network-atlas-proto-01'; // same storage key: upgrade without wiping v0.1
const TYPES={
 router:{name:'Маршрутизатор',code:'RTR',color:'#74dce5'},
 switch:{name:'Коммутатор',code:'SW',color:'#6ed4ed'},
 core:{name:'Ядро сети',code:'CORE',color:'#b0a4ef'},
 firewall:{name:'Межсетевой экран',code:'FW',color:'#f2b46c'},
 server:{name:'Сервер',code:'SRV',color:'#86bbef'},
 wifi:{name:'Точка Wi-Fi',code:'AP',color:'#78dbb4'},
 storage:{name:'NAS / СХД',code:'NAS',color:'#c59fe8'},
 camera:{name:'IP-камера',code:'CAM',color:'#85cfed'},
 phone:{name:'IP-телефон',code:'PHONE',color:'#82dfc9'},
 ups:{name:'ИБП',code:'UPS',color:'#f0c176'},
 cloud:{name:'WAN / Интернет',code:'WAN',color:'#91baed'},
 client:{name:'Компьютер',code:'PC',color:'#b3b8e9'},
 text:{name:'Надпись',code:'TXT',color:'#bdcfde'},
 generic:{name:'Объект / другой тип',code:'OBJ',color:'#c9d7e6'}
};

/* v2.1: expandable network-device library, stable IDs and icon aliases. */
const DEVICE_FAMILIES=["VLAN и логические сегменты", "Маршрутизация", "Коммутация и стойки", "Оптические сети", "Безопасность", "Беспроводная сеть", "Серверы и виртуализация", "Системы хранения", "Питание и среда ЦОД", "Телефония, видео и периферия"];
const DEVICE_EXTRA=[
 ['vlan_segment','VLAN — логический сегмент','VLAN','vlan','#d5adff','VLAN и логические сегменты'],
 ['svi_interface','SVI — интерфейс VLAN','SVI','vlan','#a9a4fa','VLAN и логические сегменты'],
 ['edge_router','Пограничный маршрутизатор','EDGE','router','#78dce9','Маршрутизация'],
 ['core_router','Магистральный маршрутизатор','B-RTR','router','#78dce9','Маршрутизация'],
 ['pe_router','PE-маршрутизатор','PE','router','#78dce9','Маршрутизация'],
 ['cpe_router','Абонентский CPE','CPE','router','#78dce9','Маршрутизация'],
 ['sdwan','SD-WAN-шлюз','SDWAN','router','#78dce9','Маршрутизация'],
 ['vpn_gateway','VPN-шлюз','VPN','shield','#78dce9','Маршрутизация'],
 ['vpn_concentrator','VPN-концентратор','VPNC','shield','#78dce9','Маршрутизация'],
 ['bgp_router','BGP-маршрутизатор','BGP','router','#78dce9','Маршрутизация'],
 ['l3_gateway','L3-шлюз','L3','router','#78dce9','Маршрутизация'],
 ['cellular_router','4G/5G-маршрутизатор','LTE','modem','#78dce9','Маршрутизация'],
 ['modem','Модем','MODEM','modem','#78dce9','Маршрутизация'],
 ['internet_gateway','Интернет-шлюз','INET','cloud','#78dce9','Маршрутизация'],
 ['access_switch','Коммутатор доступа','ACC','switch','#6ed4ed','Коммутация и стойки'],
 ['distribution_switch','Коммутатор распределения','DIST','switch','#6ed4ed','Коммутация и стойки'],
 ['spine_switch','Spine-коммутатор','SPINE','core','#6ed4ed','Коммутация и стойки'],
 ['leaf_switch','Leaf-коммутатор','LEAF','switch','#6ed4ed','Коммутация и стойки'],
 ['tor_switch','ToR-коммутатор','TOR','switch','#6ed4ed','Коммутация и стойки'],
 ['poe_switch','PoE-коммутатор','POE','switch','#6ed4ed','Коммутация и стойки'],
 ['industrial_switch','Промышленный коммутатор','IND','switch','#6ed4ed','Коммутация и стойки'],
 ['mgmt_switch','Коммутатор управления','MGMT','switch','#6ed4ed','Коммутация и стойки'],
 ['aggregation_switch','Агрегационный коммутатор','AGG','core','#6ed4ed','Коммутация и стойки'],
 ['chassis_switch','Шасси коммутатора','CHASSIS','rack','#6ed4ed','Коммутация и стойки'],
 ['kvm_switch','KVM-переключатель','KVM','switch','#6ed4ed','Коммутация и стойки'],
 ['patch_panel','Патч-панель медная','PATCH','patch','#6ed4ed','Коммутация и стойки'],
 ['fiber_patch_panel','Оптическая патч-панель','ODF','fiber','#6ed4ed','Коммутация и стойки'],
 ['rack','Сетевая стойка','RACK','rack','#6ed4ed','Коммутация и стойки'],
 ['sfp_transceiver','SFP/SFP+ модуль','SFP','fiber','#72c8ed','Оптические сети'],
 ['qsfp_transceiver','QSFP-модуль','QSFP','fiber','#72c8ed','Оптические сети'],
 ['media_converter','Медиаконвертер','MEDIA','fiber','#72c8ed','Оптические сети'],
 ['fiber_mux','Оптический мультиплексор','MUX','fiber','#72c8ed','Оптические сети'],
 ['dwdm','DWDM-мультиплексор','DWDM','fiber','#72c8ed','Оптические сети'],
 ['otn','OTN-коммутатор','OTN','fiber','#72c8ed','Оптические сети'],
 ['olt','GPON OLT','OLT','fiber','#72c8ed','Оптические сети'],
 ['ont','GPON ONT/ONU','ONT','fiber','#72c8ed','Оптические сети'],
 ['fc_switch','Fibre Channel switch','FC','switch','#72c8ed','Оптические сети'],
 ['optical_amplifier','Оптический усилитель','EDFA','fiber','#72c8ed','Оптические сети'],
 ['ngfw','NGFW','NGFW','firewall','#f2b46c','Безопасность'],
 ['utm','UTM-шлюз','UTM','firewall','#f2b46c','Безопасность'],
 ['waf','WAF','WAF','shield','#f2b46c','Безопасность'],
 ['ids','Детектор вторжений IDS','IDS','shield','#f2b46c','Безопасность'],
 ['ips','Система IPS','IPS','shield','#f2b46c','Безопасность'],
 ['proxy','Прокси-сервер','PROXY','server','#f2b46c','Безопасность'],
 ['reverse_proxy','Обратный прокси','R-PXY','server','#f2b46c','Безопасность'],
 ['nac','NAC-контроллер','NAC','shield','#f2b46c','Безопасность'],
 ['radius','RADIUS/TACACS+','AAA','server','#f2b46c','Безопасность'],
 ['bastion','Бастион/Jump host','BAST','server','#f2b46c','Безопасность'],
 ['ddos','Anti-DDoS','DDOS','shield','#f2b46c','Безопасность'],
 ['siem','SIEM','SIEM','server','#f2b46c','Безопасность'],
 ['ndr','NDR-сенсор','NDR','sensor','#f2b46c','Безопасность'],
 ['pam','PAM-шлюз','PAM','shield','#f2b46c','Безопасность'],
 ['load_balancer','Балансировщик нагрузки','LB','balance','#f2b46c','Безопасность'],
 ['wifi_controller','Wi-Fi контроллер','WLC','wifi','#78dbb4','Беспроводная сеть'],
 ['wifi6_ap','Точка Wi-Fi 6/7','AP6','wifi','#78dbb4','Беспроводная сеть'],
 ['outdoor_ap','Уличная точка Wi-Fi','AP-OUT','wifi','#78dbb4','Беспроводная сеть'],
 ['wifi_bridge','Радиомост PtP','PTP','antenna','#78dbb4','Беспроводная сеть'],
 ['mesh_node','Mesh-узел','MESH','wifi','#78dbb4','Беспроводная сеть'],
 ['lte_base','Базовая станция LTE/5G','BTS','antenna','#78dbb4','Беспроводная сеть'],
 ['antenna','Антенна','ANT','antenna','#78dbb4','Беспроводная сеть'],
 ['rack_server','Стоечный сервер','R-SRV','server','#86bbef','Серверы и виртуализация'],
 ['blade_server','Blade-сервер','BLADE','rack','#86bbef','Серверы и виртуализация'],
 ['hypervisor','Гипервизор','HV','server','#86bbef','Серверы и виртуализация'],
 ['virtual_machine','Виртуальная машина','VM','server','#86bbef','Серверы и виртуализация'],
 ['container_host','Хост контейнеров','CTR','server','#86bbef','Серверы и виртуализация'],
 ['kubernetes_node','Узел Kubernetes','K8S','server','#86bbef','Серверы и виртуализация'],
 ['gpu_server','GPU-сервер','GPU','server','#86bbef','Серверы и виртуализация'],
 ['backup_server','Сервер резервирования','BACK','server','#86bbef','Серверы и виртуализация'],
 ['dns_server','DNS-сервер','DNS','server','#86bbef','Серверы и виртуализация'],
 ['dhcp_server','DHCP-сервер','DHCP','server','#86bbef','Серверы и виртуализация'],
 ['ntp_server','NTP-сервер','NTP','server','#86bbef','Серверы и виртуализация'],
 ['monitoring_server','Мониторинг/NMS','NMS','server','#86bbef','Серверы и виртуализация'],
 ['syslog_server','Сервер логирования','LOG','server','#86bbef','Серверы и виртуализация'],
 ['web_server','Web-сервер','WEB','server','#86bbef','Серверы и виртуализация'],
 ['mail_server','Почтовый сервер','SMTP','server','#86bbef','Серверы и виртуализация'],
 ['san','SAN-массив','SAN','storage','#c59fe8','Системы хранения'],
 ['nas_storage','NAS-массив','NAS+','storage','#c59fe8','Системы хранения'],
 ['object_storage','Объектное хранилище','S3','storage','#c59fe8','Системы хранения'],
 ['all_flash','All-Flash СХД','AFA','storage','#c59fe8','Системы хранения'],
 ['backup_appliance','Backup Appliance','BKP','storage','#c59fe8','Системы хранения'],
 ['tape_library','Ленточная библиотека','TAPE','storage','#c59fe8','Системы хранения'],
 ['pdu','Блок PDU','PDU','pdu','#f0c176','Питание и среда ЦОД'],
 ['smart_pdu','Управляемый PDU','IP-PDU','pdu','#f0c176','Питание и среда ЦОД'],
 ['ats','АВР / ATS','ATS','pdu','#f0c176','Питание и среда ЦОД'],
 ['generator','Дизель-генератор','DGU','ups','#f0c176','Питание и среда ЦОД'],
 ['power_supply','Блок питания','PSU','ups','#f0c176','Питание и среда ЦОД'],
 ['cooling','Кондиционер/CRAC','CRAC','cooling','#f0c176','Питание и среда ЦОД'],
 ['climate_sensor','Датчик температуры','TEMP','sensor','#f0c176','Питание и среда ЦОД'],
 ['rack_sensor','Датчик стойки','R-SENS','sensor','#f0c176','Питание и среда ЦОД'],
 ['ip_pbx','IP-АТС','PBX','phone','#86d5dd','Телефония, видео и периферия'],
 ['sip_gateway','SIP-шлюз','SIP','phone','#86d5dd','Телефония, видео и периферия'],
 ['ip_intercom','IP-домофон','DOOR','phone','#86d5dd','Телефония, видео и периферия'],
 ['nvr','Видеорегистратор NVR','NVR','server','#86d5dd','Телефония, видео и периферия'],
 ['video_encoder','Видеоэнкодер','ENC','camera','#86d5dd','Телефония, видео и периферия'],
 ['door_controller','СКУД-контроллер','ACS','shield','#86d5dd','Телефония, видео и периферия'],
 ['printer','Сетевой принтер','PRN','printer','#86d5dd','Телефония, видео и периферия'],
 ['thin_client','Тонкий клиент','THIN','client','#86d5dd','Телефония, видео и периферия'],
 ['laptop','Ноутбук','LAP','client','#86d5dd','Телефония, видео и периферия'],
 ['iot_gateway','IoT-шлюз','IOT','sensor','#86d5dd','Телефония, видео и периферия'],
 ['industrial_plc','ПЛК/PLC','PLC','sensor','#86d5dd','Телефония, видео и периферия'],
 ['ip_speaker','IP-громкоговоритель','SPK','phone','#86d5dd','Телефония, видео и периферия'],
];
for(const [key,name,code,icon,color,family] of DEVICE_EXTRA){TYPES[key]={name,code,icon,color,family};}
for(const [key,info] of Object.entries(TYPES)){if(!info.family)info.family=({text:'Надписи',generic:'Другие',router:'Маршрутизация',switch:'Коммутация и стойки',core:'Коммутация и стойки',firewall:'Безопасность',server:'Серверы и виртуализация',wifi:'Беспроводная сеть',storage:'Системы хранения',camera:'Телефония, видео и периферия',phone:'Телефония, видео и периферия',ups:'Питание и среда ЦОД',cloud:'Маршрутизация',client:'Телефония, видео и периферия'})[key]||'Другие';}
const palette=Object.fromEntries(Object.entries(TYPES).map(([key,val])=>[key,val.color]));
const levels={core:'Ядро',distribution:'Распределение',access:'Доступ',virtual:'Виртуальное'};
const LINK_STYLES={
 trunk:{name:'802.1Q trunk',color:'#d5adff',width:2.7,dash:'10 4'},
 fiber:{name:'Оптика',color:'#51aeff',width:3,dash:''},
 copper:{name:'Медный кабель',color:'#91aabd',width:2,dash:''},
 backup:{name:'Резерв',color:'#ffc76d',width:2.4,dash:'8 6'},
 logical:{name:'Логическая',color:'#c59aff',width:2,dash:'3 5'},
 down:{name:'Нет связи',color:'#ff657d',width:2.5,dash:'6 4'}
};
const DEMO_ZONES=[['WAN / BACKBONE',540,28,620,270],['ГОЛОВНОЙ ОФИС',45,335,450,620],['DC-1',560,335,450,620],['DC-2',1055,335,450,620],['ЗАПАДНЫЙ ФИЛИАЛ',45,998,450,298],['ВОСТОЧНЫЙ ФИЛИАЛ',560,998,450,298],['NOC / SECURITY',1055,998,450,298]];
const el=id=>document.getElementById(id);
const uniq=()=>typeof crypto!=='undefined'&&typeof crypto.randomUUID==='function'?crypto.randomUUID():String(Date.now())+'-'+String(Math.random()).slice(2);
const escapeHTML=t=>String(t??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const clone=x=>JSON.parse(JSON.stringify(x));
const labelShort=(text,max=17)=>{const s=String(text??'');return s.length>max?s.slice(0,max-1)+'…':s;};
const cleanText=(s,max=240)=>String(s??'').trim().slice(0,max);
const NX=196,NY=116;
// Same visual size as +200% relative to v2.10 (whose equipment was x2 v2.9).
// x6 relative to the uploaded v2.9 for devices, link labels and cable strokes.
// Auto-spacing uses real visible bounds and leaves source Draw.io XML untouched.
const ATLAS_DEVICE_SCALE=6;
const ATLAS_CONNECTION_SCALE=ATLAS_DEVICE_SCALE;
const ATLAS_AUTO_GROUP_GAP=28; // World-coordinate gap between distinct device groups
const ATLAS_AUTO_CAPTION_GAP=30; // Keep the large caption separate from its icon
const ATLAS_CONNECTION_LABEL_GAP=26; // Minimum visual margin around cable labels
function atlasNodeVisualTransform(cx,cy,s=ATLAS_DEVICE_SCALE,sy=s){
 return `translate(${cx} ${cy}) scale(${s} ${sy}) translate(${-cx} ${-cy})`;
}
const ICONS={
 router:`<ellipse cx="24" cy="24" rx="19" ry="12"/><path d="M7 24v7c0 7 34 7 34 0v-7M14 18l7 0m-3-3 3 3-3 3m16 9h-7m3-3-3 3 3 3M29 17l5-4m-2 0h2v3M18 31l-5 4m1-4-1 4 4-1"/>`,
 switch:`<rect x="5" y="15" width="38" height="19" rx="4"/><path d="M9 20h30M10 28h5v3h-5zm8 0h5v3h-5zm8 0h5v3h-5zm8 0h5v3h-5z"/>`,
 core:`<rect x="5" y="9" width="38" height="13" rx="3"/><rect x="5" y="26" width="38" height="13" rx="3"/><path d="M10 15h4m4 0h4m4 0h4m4 0h4M10 32h4m4 0h4m4 0h4m4 0h4"/>`,
 firewall:`<path d="M6 12h36v26H6zM6 21h36M6 30h36M18 12v9m12-9v9m-12 0v9m12 0v8"/><path d="M24 7l3 5-3 5-3-5z"/>`,
 server:`<rect x="9" y="6" width="30" height="11" rx="2"/><rect x="9" y="19" width="30" height="11" rx="2"/><rect x="9" y="32" width="30" height="11" rx="2"/><path d="M14 11h4m-4 13h4m-4 13h4m11-26h5m-5 13h5m-5 13h5"/>`,
 wifi:`<path d="M7 20c10-10 24-10 34 0M13 26c6-6 16-6 22 0M19 32c3-3 7-3 10 0"/><circle cx="24" cy="37" r="2" fill="currentColor" stroke="none"/>`,
 storage:`<ellipse cx="24" cy="11" rx="16" ry="6"/><path d="M8 11v13c0 8 32 8 32 0V11M8 24v13c0 8 32 8 32 0V24M8 25c0 8 32 8 32 0"/>`,
 camera:`<path d="M6 14l23-8 7 15-22 9zM31 24l8 8m-13-2 9 8h8M10 33h12"/><circle cx="13" cy="20" r="3"/>`,
 phone:`<path d="M11 9h26v31H11zM15 15h18v9H15zM15 29h3m4 0h3m4 0h3m-17 6h3m4 0h3m4 0h3"/><path d="M6 10c0 4 1 7 4 10l4-5"/>`,
 ups:`<rect x="11" y="9" width="26" height="34" rx="3"/><path d="M21 13l-6 13h8l-3 14 13-19h-8l3-8"/>`,
 cloud:`<path d="M13 36h25c11-2 7-17-3-16-2-11-19-13-23-3C1 18 1 34 13 36z"/>`,
 client:`<rect x="6" y="9" width="28" height="23" rx="2"/><path d="M20 32v8m-9 0h18M38 13h6v28h-6zm2 23h2"/>`,
 text:`<path d="M7 12h34M24 12v28m-11-5h22"/>`
};
Object.assign(ICONS,{
 vlan:`<path d="M5 12l19-9 19 9-19 9zM5 24l19 10 19-10M5 33l19 10 19-10"/><path d="M24 21v13M5 12v12M43 12v12"/><circle cx="24" cy="10" r="3" fill="currentColor" stroke="none"/>`,
 generic:`<rect x="7" y="7" width="34" height="34" rx="5"/><path d="M16 18h16M16 25h16M16 32h10"/>`,
 shield:`<path d="M24 4L40 11v12c0 11-7 17-16 21C15 40 8 34 8 23V11z"/><path d="M17 23l5 5 10-11"/>`,
 rack:`<rect x="11" y="4" width="26" height="40" rx="3"/><path d="M15 12h18M15 21h18M15 30h18M15 39h18"/><circle cx="18" cy="9" r="1" fill="currentColor"/><circle cx="18" cy="18" r="1" fill="currentColor"/>`,
 patch:`<rect x="4" y="15" width="40" height="19" rx="2"/><path d="M10 20v8m6-8v8m6-8v8m6-8v8m6-8v8m6-8v8"/>`,
 fiber:`<path d="M6 8C8 30 20 13 24 24S40 40 42 12"/><path d="M6 34C12 14 24 36 42 16"/><circle cx="6" cy="8" r="3"/><circle cx="42" cy="12" r="3"/>`,
 modem:`<rect x="5" y="18" width="38" height="20" rx="4"/><path d="M13 18V8m22 10V8M11 29h5m6 0h5m6 0h5"/>`,
 antenna:`<path d="M24 9v34m-10 0h20M24 9l-8 27h16zM12 15a17 17 0 0 1 0 22m24-22a17 17 0 0 1 0 22"/>`,
 balance:`<path d="M24 4v38M7 14h34M11 14l-7 14h14zm26 0L30 28h14zM13 42h22"/>`,
 pdu:`<rect x="12" y="4" width="24" height="40" rx="3"/><circle cx="24" cy="12" r="4"/><circle cx="24" cy="24" r="4"/><circle cx="24" cy="36" r="4"/>`,
 cooling:`<circle cx="24" cy="24" r="5"/><path d="M24 19c-10-20-22-8-12 3l7 2M29 24c20-10 8-22-3-12l-2 7M24 29c10 20 22 8 12-3l-7-2M19 24C-1 34 11 46 22 36l2-7"/>`,
 sensor:`<circle cx="24" cy="23" r="5"/><path d="M13 10a18 18 0 0 0 0 26m22-26a18 18 0 0 1 0 26M8 5a27 27 0 0 0 0 36M40 5a27 27 0 0 1 0 36"/>`,
 printer:`<rect x="10" y="5" width="28" height="14"/><rect x="5" y="18" width="38" height="19" rx="4"/><path d="M12 31h24v12H12zM35 25h3"/>`
});
function iconGroup(type,x,y,size,color){const safe=TYPES[type]?type:'switch',symbol=TYPES[safe]?.icon||safe;return `<g transform="translate(${x} ${y}) scale(${size/48})" color="${color}" stroke="${color}" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" fill="none">${ICONS[symbol]||ICONS.generic}</g>`;}
function initial(){return {id:'root',type:'folder',name:'Сетевые схемы',children:[]};}
let root,selected='root',selectedNode=null,selectedEdge=null,selectedZone=null,zoom=1,linkMode=false,linkFrom=null,drag=null,expanded=new Set(['root','company','moscow','dc']);
const ZOOM_MIN=.01,ZOOM_MAX=5;
let panMode=false,spacePan=false,panDrag=null,focusMode=false,renderedDiagramId=null;
let atlas115ResizeDrag=null;
// ACTIONS-117: transient marquee selection and group drag. Never serialized into the graph.
let atlas117Mode=false,atlas117Selected=new Set(),atlas117Drag=null,atlas117DiagramId=null;
let canvasPanX=0,canvasPanY=0;
const viewportSnapshots=new Map();
let miniBase=null,miniDrawPending=false,miniBasePending=false;
try{const saved=JSON.parse(localStorage.getItem(KEY)||'null');root=saved?.root||initial();selected=saved?.selected||firstDiagram(root)||root.id;if(!root||root.type!=='folder')throw Error('Bad root');}catch(err){root=initial();selected=root.id;}

// When migrating old demo trees, focus on the explicitly retained ЦОД Б diagram;
// do NOT remove other user data from backups or rewrite the user's project.
function atlasTargetScheme(rootEntry){let result=null;function scan(e){if(e.type==='diagram'&&/^ЦОД\s*Б\b/i.test(e.name||''))result=e.id;for(const c of e.children||[])scan(c);}scan(rootEntry);return result;}
const targetOnLoad=atlasTargetScheme(root);if(targetOnLoad)selected=targetOnLoad;

function notice(t,error=false){const n=el('notice');n.textContent=t;n.className='notification'+(error?' error':'');n.style.display='block';clearTimeout(notice.timer);notice.timer=setTimeout(()=>n.style.display='none',4000);}
function save(){
 if(directDrawioEdit&&selected===directDrawioEdit.item.id){
  const d=directDrawioEdit,now=JSON.stringify(d.item.graph);
  if(now!==d.snapshots[d.historyIndex]){
   d.snapshots.splice(d.historyIndex+1);
   d.snapshots.push(now);if(d.snapshots.length>24)d.snapshots.shift();
   d.historyIndex=d.snapshots.length-1;
  }
  directDrawioScheduleSave();atlasUpdateUndoUI();return;
 }
 try{localStorage.setItem(KEY,JSON.stringify({root,selected:findNode(selected)?selected:root.id}));if(atlasReady)atlasMarkSaved('graph');}
 catch(e){notice('Не удалось сохранить данные в localStorage. Скачайте резервную копию проекта.',true);}
}
function findNode(id,entry=root,parent=null){if(entry.id===id)return {entry,parent};for(const c of entry.children||[]){const f=findNode(id,c,entry);if(f)return f;}return null;}
function walkFolders(entry=root,res=[]){if(entry.type==='folder'){res.push(entry);for(const c of entry.children)walkFolders(c,res);}return res;}
function active(){return directDrawioEdit&&selected===directDrawioEdit.item.id?directDrawioEdit.item:(findNode(selected)?.entry||root);}
function selectedGraph(){const e=active();return e.type==='diagram'?e.graph:null;}
function targetFolder(){const f=findNode(selected);return !f?root:(f.entry.type==='folder'?f.entry:f.parent||root);}
function isDescendant(entry,id){return entry.id===id||(entry.children||[]).some(c=>isDescendant(c,id));}
function showTree(){
 const view=el('tree');view.replaceChildren();const chosen=directDrawioEdit?.item||findNode(selected)?.entry;
 if(!chosen||chosen.type!=='diagram')return;
 const wrap=document.createElement('div');wrap.className='item selected';
 const btn=document.createElement('button');btn.className='entry diagram';btn.textContent='◇ '+chosen.name;btn.title=chosen.name;
 btn.onclick=()=>{selected=chosen.id;render();};wrap.append(btn);
 if(!directDrawioEdit){const more=document.createElement('button');more.type='button';more.className='item-actions';more.textContent='⋯';more.title='Действия со схемой';more.onclick=()=>actionsMenu(chosen.id,more);wrap.append(more);}
 view.append(wrap);
}
function actionsMenu(id,anchor){const found=findNode(id);if(!found)return;const entry=found.entry;
 const items=[{label:'✎ Переименовать',action:async()=>{const name=await atlasPrompt('Новое название',entry.name);if(!name?.trim())return;entry.name=cleanText(name,120);if(entry.graph)entry.graph.name=entry.name;save();render();}}];
 if(entry.type==='folder')items.push({label:'+ Вложенный раздел',action:()=>{selected=id;addItem('folder');}},{label:'+ Новая схема',action:()=>{selected=id;addItem('diagram');}});
 if(id!=='root')items.push({label:'↗ Переместить',action:async()=>{const folders=walkFolders().filter(f=>f.id!==id&&!isDescendant(entry,f.id));const target=await atlasPick('Переместить в раздел',folders.map(f=>({value:f.id,label:f.name})));const dest=folders.find(f=>f.id===target);if(!dest)return;found.parent.children=found.parent.children.filter(c=>c.id!==id);dest.children.push(entry);expanded.add(dest.id);save();render();}},{separator:true},{label:'× Удалить',danger:true,action:async()=>{if(!await atlasConfirm('Удалить «'+entry.name+'» и все вложенные элементы?'))return;found.parent.children=found.parent.children.filter(c=>c.id!==id);selected=found.parent.id;selectedNode=null;selectedEdge=null;save();render();}});
 atlasPopup(anchor||document.getElementById('atlasPanelsBtn'),items);
}
async function addItem(type){const folder=targetFolder();const name=await atlasPrompt(type==='folder'?'Название нового раздела':'Название новой схемы',type==='folder'?'Новый раздел':'Новая схема');if(!name?.trim())return;const item={id:uniq(),type,name:cleanText(name,120)};if(type==='folder')item.children=[];else item.graph={schema:'network-atlas-v1',name:item.name,width:1600,height:1330,nodes:[],edges:[],zones:[]};folder.children.push(item);expanded.add(folder.id);selected=item.id;selectedNode=null;selectedEdge=null;save();render();}
function roleFor(n){if(n.level&&levels[n.level])return n.level;const s=String(n.label||'');if(n.type==='core'||/\bcore\b|^CORE[-_]/i.test(s))return 'core';if(/\bDIST\b|^DIST[-_]/i.test(s))return 'distribution';return 'access';}
function zoneSvg(g){return (g.zones||[]).map((z,i)=>Array.isArray(z)&&z.length>=5?`<g class="zone ${selectedZone===i?'selected':''}" data-zone-index="${i}"><rect x="${Number(z[1])}" y="${Number(z[2])}" width="${Number(z[3])}" height="${Number(z[4])}" rx="18" fill="#12263b" fill-opacity=".65" stroke="#3c6078" stroke-width="1.4" pointer-events="none"/><rect x="${Number(z[1])+17}" y="${Number(z[2])+12}" width="4" height="24" rx="2" fill="#72cad9" pointer-events="none"/><rect class="zone-edit-hit" x="${Number(z[1])+20}" y="${Number(z[2])+2}" width="${Math.max(80,Math.min(Number(z[3])-22,atlasTextWidth(z[0],17)+35))}" height="40" fill="transparent" pointer-events="all"/><text x="${Number(z[1])+30}" y="${Number(z[2])+30}" font-family="system-ui" font-size="17" font-weight="750" letter-spacing=".5" fill="#9bdeea" pointer-events="none">${escapeHTML(z[0])}</text></g>`:'').join('');}
function linkType(e){if(e.kind&&LINK_STYLES[e.kind])return e.kind;const name=String(e.label||'');return /fiber|optic|оптик/i.test(name)?'fiber':/backup|резерв/i.test(name)?'backup':/logical|логич/i.test(name)?'logical':/down|отключ/i.test(name)?'down':'copper';}
// v0.6: readable, SVG-safe labels attached to edges.

function edgeLabelLines(value,maxChars=30){
 const text=String(value??'').replace(/\r/g,'').trim();if(!text)return [];
 const lines=[];
 for(const row of text.split('\n')){
  if(!row.trim()){lines.push('');continue;}
  let rest=row.trim();
  while(rest.length>maxChars){
   let at=rest.lastIndexOf(' ',maxChars);
   if(at<Math.round(maxChars*.45))at=maxChars;
   lines.push(rest.slice(0,at).trim());rest=rest.slice(at).trimStart();
  }
  lines.push(rest);
 }
 return lines; // No ellipsis and no loss of the source label.
}
function atlasTextNodeLines(n){
 const font=atlasTextFont(n),width=atlasTextWrap(n);
 // High limit: no truncation of long headings, runbooks or application notes.
 return atlasLabelLines(String(n.label??''),width,font,300);
}
function atlasTextFont(n){return Math.max(8,Math.min(48,Number(n.textFontSize)||14));}
function atlasTextWrap(n){return Math.max(120,Math.min(2400,Number(n.textWrapWidth)||340));}
function atlasTextColor(n){const c=String(n.textFontColor||'#f3fcff');return /^#[0-9a-fA-F]{6}$/.test(c)?c:'#f3fcff';}
function atlasTextWeight(n){return n.textFontBold===false?400:700;}

function atlasEdgeLabelDimensions(e,scale=ATLAS_CONNECTION_SCALE,maxChars=30){
 const lines=edgeLabelLines(e.label,maxChars);
 if(!lines.length)return {lines,width:0,height:0,w:0,h:0,scale,maxChars};
 const width=Math.max(54,Math.ceil(Math.max(...lines.map(v=>atlasTextWidth(v,12,true)))*1.06+26));
 const height=lines.length*16+12;
 return {lines,width,height,w:width*scale,h:height*scale,scale,maxChars};
}
function edgeGeometry(e,a,b){
 const x1=Number(a.x)+NX/2,y1=Number(a.y)+(a.type==='text'?25:20);
 const x2=Number(b.x)+NX/2,y2=Number(b.y)+(b.type==='text'?25:20);
 const dx=x2-x1,dy=y2-y1,len=Math.max(1,Math.hypot(dx,dy));
 const t=Number.isFinite(Number(e.labelT))?Math.min(.95,Math.max(.05,Number(e.labelT))):.5;
 const off=Number.isFinite(Number(e.labelOffset))?Math.min(120,Math.max(-120,Number(e.labelOffset))):-18;
 if(e.sourceDrawioWaypoints?.length&&a?.sourceDrawioId&&b?.sourceDrawioId){
  const points=[[x1,y1],...e.sourceDrawioWaypoints.map(p=>[Number(p[0]),Number(p[1])]),[x2,y2]];
  let total=0;const segments=[];
  for(let i=1;i<points.length;i++){const d=Math.hypot(points[i][0]-points[i-1][0],points[i][1]-points[i-1][1]);total+=d;segments.push(d);}
  let remaining=total*t,lx=x1,ly=y1,normalX=0,normalY=1;
  for(let i=0;i<segments.length;i++){
   const d=segments[i];if(i<segments.length-1&&remaining>d){remaining-=d;continue;}
   const v=d>0?Math.min(1,Math.max(0,remaining/d)):0;
   lx=points[i][0]+(points[i+1][0]-points[i][0])*v;ly=points[i][1]+(points[i+1][1]-points[i][1])*v;
   if(d>0){normalX=-(points[i+1][1]-points[i][1])/d;normalY=(points[i+1][0]-points[i][0])/d;}break;
  }
  return {x1,y1,x2,y2,dx,dy,len,t,off,lx:lx+normalX*off,ly:ly+normalY*off,
   path:'M '+points.map(p=>p[0]+' '+p[1]).join(' L '),routePoints:points};
 }
 const straight={x1,y1,x2,y2,dx,dy,len,t,off,lx:x1+dx*t-dy/len*off,ly:y1+dy*t+dx/len*off};
 if(e.route==='straight'){
  const ab=atlasScaledEquipmentMetrics(a).iconBox,bb=atlasScaledEquipmentMetrics(b).iconBox;
  if(ab&&bb){const ax=ab.x+ab.w/2,ay=ab.y+ab.h/2,bx=bb.x+bb.w/2,by=bb.y+bb.h/2;
   const dx=bx-ax,dy=by-ay,dist=Math.max(1,Math.hypot(dx,dy)),ux=dx/dist,uy=dy/dist;
   const cut=(box)=>{const x=Math.abs(ux)>1e-7?box.w/2/Math.abs(ux):Infinity;
    const y=Math.abs(uy)>1e-7?box.h/2/Math.abs(uy):Infinity;return Math.min(x,y);};
   const sa=cut(ab),sb=cut(bb),xa=ax+ux*sa,ya=ay+uy*sa,xb=bx-ux*sb,yb=by-uy*sb;
   const vx=xb-xa,vy=yb-ya,L=Math.max(1,Math.hypot(vx,vy));
   return {...straight,x1:xa,y1:ya,x2:xb,y2:yb,dx:vx,dy:vy,len:L,lx:xa+vx*t-vy/L*off,ly:ya+vy*t+vx/L*off};
  }
 }
 return e.route==='straight'?straight:atlas113OrthogonalEdge(e,a,b,straight);
}

// ACTIONS-113: L-shaped/rectangular connector; edges remain graph edges, not decorations.
function atlas113OrthogonalEdge(e,a,b,base){
 const ra=atlasScaledEquipmentMetrics(a),rb=atlasScaledEquipmentMetrics(b);
 const ba=ra.iconBox||ra.box,bb=rb.iconBox||rb.box;
 if(!ba||!bb)return base;
 const ac=[ba.x+ba.w/2,ba.y+ba.h/2],bc=[bb.x+bb.w/2,bb.y+bb.h/2];
 const dx=bc[0]-ac[0],dy=bc[1]-ac[1];
 const horizontal=Math.abs(dx)>=Math.abs(dy),sign=(horizontal?dx:dy)>=0?1:-1;
 const p0=horizontal?[ac[0]+sign*ba.w/2,ac[1]]:[ac[0],ac[1]+sign*ba.h/2];
 const p3=horizontal?[bc[0]-sign*bb.w/2,bc[1]]:[bc[0],bc[1]-sign*bb.h/2];
 const mid=horizontal?(p0[0]+p3[0])/2:(p0[1]+p3[1])/2;
 const raw=horizontal?[p0,[mid,p0[1]],[mid,p3[1]],p3]:[p0,[p0[0],mid],[p3[0],mid],p3];
 const points=[raw[0]];
 for(const p of raw.slice(1))if(p[0]!==points[points.length-1][0]||p[1]!==points[points.length-1][1])points.push(p);
 let total=0;const lengths=[];
 for(let i=1;i<points.length;i++){const len=Math.hypot(points[i][0]-points[i-1][0],points[i][1]-points[i-1][1]);lengths.push(len);total+=len;}
 const t=base.t,off=base.off;
 let left=total*t,lx=points[0][0],ly=points[0][1],nx=0,ny=-1;
 for(let i=1;i<points.length;i++){
  const len=lengths[i-1];if(len<.001)continue;
  if(i<points.length-1&&left>len){left-=len;continue;}
  const f=Math.max(0,Math.min(1,left/len));
  const vx=(points[i][0]-points[i-1][0])/len,vy=(points[i][1]-points[i-1][1])/len;
  lx=points[i-1][0]+f*(points[i][0]-points[i-1][0]);ly=points[i-1][1]+f*(points[i][1]-points[i-1][1]);nx=-vy;ny=vx;break;
 }
 const x1=p0[0],y1=p0[1],x2=p3[0],y2=p3[1],vx=x2-x1,vy=y2-y1;
 return {x1,y1,x2,y2,dx:vx,dy:vy,len:Math.max(1,Math.hypot(vx,vy)),t,off,
  lx:lx+nx*off,ly:ly+ny*off,path:'M '+points.map(p=>p.join(' ')).join(' L '),routePoints:points};
}

function renderEdgeLabel(e,m,placement){
 const scale=placement?.scale??ATLAS_CONNECTION_SCALE,wrap=placement?.maxChars??30;
 const spec=atlasEdgeLabelDimensions(e,scale,wrap);if(!spec.lines.length)return '';
 const {width,height,lines}=spec, lx=placement?.lx??m.lx,ly=placement?.ly??m.ly;
 const label=lines.map((line,i)=>`<tspan x="${lx}" y="${ly-height/2+18+i*16}">${escapeHTML(line||' ')}</tspan>`).join('');
 // A pointer is a separate overlay, never a real Draw.io cable.
 // Keep it for displaced labels until the layout and edge association pass inspection.
 const anchorX=Number.isFinite(placement?.anchorX)?placement.anchorX:m.lx;
 const anchorY=Number.isFinite(placement?.anchorY)?placement.anchorY:m.ly;
 const px=Math.min(lx+spec.w/2,Math.max(lx-spec.w/2,anchorX));
 const py=Math.min(ly+spec.h/2,Math.max(ly-spec.h/2,anchorY));
 const pointerLength=Math.hypot(px-anchorX,py-anchorY);
 const pointer=(pointerLength>ATLAS_CONNECTION_LABEL_GAP*.7&&!placement?.pointerVerifiedRedundant&&!placement?.embedded)?`<path class="atlas-cable-caption-pointer" d="M ${anchorX} ${anchorY} L ${px} ${py}" fill="none" stroke="#66c9d9" stroke-width="2.4" stroke-dasharray="8 8" stroke-opacity=".55" pointer-events="none"/>`:'';
 return `${pointer}<g class="edge-label-bubble ${selectedEdge===e.id?'selected':''}" data-edge-id="${escapeHTML(e.id)}" data-scale="${scale}" data-pointer-length="${pointerLength.toFixed(2)}" data-placement-conflict="${placement?.conflicts||0}" data-embedded="${placement?.embedded?'true':'false'}" aria-label="${escapeHTML(e.label)}" transform="${atlasNodeVisualTransform(lx,ly,scale)}"><title>${escapeHTML(e.label)}</title><rect class="edge-label-bg" x="${lx-width/2}" y="${ly-height/2}" width="${width}" height="${height}" rx="7"/><text class="edge-label-text" text-anchor="middle">${label}</text></g>`;
}
/* v2.1: layout labels to available *pixel width*, never draw a single overlong line. */
const ATLAS_LABEL_CACHE=new Map();let atlasMeasureContext=null;
function atlasTextWidth(value,font,mono=false){
 if(!atlasMeasureContext&&typeof document!=='undefined')atlasMeasureContext=document.createElement('canvas').getContext('2d');
 if(atlasMeasureContext){atlasMeasureContext.font=mono?`400 ${font}px monospace`:`800 ${font}px system-ui`;return atlasMeasureContext.measureText(value).width;}
 return Array.from(String(value)).length*font*.63;
}
function atlasLabelLines(value,maxWidth=180,font=12,maxLines=4,mono=false){
 const txt=String(value??'').replace(/\r/g,'').trim();if(!txt)return [''];
 const key=[txt,maxWidth,font,maxLines,mono].join('|');if(ATLAS_LABEL_CACHE.has(key))return ATLAS_LABEL_CACHE.get(key);
 let lines=[],line='';
 for(const rawRow of txt.split('\n')){
  for(const word of (rawRow.match(/\S+/g)||[])){
   if(line&&atlasTextWidth(line+' '+word,font,mono)<=maxWidth){line+=' '+word;continue;}
   if(line){lines.push(line);line='';}
   if(atlasTextWidth(word,font,mono)<=maxWidth){line=word;continue;}
   let part='';for(const ch of Array.from(word)){
    if(part&&atlasTextWidth(part+ch,font,mono)>maxWidth){lines.push(part);part='';}
    part+=ch;
   }line=part;
  }
  if(line){lines.push(line);line='';}
 }
 if(lines.length>maxLines){
  const out=lines.slice(0,maxLines);let last=out[maxLines-1];
  while(last&&atlasTextWidth(last+'…',font,mono)>maxWidth)last=last.slice(0,-1);
  out[maxLines-1]=last+'…';lines=out;
 }
 if(ATLAS_LABEL_CACHE.size>2500)ATLAS_LABEL_CACHE.clear();
 ATLAS_LABEL_CACHE.set(key,lines);return lines;
}
/* v2.3: a device's original label is source data; this parser is presentation only.
 * Preferred form: HOSTNAME, then separately recognised management/data/VIP addresses.
 * All other original text remains available in the title/inspector and the raw Draw.io. */
const ATLAS_IP_PATTERN=/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g;
const ATLAS_LABEL_FIELD=/^(MGMT|MANAGEMENT|DATA|WAN|LAN|VIP|OOB|BMC|IP|LO|LOOPBACK|BACKUP|STORAGE|SYNC|HEARTBEAT|DRAC|ILO|PUBLIC|PRIVATE)\b[\s:=-]*/i;
function atlasDeviceParts(n,fallback='Устройство'){
 const raw=String(n.label||fallback).replace(/\r/g,'').replace(/\u00a0/g,' ').trim();
 let lines=raw.split(/\n+/).map(x=>x.replace(/[ \t]+/g,' ').trim()).filter(Boolean);
 if(!lines.length)lines=[fallback];
 // Older Atlas project files may already contain a flattened multi-line label.
 if(lines.length===1){
  const marker=lines[0].search(/\s+(?:MGMT|MANAGEMENT|DATA|WAN|LAN|VIP|OOB|BMC|IP|LOOPBACK|BACKUP|STORAGE|PUBLIC|PRIVATE)\s*[:=-]?\s*(?=\d{1,3}\.)/i);
  if(marker>0){const head=lines[0].slice(0,marker).trim(),tail=lines[0].slice(marker).trim();
   const items=tail.split(/\s+(?=(?:MGMT|MANAGEMENT|DATA|WAN|LAN|VIP|OOB|BMC|IP|LOOPBACK|BACKUP|STORAGE|PUBLIC|PRIVATE)\s*[:=-]?\s*\d{1,3}\.)/i);
   lines=[head,...items];
  }
 }
 let name=lines[0],ipLines=[],seen=new Set();
 function addAddress(value,prefix='IP'){
  for(const ip of String(value).match(ATLAS_IP_PATTERN)||[]){
   if(seen.has(ip))continue;seen.add(ip);
   ipLines.push((prefix&&prefix!=='IP'?prefix.toUpperCase()+' ':'')+ip);
  }
 }
 if(n.showIp!==false){addAddress(n.ip||'','IP');}
 // First line without field prefix is the device name, not an address collection.
 if(ATLAS_LABEL_FIELD.test(name)&&ATLAS_IP_PATTERN.test(name)){name=fallback;}
 ATLAS_IP_PATTERN.lastIndex=0;
 for(const row of lines.slice(name===fallback?0:1)){
  const matched=row.match(ATLAS_LABEL_FIELD),prefix=matched?matched[1]:'IP';
  addAddress(row,prefix);
 }
 // Legacy labels sometimes put the IP in the same line as the hostname.
 const firstIp=name.search(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/);
 if(firstIp>=0){addAddress(name.slice(firstIp),'IP');name=name.slice(0,firstIp).replace(/[\s|:·-]+$/,'').trim()||fallback;}
 // Preserve an ordinary multi-line device name when there are no address-only lines.
 const continuation=lines.slice(1).filter(row=>!ATLAS_LABEL_FIELD.test(row)&&!(row.match(ATLAS_IP_PATTERN)||[]).length);
 if(continuation.length&&ipLines.length===0)name=[name,...continuation].join(' ');
 return {name:name||fallback,ips:n.showIp===false?[]:ipLines.slice(0,4),totalIps:ipLines.length,raw};
}
function atlasDeviceLabelLayout(name,hasIp){
 const font=12,maxWidth=208;
 let lines=atlasLabelLines(name,maxWidth,font,12);
 let textFont=font;
 if(lines.length>7){textFont=10;lines=atlasLabelLines(name,216,textFont,14);}
 const lineHeight=textFont+2;
 return {lines,font:textFont,lineHeight,firstY:49};
}
/* Actual scaled SVG geometry, rather than the small original mxCell frame.
 * All distances are visual-only: no source page geometry or IDs are altered. */
// ACTIONS-115 RESIZABLE-EQUIPMENT: independent icon dimensions in world units.
const ATLAS115_MIN_W=72,ATLAS115_MAX_W=720,ATLAS115_MIN_H=65,ATLAS115_MAX_H=648;
function atlas115Size(raw,min,max,fallback){const v=Number(raw);return Number.isFinite(v)&&v>0?Math.min(max,Math.max(min,v)):fallback;}
function atlas115IconSize(n){return {w:atlas115Size(n?.atlasIconW,ATLAS115_MIN_W,ATLAS115_MAX_W,240),h:atlas115Size(n?.atlasIconH,ATLAS115_MIN_H,ATLAS115_MAX_H,216)};}
function atlas115StoreSize(n,w,h){n.atlasIconW=Math.round(atlas115Size(w,ATLAS115_MIN_W,ATLAS115_MAX_W,240));n.atlasIconH=Math.round(atlas115Size(h,ATLAS115_MIN_H,ATLAS115_MAX_H,216));}
function atlasScaledEquipmentMetrics(n){
 const s=ATLAS_DEVICE_SCALE,x=Number(n.x)||0,y=Number(n.y)||0,ax=x+NX/2;
 if(n.type==='text'){
  const font=atlasTextFont(n),step=font+1,ls=atlasTextNodeLines(n);
  const wide=Math.max(24,...ls.map(t=>atlasTextWidth(t,font)));
  const top=y+19-font*s,left=x+6;
  // The interactive target must match the VISUAL glyph bounds at x6.
  return {isText:true,box:{x:left-12,y:top-12,w:wide*s+30,h:(font+(ls.length-1)*step+4)*s+28}};
 }
 const parts=atlasDeviceParts(n,(TYPES[n.type]||TYPES.switch).name);
 const name=atlasDeviceLabelLayout(parts.name,!!parts.ips.length),ips=parts.ips;
 const widths=[...name.lines.map(t=>atlasTextWidth(t,name.font)),...ips.map(t=>atlasTextWidth(t,11,true))];
 const captionW=Math.max(32*s,Math.ceil(Math.max(0,...widths)*s+18));
 const size=atlas115IconSize(n),iconBox={x:ax-size.w/2,y:y+20-size.h/2,w:size.w,h:size.h};
 const captionTop=iconBox.y+iconBox.h+ATLAS_AUTO_CAPTION_GAP;
 const firstBaseline=captionTop+name.font*s;
 const nameLast=firstBaseline+(name.lines.length-1)*name.lineHeight*s;
 const ipLast=ips.length?nameLast+(17+(ips.length-1)*13)*s:nameLast;
 const captionH=Math.max(name.font*s,ipLast+4*s-captionTop);
 const captionBox={x:ax-captionW/2,y:captionTop,w:captionW,h:captionH};
 const left=Math.min(iconBox.x,captionBox.x),top=Math.min(iconBox.y,captionBox.y);
 const right=Math.max(iconBox.x+iconBox.w,captionBox.x+captionBox.w);
 const bottom=Math.max(iconBox.y+iconBox.h,captionBox.y+captionBox.h);
 return {isText:false,parts,name,ips,ax,iconBox,captionBox,baseDy:firstBaseline-(y+name.firstY),box:{x:left,y:top,w:right-left,h:bottom-top}};
}

/* Place *labels*, never nodes or their connection endpoints. Pure/deterministic:
 * does not modify graph nodes or source Draw.io XML. Spatial indexing keeps the
 * larger multi-page diagrams responsive. */
function atlasAutoPlaceLabels(g){
 const nodes=g.nodes||[],plan=new Map(),buckets=new Map();
 const margin=ATLAS_AUTO_GROUP_GAP/2,unit=Math.max(320,80*ATLAS_DEVICE_SCALE);
 const key=(x,y)=>x+','+y;
 function cells(b){const out=[];for(let i=Math.floor((b.x-margin)/unit);i<=Math.floor((b.x+b.w+margin)/unit);i++)for(let j=Math.floor((b.y-margin)/unit);j<=Math.floor((b.y+b.h+margin)/unit);j++)out.push(key(i,j));return out;}
 function occupy(b,id){const rec={...b,id};for(const k of cells(b)){let set=buckets.get(k);if(!set){set=[];buckets.set(k,set);}set.push(rec);}}
 function conflicts(b,excludeId){const seen=new Set();let intersections=0;for(const k of cells(b))for(const o of buckets.get(k)||[]){if(seen.has(o)||o.id===excludeId)continue;seen.add(o);const x=Math.min(b.x+b.w+margin,o.x+o.w+margin)-Math.max(b.x-margin,o.x-margin),y=Math.min(b.y+b.h+margin,o.y+o.h+margin)-Math.max(b.y-margin,o.y-margin);if(x>0&&y>0)intersections+=x*y;}return intersections;}
 const specs=new Map();
 for(const n of nodes){const sp=atlasScaledEquipmentMetrics(n);if(sp.isText){occupy(sp.box,n.id);continue;}specs.set(n.id,sp);occupy(sp.iconBox,n.id);}
 const ordered=nodes.filter(n=>n.type!=='text').sort((a,b)=>Number(a.y)-Number(b.y)||Number(a.x)-Number(b.x)||String(a.id).localeCompare(String(b.id)));
 for(const n of ordered){
  const sp=specs.get(n.id);if(!sp)continue;
  const x0=sp.captionBox.x,y0=sp.captionBox.y,w=sp.captionBox.w,h=sp.captionBox.h;
  // With the automatic whole-group layout, the home position already clears
  // other groups; still allow editor-only labels to move without moving cables.
  const offsets=[0,-.5,.5,-1,1,-1.5,1.5,-2,2];
  let best=null,bestScore=Infinity,found=null;
  const steps=g.atlasAntiStickVisual?[0]:[0,48,96,180,300,480,720,1100,1600,2300,3200,4600];
  for(const step of steps){
   for(const f of offsets){
    const b={x:Math.round(x0+f*w),y:Math.round(y0+step),w,h};
    const overlap=conflicts(b,n.id),score=overlap*100+Math.hypot(b.x-x0,b.y-y0);
    if(score<bestScore){bestScore=score;best=b;}
    if(!overlap){found=b;break;}
   }
   if(found)break;
  }
  const b=found||best||{x:x0,y:y0,w,h};
  const dx=Math.round(b.x-x0),dy=Math.round(sp.baseDy+b.y-y0);
  plan.set(n.id,{parts:sp.parts,name:sp.name,ips:sp.ips,w,h,ax:sp.ax,dx,dy,x:b.x,y:b.y,overlap:conflicts(b,n.id)});
  occupy(b,n.id);
 }
 return plan;
}

/* v2.7: spacing is a GEOMETRIC layout, not image stretching / viewBox scaling.
 * For any pair of nodes, 1.2*x and 1.2*y displacement yields 20% greater
 * Euclidean center distance; glyphs/icons retain their original size.
 * Only the returned clone is changed; the caller decides whether to persist.
 * All edges keep original source/target identifiers. */
const ATLAS_SPACE_FACTOR=1.2;
function atlasSpreadGraph(g,factor=ATLAS_SPACE_FACTOR){
 if(!g||!Array.isArray(g.nodes)||!g.nodes.length)return g?clone(g):g;
 const copy=clone(g),orig=g.nodes;
 const anchorX=Math.min(...orig.map(n=>Number(n.x)||0));
 const anchorY=Math.min(...orig.map(n=>Number(n.y)||0));
 const fx=x=>Math.round((anchorX+(Number(x)-anchorX)*factor)*100)/100;
 const fy=y=>Math.round((anchorY+(Number(y)-anchorY)*factor)*100)/100;
 copy.nodes=orig.map(n=>({...n,x:fx(n.x),y:fy(n.y)}));
 // Region outlines expand with the layout; source geometry is never modified in read-only preview.
 copy.zones=(g.zones||[]).map(z=>Array.isArray(z)&&z.length>=5?[z[0],fx(z[1]),fy(z[2]),Math.round(Number(z[3])*factor*100)/100,Math.round(Number(z[4])*factor*100)/100]:z);
 const right=Math.max(0,...copy.nodes.map(n=>n.x+(n.type==='text'?190:NX)+260),...copy.zones.map(z=>Number(z[1])+Number(z[3])+60));
 const bottom=Math.max(0,...copy.nodes.map(n=>n.y+(n.type==='text'?48:NY)+180),...copy.zones.map(z=>Number(z[2])+Number(z[4])+60));
 // Preserve all previously usable free space in addition to new distances.
 copy.width=Math.min(200000,Math.max(300,Math.ceil(Number(g.width)||0),Math.ceil(right)));
 copy.height=Math.min(200000,Math.max(300,Math.ceil(Number(g.height)||0),Math.ceil(bottom)));
 copy.atlasOptimizedView=true;
 return copy;
}
/* v2.12 — automatic elastic topology, render-only for imported Draw.io.
 * Convert an arbitrary source spacing into space for the ACTUAL x6 icons,
 * captions and long connection labels. All node/edge IDs and source XML stay
 * untouched. The editor runs it once on import, then uses collision resolution
 * on subsequent drags without multiplying the same spacing again. */
function atlasElasticLayoutFactors(g){
 const nodes=g.nodes||[];
 if(nodes.length<2)return {x:1,y:1,gap:ATLAS_AUTO_GROUP_GAP};
 const boxes=nodes.map(atlasScaledEquipmentMetrics).map(m=>m.box);
 const sortedEdges=(g.edges||[]).filter(e=>e.label).map(e=>atlasEdgeLabelDimensions(e,3.75,18).h).sort((a,b)=>a-b);
 const labelH=sortedEdges.length?sortedEdges[Math.floor(sortedEdges.length*.65)]:0;
 const gap=Math.max(ATLAS_AUTO_GROUP_GAP,Math.min(260,75+labelH*.54));
 const rx=[],ry=[];
 // Only original nearby neighbours decide the scale. Distant or unrelated
 // blocks should not force a huge global canvas merely because they are far.
 for(let i=0;i<nodes.length;i++){
  const nearest=[];
  for(let j=0;j<nodes.length;j++){
   if(i===j)continue;
   const dx=(Number(nodes[j].x)||0)-(Number(nodes[i].x)||0);
   const dy=(Number(nodes[j].y)||0)-(Number(nodes[i].y)||0);
   const d=Math.hypot(dx,dy);
   if(!Number.isFinite(d)||d<1)continue;
   if(nearest.length<4){nearest.push({j,dx,dy,d});nearest.sort((a,b)=>a.d-b.d);}
   else if(d<nearest[3].d){nearest[3]={j,dx,dy,d};nearest.sort((a,b)=>a.d-b.d);}
  }
  for(const c of nearest){
   const a=boxes[i],b=boxes[c.j];
   if(Math.abs(c.dx)>30&&Math.abs(c.dx)>=Math.abs(c.dy)*.6){
    const target=(a.w+b.w)/2+gap*1.25;
    rx.push(Math.min(7,target/Math.abs(c.dx)));
   }
   if(Math.abs(c.dy)>30&&Math.abs(c.dy)>=Math.abs(c.dx)*.6){
    const target=(a.h+b.h)/2+gap*1.25;
    ry.push(Math.min(7,target/Math.abs(c.dy)));
   }
  }
 }
 function factor(arr){
  if(!arr.length)return 1.2;
  arr.sort((a,b)=>a-b);
  return Math.max(1.2,Math.min(5.2,arr[Math.floor((arr.length-1)*.7)]));
 }
 const oldX=Math.max(...nodes.map(n=>Number(n.x)||0))-Math.min(...nodes.map(n=>Number(n.x)||0));
 const oldY=Math.max(...nodes.map(n=>Number(n.y)||0))-Math.min(...nodes.map(n=>Number(n.y)||0));
 const cap=190000;
 let fx=Math.min(factor(rx),cap/Math.max(1,oldX));
 let fy=Math.min(factor(ry),cap/Math.max(1,oldY));
 // Exploit space in BOTH directions.  A dense cluster with many nearly
 // identical X coordinates must not become a 35,000×6,000 letterbox.
 const estimatedWidth=()=>Math.max(1,oldX*fx+440);
 const estimatedHeight=()=>Math.max(1,oldY*fy+380);
 const ratio=estimatedWidth()/estimatedHeight();
 if(ratio>2.3){const k=Math.sqrt(ratio/2.3);fx=Math.max(1.2,fx/k);fy=Math.min(5.5,fy*k);}
 else if(ratio<.53){const k=Math.sqrt(.53/ratio);fy=Math.max(1.2,fy/k);fx=Math.min(5.5,fx*k);}
 return {x:Math.min(fx,cap/Math.max(1,oldX)),y:Math.min(fy,cap/Math.max(1,oldY)),gap};
}
function atlasElasticLayoutGraph(g,{alreadyExpanded=false}={}){
 if(!g||!Array.isArray(g.nodes))return g?clone(g):g;
 if(!g.nodes.length)return clone(g);
 const param=atlasElasticLayoutFactors(g);
 let copy=clone(g);
 if(!alreadyExpanded){
  const minX=Math.min(...copy.nodes.map(n=>Number(n.x)||0));
  const minY=Math.min(...copy.nodes.map(n=>Number(n.y)||0));
  const posX=x=>Math.round((minX+(Number(x)-minX)*param.x)*100)/100;
  const posY=y=>Math.round((minY+(Number(y)-minY)*param.y)*100)/100;
  copy.nodes=copy.nodes.map(n=>({...n,x:posX(n.x),y:posY(n.y)}));
  copy.zones=(copy.zones||[]).map(z=>Array.isArray(z)&&z.length>=5?[z[0],posX(z[1]),posY(z[2]),Math.round(Number(z[3])*param.x),Math.round(Number(z[4])*param.y)]:z);
 }
 copy=atlasAntiStickGraph(copy,param.gap);
 // A second, automatic layout pass restores compactness after expansion.
 // It only changes this visual clone, never the imported mxGraphModel XML.
 if(!alreadyExpanded)copy=atlasCompactVisualGraph(copy,param.gap);
 copy.atlasElasticAutoLayout=true;
 copy.atlasElasticFactors=alreadyExpanded?undefined:{x:param.x,y:param.y,gap:param.gap};
 copy.atlasOptimizedView=true;
 copy.atlasAutoDistanceVisual=true;
 return copy;
}
/* v2.13 — two-pass density optimizer for *imported* Draw.io pages.
 * Stage 1 expands just enough for x6 equipment and resolves collisions.
 * Stage 2 seeks a shorter, denser arrangement, balancing the visible occupied
 * area, length of real links, and fidelity to the initial row/column order.
 * There is deliberately NO control and NO source XML write for this pass.
 * All equipment labels move with their equipment, not separately. */
function atlasCompactVisibleBounds(g){
 const boxes=(g.nodes||[]).map(n=>atlasScaledEquipmentMetrics(n).box);
 if(!boxes.length)return {x:0,y:0,w:1,h:1};
 const x=Math.min(...boxes.map(b=>b.x)),y=Math.min(...boxes.map(b=>b.y));
 return {x,y,w:Math.max(1,Math.max(...boxes.map(b=>b.x+b.w))-x),h:Math.max(1,Math.max(...boxes.map(b=>b.y+b.h))-y)};
}
function atlasDirectCableLength(g){
 const byId=new Map((g.nodes||[]).map(n=>[n.id,n]));let total=0;
 for(const e of g.edges||[]){const a=byId.get(e.from),b=byId.get(e.to);if(!a||!b)continue;
  total+=Math.hypot((Number(a.x)||0)-(Number(b.x)||0),(Number(a.y)||0)-(Number(b.y)||0));
 }
 return total;
}
function atlasCompactVisualGraph(stage,gap){
 const nodes=stage.nodes||[];
 if(nodes.length<2)return stage;
 const sourceBounds=atlasCompactVisibleBounds(stage),baseArea=sourceBounds.w*sourceBounds.h;
 const baseCable=atlasDirectCableLength(stage),sourceRatio=sourceBounds.w/sourceBounds.h;
 const hasEdges=(stage.edges||[]).length>0;
 // Dense tables and racks with no physical links require more stable rows.
 const candidates=hasEdges
  ?[[.52,.55],[.6,.62],[.67,.69],[.75,.77],[.83,.85],[.62,.8],[.8,.62],[.92,.92],[1,1]]
  :[[.58,.6],[.66,.68],[.74,.76],[.83,.85],[.92,.92],[1,1]];
 const minX=Math.min(...nodes.map(n=>Number(n.x)||0)),minY=Math.min(...nodes.map(n=>Number(n.y)||0));
 // Avoid quadratic rescoring loops on very large imported diagrams.
 const options=nodes.length>1250?[candidates[Math.floor(candidates.length*.68)], [1,1]]:
  nodes.length>600?[candidates[0],candidates[Math.floor(candidates.length*.55)], [1,1]]:candidates;
 let best=stage,bestScore=Infinity,bestScale=[1,1];
 for(const [kx,ky] of options){
  // No mutation of the input; all IDs, styles, labels and edge endpoints survive.
  const trial=clone(stage);
  const tx=x=>minX+((Number(x)||0)-minX)*kx;
  const ty=y=>minY+((Number(y)||0)-minY)*ky;
  const target=new Map();
  for(const n of trial.nodes){n.x=Math.round(tx(n.x)*100)/100;n.y=Math.round(ty(n.y)*100)/100;
   target.set(n.id,{x:n.x,y:n.y});
  }
  trial.zones=(trial.zones||[]).map(z=>Array.isArray(z)&&z.length>=5?
   [z[0],tx(z[1]),ty(z[2]),Math.max(1,Number(z[3])*kx),Math.max(1,Number(z[4])*ky)]:z);
  // The expanded dimensions are not an immutable minimum for the preview.
  trial.width=300;trial.height=300;
  const resolved=atlasAntiStickGraph(trial,gap);
  if(atlasAntiStickViolations(resolved,Math.max(0,gap-2)))continue;
  const b=atlasCompactVisibleBounds(resolved),area=b.w*b.h;
  const areaRatio=area/Math.max(1,baseArea);
  const cableRatio=hasEdges?atlasDirectCableLength(resolved)/Math.max(1,baseCable):1;
  // Subtract the common translation introduced by padding the positive canvas;
  // only *relative* node displacement is a distortion of the imported layout.
  let shifts=[];
  for(const n of resolved.nodes){const t=target.get(n.id);if(t)shifts.push({dx:n.x-t.x,dy:n.y-t.y});}
  const median=(values)=>{const v=values.sort((a,b)=>a-b);return v[Math.floor(v.length/2)]||0;};
  const globalX=median(shifts.map(v=>v.dx)),globalY=median(shifts.map(v=>v.dy));
  const groupSize=Math.max(250,Math.sqrt(baseArea/Math.max(1,nodes.length))*.42);
  const movement=shifts.reduce((sum,v)=>sum+Math.hypot(v.dx-globalX,v.dy-globalY),0)/Math.max(1,shifts.length)/groupSize;
  const ratio=b.w/Math.max(1,b.h);
  const aspectPenalty=ratio>2.8?ratio/2.8-1:ratio<.48?.48/ratio-1:0;
  // Compress whitespace, shorten links and avoid collisions without destroying
  // recognisable groups/columns. Penalise aggressive shifts by the solver.
  const score=areaRatio*.55+(hasEdges?cableRatio*.3:0)+
   Math.min(3,movement)*.11+aspectPenalty*.045;
  if(score<bestScore){bestScore=score;best=resolved;bestScale=[kx,ky];}
 }
 // Preserve zone extents within the new unbounded SVG viewport.
 const outer=atlasCompactVisibleBounds(best);
 const zoneRight=Math.max(0,...(best.zones||[]).filter(z=>Array.isArray(z)&&z.length>=5).map(z=>Number(z[1])+Number(z[3])));
 const zoneBottom=Math.max(0,...(best.zones||[]).filter(z=>Array.isArray(z)&&z.length>=5).map(z=>Number(z[2])+Number(z[4])));
 best.width=Math.min(200000,Math.ceil(Math.max(outer.x+outer.w,zoneRight)+gap+70));
 best.height=Math.min(200000,Math.ceil(Math.max(outer.y+outer.h,zoneBottom)+gap+70));
 best.atlasCompactScale=bestScale;
 return best;
}
/* v2.8 anti-stick: 2 centimetres of *diagram geometry*, not a screen-space
 * promise at arbitrary zoom or monitor DPI. 96 CSS pixels/inch at 100% gives
 * 75.59 coordinate units. Each equipment group consists of an icon and its
 * full hostname/IP caption. The gap is imposed BETWEEN distinct groups; an
 * icon and its own caption must remain adjacent. No scale or glyph is changed.
 * This is a deterministic geometrical constraint pass; the source is cloned. */
const ATLAS_ANTISTICK_CM=2;
const ATLAS_ANTISTICK_GAP=ATLAS_AUTO_GROUP_GAP;
function atlasAntiStickBox(n){return atlasScaledEquipmentMetrics(n).box;}
function atlasAntiStickOverlap(a,b,gap=ATLAS_ANTISTICK_GAP){
 return a.x<b.x+b.w+gap-1e-6&&b.x<a.x+a.w+gap-1e-6&&a.y<b.y+b.h+gap-1e-6&&b.y<a.y+a.h+gap-1e-6;
}
function atlasAntiStickViolations(g,gap=ATLAS_ANTISTICK_GAP){
 const boxes=(g.nodes||[]).map(atlasAntiStickBox);
 let conflicts=0;for(let i=0;i<boxes.length;i++)for(let j=i+1;j<boxes.length;j++)if(atlasAntiStickOverlap(boxes[i],boxes[j],gap))conflicts++;
 return conflicts;
}
function atlasAntiStickGraph(g,gap=ATLAS_ANTISTICK_GAP){
 if(!g||!Array.isArray(g.nodes))return g?clone(g):g;
 const copy=clone(g);
 if(copy.nodes.length<2){copy.atlasAntiStickVisual=true;return copy;}
 // Preserve stable source reading order and nearest rows/columns.  When a
 // collision is found, shift a complete equipment group on *one* axis, not
 // its label independently; connected edges then follow its existing ID.
 const ordered=copy.nodes.map((n,i)=>({n,i,initialX:Number(n.x)||0,initialY:Number(n.y)||0})).sort((a,b)=>a.initialY-b.initialY||a.initialX-b.initialX||a.i-b.i);
 const occupied=[];let moves=0;
 for(const item of ordered){
  const n=item.n,box=atlasAntiStickBox(n);
  if(!occupied.some(o=>atlasAntiStickOverlap(box,o.box,gap))){occupied.push({box,n});continue;}
  let dx=0,dy=0,valid=false;
  // Guaranteed safe candidates: far enough to the right, below, or above all
  // previously occupied boxes whose projections could conflict.
  const yr=occupied.filter(o=>box.y<o.box.y+o.box.h+gap&&o.box.y<box.y+box.h+gap);
  const xr=occupied.filter(o=>box.x<o.box.x+o.box.w+gap&&o.box.x<box.x+box.w+gap);
  const right=Math.max(0,...yr.map(o=>o.box.x+o.box.w+gap+2-box.x));
  const down=Math.max(0,...xr.map(o=>o.box.y+o.box.h+gap+2-box.y));
  const candidates=[{dx:right,dy:0,axis:'x'},{dx:0,dy:down,axis:'y'}];
  // Maintain recognizable rows and columns: strongly favor the axis on which
  // the original sources were already separated, provided it can clear them.
  let nearest=occupied[0],bestDist=Infinity;
  for(const o of occupied)if(atlasAntiStickOverlap(box,o.box,gap)){
   const dist=Math.hypot(box.x-o.box.x,box.y-o.box.y);
   if(dist<bestDist){bestDist=dist;nearest=o;}
  }
  const preferX=Math.abs(item.initialX-(Number(nearest.n.x)||0))>=Math.abs(item.initialY-(Number(nearest.n.y)||0));
  candidates.sort((a,b)=>{
   const cost=c=>Math.hypot(c.dx,c.dy)*(c.axis===(preferX?'x':'y')?.77:1);
   return cost(a)-cost(b);
  });
  for(const c of candidates){
   const moved={x:box.x+c.dx,y:box.y+c.dy,w:box.w,h:box.h};
   if(!occupied.some(o=>atlasAntiStickOverlap(moved,o.box,gap))){dx=c.dx;dy=c.dy;valid=true;break;}
  }
  if(!valid){dx=Math.max(0,...occupied.map(o=>o.box.x+o.box.w+gap+2-box.x));dy=0;}
  n.x=Math.round((Number(n.x)+dx)*100)/100;
  n.y=Math.round((Number(n.y)+dy)*100)/100;
  occupied.push({n,box:{...box,x:box.x+dx,y:box.y+dy}});
  if(dx||dy)moves++;
 }
 // Keep the enlarged SVG geometry within the visible positive editor canvas.
 const physical=copy.nodes.map(atlasAntiStickBox);
 const shiftX=Math.max(0,ATLAS_AUTO_GROUP_GAP-Math.min(...physical.map(b=>b.x)));
 const shiftY=Math.max(0,ATLAS_AUTO_GROUP_GAP-Math.min(...physical.map(b=>b.y)));
 if(shiftX||shiftY){
  for(const n of copy.nodes){n.x=Math.round((Number(n.x)+shiftX)*100)/100;n.y=Math.round((Number(n.y)+shiftY)*100)/100;}
  copy.zones=(copy.zones||[]).map(z=>Array.isArray(z)&&z.length>=5?[z[0],Number(z[1])+shiftX,Number(z[2])+shiftY,z[3],z[4]]:z);
  moves+=copy.nodes.length;
 }
 copy.atlasAntiStickVisual=true;
 // No new atlasAntiStickCm attribute: automatic visual layout is not a saved XML edit.
 copy.atlasOptimizedView=true; // Reconnect/reroute cables around their moved equipment.
 const b=atlasAutoPlaceLabels(copy); // expands below to include any shifted labels
 const right=Math.max(0,...copy.nodes.map(n=>atlasAntiStickBox(n).x+atlasAntiStickBox(n).w),...Array.from(b.values()).map(q=>q.x+q.w));
 const bottom=Math.max(0,...copy.nodes.map(n=>atlasAntiStickBox(n).y+atlasAntiStickBox(n).h),...Array.from(b.values()).map(q=>q.y+q.h));
 copy.width=Math.min(200000,Math.max(Number(copy.width)||0,Math.ceil(right+gap+60)));
 copy.height=Math.min(200000,Math.max(Number(copy.height)||0,Math.ceil(bottom+gap+60)));
 copy.atlasAntiStickMoved=moves;
 return copy;
}
/* Intelligent visual-only cable paths: prefer the original straight line;
 * if it intersects another device or its caption, test orthogonal detours.
 * The original mxCell edge, endpoints and styles remain intact. */
function atlasSegmentHitsBox(x1,y1,x2,y2,b){
 let low=0,high=1;const dx=x2-x1,dy=y2-y1;
 for(const [p,q] of [[-dx,x1-b.x],[dx,b.x+b.w-x1],[-dy,y1-b.y],[dy,b.y+b.h-y1]]){
  if(Math.abs(p)<1e-9){if(q<0)return false;continue;}
  const t=q/p;if(p<0){if(t>high)return false;low=Math.max(low,t);}else{if(t<low)return false;high=Math.min(high,t);}
 }
 return low<=high;
}
/* Rectilinear visibility routing: when simple rails cannot clear enlarged
 * devices, construct a bounded obstacle-aware grid and find a clear detour.
 * This only changes displayed SVG paths, never the mxCell XML. */
function atlasFindClearCableRoute(start,end,obstacles){
 const margin=1300;
 const l=Math.min(start[0],end[0])-margin,r=Math.max(start[0],end[0])+margin;
 const t=Math.min(start[1],end[1])-margin,b=Math.max(start[1],end[1])+margin;
 const near=obstacles.filter(o=>o.x<=r&&o.x+o.w>=l&&o.y<=b&&o.y+o.h>=t);
 if(near.length>85)return null; // bounded time for giant imported drawings
 const X=new Set([start[0],end[0]]),Y=new Set([start[1],end[1]]);
 for(const o of near){X.add(Math.max(30,Math.round(o.x-3)));X.add(Math.round(o.x+o.w+3));Y.add(Math.max(30,Math.round(o.y-3)));Y.add(Math.round(o.y+o.h+3));}
 const xs=[...X].sort((a,b)=>a-b),ys=[...Y].sort((a,b)=>a-b),nx=xs.length,ny=ys.length;
 if(nx*ny>32000)return null;
 const sx=xs.indexOf(start[0]),sy=ys.indexOf(start[1]),tx=xs.indexOf(end[0]),ty=ys.indexOf(end[1]);
 const node=(x,y)=>x*ny+y;
 const source=node(sx,sy),target=node(tx,ty);
 const allowed=new Uint8Array(nx*ny);
 for(let i=0;i<nx;i++)for(let j=0;j<ny;j++){
  const x=xs[i],y=ys[j];
  allowed[node(i,j)]=near.some(o=>x>o.x&&x<o.x+o.w&&y>o.y&&y<o.y+o.h)?0:1;
 }
 if(!allowed[source]||!allowed[target])return null;
 // Binary heap; state has one of two incoming travel directions.
 const total=nx*ny*2,dist=new Float64Array(total),prev=new Int32Array(total);
 dist.fill(Infinity);prev.fill(-1);
 const heap=[];
 const push=(cost,state)=>{const item=[cost,state];let i=heap.length;heap.push(item);while(i>0){const p=(i-1)>>1;if(heap[p][0]<=item[0])break;heap[i]=heap[p];i=p;}heap[i]=item;};
 const pop=()=>{const top=heap[0],last=heap.pop();if(heap.length){let i=0;while(i*2+1<heap.length){let ch=i*2+1;if(ch+1<heap.length&&heap[ch+1][0]<heap[ch][0])ch++;if(last[0]<=heap[ch][0])break;heap[i]=heap[ch];i=ch;}heap[i]=last;}return top;};
 for(let dir=0;dir<2;dir++){dist[source*2+dir]=0;push(0,source*2+dir);}
 const endX=end[0],endY=end[1],heur=(i,j)=>Math.abs(xs[i]-endX)+Math.abs(ys[j]-endY);
 let last=-1,iterations=0;
 while(heap.length&&iterations++<95000){
  const [priority,state]=pop();const u=state>>1,dir=state&1;
  const ix=Math.floor(u/ny),iy=u%ny;
  if(priority>dist[state]+heur(ix,iy)+.001)continue;
  if(u===target){last=state;break;}
  for(const [dx,dy,nextDir] of [[-1,0,0],[1,0,0],[0,-1,1],[0,1,1]]){
   const xx=ix+dx,yy=iy+dy;if(xx<0||xx>=nx||yy<0||yy>=ny)continue;
   const v=node(xx,yy);if(!allowed[v])continue;
   const a=[xs[ix],ys[iy]],bb=[xs[xx],ys[yy]];
   if(near.some(o=>atlasSegmentHitsBox(a[0],a[1],bb[0],bb[1],o)))continue;
   const d=Math.abs(bb[0]-a[0])+Math.abs(bb[1]-a[1]);
   const cost=dist[state]+d+(dir===nextDir?0:58);
   const next=v*2+nextDir;
   if(cost+1e-6>=dist[next])continue;
   dist[next]=cost;prev[next]=state;push(cost+heur(xx,yy),next);
  }
 }
 if(last<0)return null;
 const result=[];
 for(let q=last;q>=0;q=prev[q]){const u=q>>1,ix=Math.floor(u/ny),iy=u%ny;result.push([xs[ix],ys[iy]]);}
 result.reverse();
 // Never trust a local visibility subset: validate the whole drawn cable.
 for(let i=1;i<result.length;i++)for(const box of obstacles)if(atlasSegmentHitsBox(...result[i-1],...result[i],box))return null;
 const compact=[];
 for(const pt of result){
  while(compact.length>=2){const a=compact[compact.length-2],b=compact[compact.length-1];
   if((Math.abs(a[0]-b[0])<1e-6&&Math.abs(b[0]-pt[0])<1e-6)||(Math.abs(a[1]-b[1])<1e-6&&Math.abs(b[1]-pt[1])<1e-6))compact.pop();else break;
  }
  compact.push(pt);
 }
 return compact;
}
// A crossing with another cable is avoidable only where geometry permits;
// endpoints shared by two cables may still legitimately converge.
function atlasInteriorCableCross(a,b,c,d){
 const o=(p,q,r)=>(q[0]-p[0])*(r[1]-p[1])-(q[1]-p[1])*(r[0]-p[0]);
 if(Math.max(a[0],b[0])<Math.min(c[0],d[0])||Math.max(c[0],d[0])<Math.min(a[0],b[0])||Math.max(a[1],b[1])<Math.min(c[1],d[1])||Math.max(c[1],d[1])<Math.min(a[1],b[1]))return false;
 const v1=o(a,b,c),v2=o(a,b,d),v3=o(c,d,a),v4=o(c,d,b);
 return v1*v2<-.001&&v3*v4<-.001;
}
function atlasRouteEdge(e,a,b,allNodes,labelPlan,previousRoutes=[]){
 const base=edgeGeometry(e,a,b),nodes=allNodes||[];
 const aBox=atlasScaledEquipmentMetrics(a),bBox=atlasScaledEquipmentMetrics(b);
 const ax=aBox.iconBox?aBox.iconBox.x+aBox.iconBox.w/2:base.x1, bx=bBox.iconBox?bBox.iconBox.x+bBox.iconBox.w/2:base.x2;
 const ay=aBox.iconBox?aBox.iconBox.y+aBox.iconBox.h/2:base.y1, by=bBox.iconBox?bBox.iconBox.y+bBox.iconBox.h/2:base.y2;
 // Cable ports are placed at the *enlarged icon boundary*, not inside the
 // hostname/IP caption beneath the icon.
 const directX=bx-ax,directY=by-ay;
 const nearVertical=Math.abs(directX)<Math.max(140,Math.abs(directY)*.32);
 const aSide=nearVertical?1:(directX>=0?1:-1);
 const bSide=nearVertical?1:(directX>=0?-1:1);
 const p0=aBox.iconBox?[ax+aSide*(aBox.iconBox.w/2+5),ay]:[base.x1,base.y1];
 const p1=bBox.iconBox?[bx+bSide*(bBox.iconBox.w/2+5),by]:[base.x2,base.y2];
 const obstacles=[];
 for(const n of nodes){
  const isEnd=n.id===a.id||n.id===b.id;
  const metrics=atlasScaledEquipmentMetrics(n);
  if(metrics.isText){if(!isEnd)obstacles.push(metrics.box);continue;}
  if(!isEnd)obstacles.push(metrics.iconBox);
  // Include *both end-device captions*, so cables do not cross their own IPs.
  const c=labelPlan?.get(n.id);if(c)obstacles.push({x:c.x,y:c.y,w:c.w,h:c.h});
 }
 const channel=Math.max(62,ATLAS_CONNECTION_SCALE*8),clear=ATLAS_CONNECTION_SCALE*2.8;
 const ox=x=>Math.round(x);
 const midpointX=(p0[0]+p1[0])/2,midpointY=(p0[1]+p1[1])/2;
 const minX=Math.min(p0[0],p1[0]),maxX=Math.max(p0[0],p1[0]);
 const minY=Math.min(p0[1],p1[1]),maxY=Math.max(p0[1],p1[1]);
 const xRails=new Set([midpointX,minX-channel,maxX+channel]);
 const yRails=new Set([midpointY,minY-channel,maxY+channel]);
 for(const b of obstacles){
  // Limit candidate rails to obstacles near either endpoint.  Crossing
  // remote unrelated racks should not change the legibility of local cables.
  if(b.x<maxX+1900&&b.x+b.w>minX-1900&&b.y<maxY+1900&&b.y+b.h>minY-1900){
   xRails.add(ox(b.x-channel));xRails.add(ox(b.x+b.w+channel));
   yRails.add(ox(b.y-channel));yRails.add(ox(b.y+b.h+channel));
  }
 }
 const tries=[[p0,p1],[p0,[p1[0],p0[1]],p1],[p0,[p0[0],p1[1]],p1]];
 for(const x of xRails)tries.push([p0,[x,p0[1]],[x,p1[1]],p1]);
 for(const y of yRails)tries.push([p0,[p0[0],y],[p1[0],y],p1]);
 // Two different side-rails can route past several adjacent device groups.
 const xrailList=[...xRails].sort((x,y)=>Math.abs(x-midpointX)-Math.abs(y-midpointX)).slice(0,12);
 const yrailList=[...yRails].sort((x,y)=>Math.abs(x-midpointY)-Math.abs(y-midpointY)).slice(0,12);
 for(const x of xrailList)for(const y of yrailList){
  tries.push([p0,[x,p0[1]],[x,y],[p1[0],y],p1]);
  tries.push([p0,[p0[0],y],[x,y],[x,p1[1]],p1]);
 }
 let best=tries[0],bestScore=Infinity;
 const expanded=obstacles.map(b=>({x:b.x-clear,y:b.y-clear,w:b.w+2*clear,h:b.h+2*clear}));
 for(const pts of tries){let crosses=0,dist=0;
  for(let i=1;i<pts.length;i++){
   const [x1,y1]=pts[i-1],[x2,y2]=pts[i];
   dist+=Math.hypot(x2-x1,y2-y1);
   for(const box of expanded)if(atlasSegmentHitsBox(x1,y1,x2,y2,box))crosses++;
  }
  // Prefer orthogonal electrical diagrams: diagonal shortcuts generate
  // visual spaghetti on an expanded topology even without hitting icons.
  let diagonal=0,otherCableCrosses=0;
  for(let i=1;i<pts.length;i++){
   const a=pts[i-1],b=pts[i],dx=Math.abs(a[0]-b[0]),dy=Math.abs(a[1]-b[1]);
   if(dx>4&&dy>4)diagonal+=(dx+dy)*.7;
   for(const old of previousRoutes){const op=old.routePoints||[];
    for(let j=1;j<op.length;j++)if(atlasInteriorCableCross(a,b,op[j-1],op[j]))otherCableCrosses++;
   }
  }
  const score=crosses*1e7+dist+diagonal+otherCableCrosses*1150+Math.max(0,pts.length-2)*55;
  if(score<bestScore){bestScore=score;best=pts;}

 }
 if(bestScore>=1e7){
  const clearRoute=atlasFindClearCableRoute(p0,p1,expanded);
  if(clearRoute&&clearRoute.length>=2)best=clearRoute;
 }
 let total=0;const lengths=[];
 for(let i=1;i<best.length;i++){const length=Math.hypot(best[i][0]-best[i-1][0],best[i][1]-best[i-1][1]);lengths.push(length);total+=length;}
 let left=base.t*total,point=best[0],tangent=[1,0];
 for(let i=0;i<lengths.length;i++){
  const l=lengths[i];if(left<=l||i===lengths.length-1){const u=l>0?left/l:0;
   point=[best[i][0]+(best[i+1][0]-best[i][0])*u,best[i][1]+(best[i+1][1]-best[i][1])*u];
   tangent=l>0?[(best[i+1][0]-best[i][0])/l,(best[i+1][1]-best[i][1])/l]:[1,0];break;
  }left-=l;
 }
 const path=best.map((p,i)=>(i?'L':'M')+' '+p[0]+' '+p[1]).join(' ');
 return {...base,x1:p0[0],y1:p0[1],x2:p1[0],y2:p1[1],path,lx:point[0]-tangent[1]*base.off,ly:point[1]+tangent[0]*base.off,routePoints:best};
}
/* Visual-only collision-aware cable-caption placement. Other equipment,
 * its IP/name, ЦОД notes and already positioned cable captions are obstacles.
 * The input Draw.io XML and every edge source/target ID remain untouched. */

function atlasPlaceConnectionLabels(g,devicePlan,routes){
 const unit=650,margin=ATLAS_CONNECTION_LABEL_GAP,maxWorld=195000;
 const buckets=new Map(),accepted=new Map(),segmentGrid=new Map();
 const cellKey=(x,y)=>x+','+y;
 function cells(b,pad=margin){
  const out=[];
  for(let x=Math.floor((b.x-pad)/unit);x<=Math.floor((b.x+b.w+pad)/unit);x++)
   for(let y=Math.floor((b.y-pad)/unit);y<=Math.floor((b.y+b.h+pad)/unit);y++)out.push(cellKey(x,y));
  return out;
 }
 function register(b){for(const k of cells(b)){if(!buckets.has(k))buckets.set(k,[]);buckets.get(k).push(b);}}
 function collisions(b){
  const seen=new Set();let clashes=0;
  for(const k of cells(b))for(const o of buckets.get(k)||[]){
   if(seen.has(o))continue;seen.add(o);
   if(b.x<o.x+o.w+margin&&o.x<b.x+b.w+margin&&b.y<o.y+o.h+margin&&o.y<b.y+b.h+margin)clashes++;
  }
  return clashes;
 }
 for(const n of g.nodes||[]){
  const sp=atlasScaledEquipmentMetrics(n),p=devicePlan.get(n.id);
  if(sp.isText)register(sp.box);
  else{register(sp.iconBox);if(p)register({x:p.x,y:p.y,w:p.w,h:p.h});}
 }
 // Cable geometry is soft-obstacle data. Never change the original XML edge.
 const allSegments=[];
 for(const e of g.edges||[]){
  const route=routes.get(e.id);if(!route)continue;
  const pts=route.routePoints?.length?route.routePoints:[[route.x1,route.y1],[route.x2,route.y2]];
  for(let i=1;i<pts.length;i++){
   const a=pts[i-1],b=pts[i],len=Math.hypot(b[0]-a[0],b[1]-a[1]);if(len<3)continue;
   const seg={id:e.id,a,b,len,dx:(b[0]-a[0])/len,dy:(b[1]-a[1])/len};
   seg.box={x:Math.min(a[0],b[0]),y:Math.min(a[1],b[1]),w:Math.abs(a[0]-b[0]),h:Math.abs(a[1]-b[1])};
   allSegments.push(seg);
   for(const k of cells(seg.box,5)){if(!segmentGrid.has(k))segmentGrid.set(k,[]);segmentGrid.get(k).push(seg);}
  }
 }
 function crossingPenalty(b,id){
  let n=0;const seen=new Set();
  for(const k of cells(b,0))for(const seg of segmentGrid.get(k)||[]){
   if(seg.id===id||seen.has(seg))continue;seen.add(seg);
   if(atlasSegmentHitsBox(seg.a[0],seg.a[1],seg.b[0],seg.b[1],b))n++;
  }
  return n;
 }
 const ordered=(g.edges||[]).filter(e=>e.label&&routes.has(e.id)).slice()
  .sort((a,b)=>atlasEdgeLabelDimensions(b).w*atlasEdgeLabelDimensions(b).h-atlasEdgeLabelDimensions(a).w*atlasEdgeLabelDimensions(a).h);
 for(const e of ordered){
  const route=routes.get(e.id);
  const own=allSegments.filter(seg=>seg.id===e.id);
  if(!own.length)continue;
  // Try the largest text first, but prefer a smaller readable bubble on its
  // own cable over a huge one displaced across unrelated racks.
  let chosen=null,bestScore=Infinity;
  // Built-in adaptive label: center an unobstructed compact capsule ON a real
  // cable segment. The line runs behind the solid label background, not a
  // long dashed leader. Use the smallest readable scale only when needed.
  for(const scale of [6,5.5,5,4.5,4,3.5,3,2.5,2]){
   for(const maxChars of [30,23,18,14]){
    const spec=atlasEdgeLabelDimensions(e,scale,maxChars);
    for(const seg of own){
     const horizontal=Math.abs(seg.dx)>=Math.abs(seg.dy);
     const along=horizontal?spec.w:spec.h;
     const across=horizontal?spec.h:spec.w;
     if(along+margin*1.5>seg.len)continue;
     for(const t of [.5,.37,.63]){
      const lx=seg.a[0]+(seg.b[0]-seg.a[0])*t;
      const ly=seg.a[1]+(seg.b[1]-seg.a[1])*t;
      const box={x:lx-spec.w/2,y:ly-spec.h/2,w:spec.w,h:spec.h};
      if(box.x<margin||box.y<margin||box.x+box.w>maxWorld||box.y+box.h>maxWorld)continue;
      if(collisions(box)||crossingPenalty(box,e.id))continue;
      const score=(6-scale)*320+(30-maxChars)*2+Math.abs(t-.5)*60;
      if(score<bestScore){bestScore=score;chosen={lx,ly,box,scale,maxChars,conflicts:0,
       anchorX:lx,anchorY:ly,embedded:true,pointerVerifiedRedundant:true};}
     }
    }
   }
   if(chosen)break; // prefer readable label before a narrower/shorter one
  }
  if(!chosen){
  const scales=[6,5,4.5,3.75,3,2.5,2];
  const wraps=[30,23,18,14];
  for(const scale of scales){
   for(const maxChars of wraps){
    const spec=atlasEdgeLabelDimensions(e,scale,maxChars),w=spec.w,h=spec.h;
    const bounds=(x,y)=>({x:x-w/2,y:y-h/2,w,h});
    const dimsPenalty=(ATLAS_CONNECTION_SCALE-scale)*260+(30-maxChars)*4;
    for(const seg of own){
     const nx=-seg.dy,ny=seg.dx;
     const clearance=(Math.abs(nx)*w+Math.abs(ny)*h)/2+margin;
     for(const t of [.5,.25,.75]){
      const bx=seg.a[0]+(seg.b[0]-seg.a[0])*t,by=seg.a[1]+(seg.b[1]-seg.a[1])*t;
      for(const side of [-1,1]){
       for(const distanceFactor of [1,1.5,2]){
        for(const tangentShift of [0,-.28,.28]){
         const shift=seg.len*tangentShift;
         const x=bx+nx*clearance*side*distanceFactor+seg.dx*shift;
         const y=by+ny*clearance*side*distanceFactor+seg.dy*shift;
         const box=bounds(x,y);
         if(box.x<margin||box.y<margin||box.x+box.w>maxWorld||box.y+box.h>maxWorld)continue;
         const clash=collisions(box);
         if(clash)continue;
         const penalty=crossingPenalty(box,e.id);
         const distanceFromCable=clearance*(distanceFactor-1);
         const distanceFromBase=Math.hypot(bx-route.lx,by-route.ly);
         const score=dimsPenalty+distanceFromCable*4+distanceFromBase*.035+penalty*105;
         if(score<bestScore){
          bestScore=score;
          chosen={lx:x,ly:y,box,scale,maxChars,conflicts:0,
           anchorX:bx+seg.dx*shift,anchorY:by+seg.dy*shift,pointerLength:Math.max(0,clearance*(distanceFactor-1)+margin)};
         }
        }
       }
      }
     }
    }
   }
   // We have a good near-cable placement with only a small typography penalty;
   // do not search smaller scales merely to shave a few pixels.
   if(chosen&&bestScore<(ATLAS_CONNECTION_SCALE-scale+1)*260)break;
  }
  }
  if(!chosen){
   // Only in a saturated area: retain an explicit short pointer from the
   // closest cable segment and keep all original label text readable.
   const scale=3.75,maxChars=18,spec=atlasEdgeLabelDimensions(e,scale,maxChars);
   let score=Infinity;
   for(const seg of own){
    for(const side of [-1,1]){
     const nx=-seg.dy,ny=seg.dx;
     for(let ring=1;ring<=40;ring++){
      const d=((Math.abs(nx)*spec.w+Math.abs(ny)*spec.h)/2+margin)*(1+ring*.28);
      const bx=(seg.a[0]+seg.b[0])/2,by=(seg.a[1]+seg.b[1])/2;
      const x=bx+side*nx*d,y=by+side*ny*d;
      const box={x:x-spec.w/2,y:y-spec.h/2,w:spec.w,h:spec.h};
      if(box.x<margin||box.y<margin||box.x+box.w>maxWorld||box.y+box.h>maxWorld)continue;
      const clashes=collisions(box),p=clashes*1e8+d;
      if(p<score){score=p;chosen={lx:x,ly:y,box,scale,maxChars,conflicts:clashes,anchorX:bx,anchorY:by};}
      if(chosen?.conflicts===0)break;
     }
     if(chosen?.conflicts===0)break;
    }
    if(chosen?.conflicts===0)break;
   }
  }
  if(!chosen){
   const scale=3.75,maxChars=18,spec=atlasEdgeLabelDimensions(e,scale,maxChars);
   chosen={lx:route.lx,ly:route.ly,box:{x:route.lx-spec.w/2,y:route.ly-spec.h/2,w:spec.w,h:spec.h},scale,maxChars,conflicts:1,anchorX:route.lx,anchorY:route.ly};
  }
  if(chosen?.conflicts){
   // A crowded page must never ship labels painted over hostnames or icons.
   // Reserve a visually separate, collision-free continuation of the canvas
   // only for the few cables that cannot fit next to their own route.
   const spec=atlasEdgeLabelDimensions(e,chosen.scale,chosen.maxChars);
   const occupiedBottom=Math.max(0,...(g.nodes||[]).map(n=>{
    const r=atlasScaledEquipmentMetrics(n).box;return r.y+r.h;
   }),...Array.from(accepted.values()).map(q=>q.box.y+q.box.h));
   const origin=own[0],bx=(origin.a[0]+origin.b[0])/2,by=(origin.a[1]+origin.b[1])/2;
   for(let row=0;row<1200;row++){
    const y=occupiedBottom+spec.h/2+margin*3+row*(spec.h+margin*2);
    if(y+spec.h/2>maxWorld)break;
    for(const x of [Math.max(spec.w/2+margin,route.lx),Math.max(spec.w/2+margin,bx),spec.w/2+margin]){
     const box={x:x-spec.w/2,y:y-spec.h/2,w:spec.w,h:spec.h};
     if(box.x<margin||box.x+box.w>maxWorld||collisions(box))continue;
     chosen={lx:x,ly:y,box,scale:chosen.scale,maxChars:chosen.maxChars,conflicts:0,anchorX:bx,anchorY:by};
     break;
    }
    if(chosen.conflicts===0)break;
   }
  }
  register(chosen.box);accepted.set(e.id,chosen);
 }
 // Remove *only* a short, geometrically redundant helper pointer.
 // If another real connection passes within the label corridor, keep the
 // leader so the cable-to-caption association cannot be misread.
 for(const [id,p] of accepted){
  const b=p.box,ax=p.anchorX,ay=p.anchorY;
  const px=Math.min(b.x+b.w,Math.max(b.x,ax)),py=Math.min(b.y+b.h,Math.max(b.y,ay));
  const d=Math.hypot(px-ax,py-ay);
  if(d>margin*1.5)continue;
  const corridor=margin*2.5;
  const padded={x:b.x-corridor,y:b.y-corridor,w:b.w+corridor*2,h:b.h+corridor*2};
  const seen=new Set();let ambiguous=false;
  for(const key of cells(padded,0))for(const seg of segmentGrid.get(key)||[]){
   if(seg.id===id||seen.has(seg))continue;seen.add(seg);
   if(atlasSegmentHitsBox(seg.a[0],seg.a[1],seg.b[0],seg.b[1],padded)){ambiguous=true;break;}
  }
  p.pointerVerifiedRedundant=!ambiguous;
 }
 return accepted;
}

// ACTIONS-116. Each cable leaves its device by a short straight stub, then
// takes a clearance-aware orthogonal path. SVG geometry only: no graph rewrite.
function atlas116RouteEdge(e,a,b,g,labelPlan,previousRoutes=[]){
 const base=edgeGeometry(e,a,b);
 if(e.route==='straight'||e.sourceDrawioWaypoints?.length)return base;
 const mA=atlasScaledEquipmentMetrics(a),mB=atlasScaledEquipmentMetrics(b);
 const boxA=mA.iconBox||mA.box,boxB=mB.iconBox||mB.box;
 if(!boxA||!boxB)return base;
 const cx=o=>o.x+o.w/2,cy=o=>o.y+o.h/2;
 const dx=cx(boxB)-cx(boxA),dy=cy(boxB)-cy(boxA);
 const h1=dx>=0?'E':'W',h2=dx>=0?'W':'E';
 const v1=dy>=0?'S':'N',v2=dy>=0?'N':'S';
 const pairs=[[h1,h2],[v1,v2],[h1,v2],[v1,h2]];
 const port=(box,side)=>{
  const vec={E:[1,0],W:[-1,0],S:[0,1],N:[0,-1]}[side];
  const border=[cx(box)+vec[0]*box.w/2,cy(box)+vec[1]*box.h/2];
  const anchor=[border[0]+vec[0]*8,border[1]+vec[1]*8];
  const outer=[anchor[0]+vec[0]*34,anchor[1]+vec[1]*34];
  return {anchor,outer};
 };
 // Keep an air gap around other hardware, labels and resizable icons.
 const obstacles=[];
 for(const n of g.nodes||[]){
  const metrics=atlasScaledEquipmentMetrics(n),isEndpoint=n.id===a.id||n.id===b.id;
  if(!isEndpoint){const box=metrics.isText?metrics.box:metrics.iconBox;
   if(box)obstacles.push(box);}
  const cap=labelPlan?.get(n.id);
  if(cap&&Number.isFinite(cap.x)&&Number.isFinite(cap.y))obstacles.push({x:cap.x,y:cap.y,w:cap.w,h:cap.h});
 }
 const blocks=obstacles.map(o=>({x:o.x-16,y:o.y-16,w:o.w+32,h:o.h+32}));
 const segmentClear=(a,b)=>!blocks.some(o=>atlasSegmentHitsBox(a[0],a[1],b[0],b[1],o));
 let best=null,bestScore=Infinity;
 for(const [sideA,sideB] of pairs){
  const p=port(boxA,sideA),q=port(boxB,sideB);
  if(!segmentClear(p.anchor,p.outer)||!segmentClear(q.outer,q.anchor))continue;
  let route=atlasFindClearCableRoute(p.outer,q.outer,blocks);
  if(!route){
   // Simple no-obstacle fallback, without diagonal shortcuts.
   const tries=[
    [p.outer,[q.outer[0],p.outer[1]],q.outer],
    [p.outer,[p.outer[0],q.outer[1]],q.outer],
   ];
   route=tries.find(t=>t.every((point,i)=>!i||segmentClear(t[i-1],point)))||null;
  }
  if(!route||route.length<2)continue;
  const pts=[p.anchor,...route,q.anchor],out=[];
  for(const point of pts){
   if(out.length&&Math.hypot(point[0]-out[out.length-1][0],point[1]-out[out.length-1][1])<.5)continue;
   while(out.length>=2){
    const a=out[out.length-2],b=out[out.length-1];
    if((Math.abs(a[0]-b[0])<.001&&Math.abs(b[0]-point[0])<.001)||
       (Math.abs(a[1]-b[1])<.001&&Math.abs(b[1]-point[1])<.001))out.pop();else break;
   }
   out.push(point);
  }
  if(out.length<2||out.some((p,i)=>i&&((Math.abs(p[0]-out[i-1][0])>.01&&Math.abs(p[1]-out[i-1][1])>.01)||!segmentClear(out[i-1],p))))continue;
  let length=0,crosses=0;
  for(let i=1;i<out.length;i++){
   length+=Math.abs(out[i][0]-out[i-1][0])+Math.abs(out[i][1]-out[i-1][1]);
   for(const prev of previousRoutes){const old=prev.routePoints||[];
    for(let j=1;j<old.length;j++)if(atlasInteriorCableCross(out[i-1],out[i],old[j-1],old[j]))crosses++;
   }
  }
  // Prefer the nearest-facing ports, fewer turns and the shortest safe route.
  const priority=pairs.findIndex(pair=>pair[0]===sideA&&pair[1]===sideB);
  let reversals=0;
  for(let i=1;i+1<out.length;i++){
   const v=[out[i][0]-out[i-1][0],out[i][1]-out[i-1][1]];
   const w=[out[i+1][0]-out[i][0],out[i+1][1]-out[i][1]];
   if(v[0]*w[0]+v[1]*w[1]<-0.1)reversals++;
  }
  const score=length+Math.max(0,out.length-2)*62+crosses*180+priority*16+reversals*650;
  if(score<bestScore){bestScore=score;best=out;}
 }
 if(!best){
  // Fail safely in geometries with overlapping devices, without deleting a link.
  return atlas113OrthogonalEdge(e,a,b,base);
 }
 let remaining=best.reduce((s,p,i)=>i?s+Math.hypot(p[0]-best[i-1][0],p[1]-best[i-1][1]):s,0)*base.t;
 let labelPoint=best[0],tangent=[1,0];
 for(let i=1;i<best.length;i++){
  const p=best[i-1],q=best[i],len=Math.hypot(q[0]-p[0],q[1]-p[1]);
  if(remaining>len&&i<best.length-1){remaining-=len;continue;}
  const t=len?Math.max(0,Math.min(1,remaining/len)):0;
  labelPoint=[p[0]+(q[0]-p[0])*t,p[1]+(q[1]-p[1])*t];
  tangent=len?[(q[0]-p[0])/len,(q[1]-p[1])/len]:tangent;
  break;
 }
 const p=best[0],q=best[best.length-1];
 return {...base,x1:p[0],y1:p[1],x2:q[0],y2:q[1],dx:q[0]-p[0],dy:q[1]-p[1],
  len:Math.max(1,Math.hypot(q[0]-p[0],q[1]-p[1])),lx:labelPoint[0]-tangent[1]*base.off,
  ly:labelPoint[1]+tangent[0]*base.off,path:'M '+best.map(point=>point.join(' ')).join(' L '),routePoints:best};
}

function atlasPlanVisualGeometry(g){
 const labelPlan=atlasAutoPlaceLabels(g);
 const nodes=new Map(g.nodes.map(n=>[n.id,n]));
 const routes=new Map(),laidCables=[];
 for(const e of g.edges||[]){
  const a=nodes.get(e.from),b=nodes.get(e.to);
  if(a&&b){
   const r=e.route==='straight'||e.sourceDrawioWaypoints?.length?edgeGeometry(e,a,b):atlas116RouteEdge(e,a,b,g,labelPlan,laidCables);
   routes.set(e.id,r);if(r.routePoints)laidCables.push(r);
  }
 }
 const edgePlan=atlasPlaceConnectionLabels(g,labelPlan,routes);
 let right=300,bottom=300;
 for(const n of g.nodes){const sp=atlasScaledEquipmentMetrics(n).box;right=Math.max(right,sp.x+sp.w);bottom=Math.max(bottom,sp.y+sp.h);}
 for(const a of edgePlan.values()){right=Math.max(right,a.box.x+a.box.w);bottom=Math.max(bottom,a.box.y+a.box.h);}
 for(const r of routes.values())for(const point of r.routePoints||[]){right=Math.max(right,point[0]);bottom=Math.max(bottom,point[1]);}
 for(const p of labelPlan.values()){right=Math.max(right,p.x+p.w);bottom=Math.max(bottom,p.y+p.h);}
 g.width=Math.min(200000,Math.max(Number(g.width)||1600,Math.ceil(right+ATLAS_CONNECTION_LABEL_GAP+70)));
 g.height=Math.min(200000,Math.max(Number(g.height)||1330,Math.ceil(bottom+ATLAS_CONNECTION_LABEL_GAP+70)));
 return {labelPlan,routes,edgePlan};
}
function innerSVG(g,overview=false,cachedPlan=null){const brief=overview&&zoom<.23&&g.nodes.length>=350;const nodes=new Map(g.nodes.map(n=>[n.id,n]));const {labelPlan,routes,edgePlan}=cachedPlan||atlasPlanVisualGeometry(g);const edges=g.edges.map(e=>{
 const a=nodes.get(e.from),b=nodes.get(e.to);if(!a||!b)return '';
 const m=routes.get(e.id),sty=LINK_STYLES[linkType(e)],on=selectedEdge===e.id;
 return `<g class="edge-group ${on?'selected':''}" data-edge-id="${escapeHTML(e.id)}"><title>${escapeHTML(e.label||sty.name)}</title><path class="edge-visual" d="${m.path||`M ${m.x1} ${m.y1} L ${m.x2} ${m.y2}`}" fill="none" stroke="${on?'#e5ffff':sty.color}" stroke-width="${(on?sty.width+1.5:sty.width)*ATLAS_CONNECTION_SCALE}" stroke-dasharray="${sty.dash?sty.dash.split(/\s+/).map(v=>Number(v)*ATLAS_CONNECTION_SCALE).join(' '):''}" opacity=".87"/><path class="edge-hit" d="${m.path||`M ${m.x1} ${m.y1} L ${m.x2} ${m.y2}`}" fill="none"/></g>`;
}).join('');const ns=g.nodes.map(n=>{
 const type=n.type==='switch'&&roleFor(n)==='core'?'core':(TYPES[n.type]?n.type:'switch'),inf=TYPES[type],x=Number(n.x),y=Number(n.y),role=roleFor(n),chosen=selectedNode===n.id;
 if(type==='text'){
  const name=String(n.label??''),lines=atlasTextNodeLines(n);
  const font=atlasTextFont(n),step=font+1,box=atlasScaledEquipmentMetrics(n).box;
  const labels=lines.map((line,i)=>`<tspan x="${x+6}" y="${y+19+i*step}">${escapeHTML(line)}</tspan>`).join('');
  return `<g class="node atlas-text-node ${chosen?'selected':''}" data-id="${escapeHTML(n.id)}" style="--node-color:${inf.color}"><title>${escapeHTML(name)}</title><rect class="node-frame" x="${box.x}" y="${box.y}" width="${box.w}" height="${box.h}" rx="6" fill="transparent" stroke="none" pointer-events="all"/><g class="atlas-device-annotation" pointer-events="none" transform="${atlasNodeVisualTransform(x+6,y+19)}"><text class="node-label" font-size="${font}" font-family="system-ui" font-weight="${atlasTextWeight(n)}" fill="${atlasTextColor(n)}">${labels}</text></g></g>`;
 }
 if(brief)return `<g class="node ${chosen?'selected':''}" data-id="${escapeHTML(n.id)}" style="--node-color:${inf.color}"><title>${escapeHTML(n.label)}</title><rect class="node-frame" x="${x}" y="${y}" width="${NX}" height="${NY}" fill="transparent" stroke="none" pointer-events="all"/><path d="M ${x+NX/2-10} ${y+NY/2} h20" stroke="${inf.color}" stroke-width="5" stroke-linecap="round"/></g>`;
 const sp=labelPlan.get(n.id),parts=sp?.parts||atlasDeviceParts(n,inf.name);
 const layout=sp?.name||atlasDeviceLabelLayout(parts.name,!!parts.ips.length);
 const sourceStyle=String(n.sourceDrawioStyle||'');
 const imageMatch=sourceStyle.match(/(?:^|;)image=(data:image\/(?:png|jpeg|gif|webp|svg\+xml);base64,[a-z0-9+/=]+)(?:;|$)/i);
 const originalIcon=imageMatch?imageMatch[1].trim().replace(/&amp;/g,'&'):'';
 const safeImage=/^data:image\/(?:png|jpeg|gif|webp|svg\+xml);base64,[a-z0-9+/=]+$/i.test(originalIcon);
 const iconMarkup=safeImage
  ?`<image x="${x+NX/2-16}" y="${y+4}" width="32" height="32" href="${escapeHTML(originalIcon)}" preserveAspectRatio="xMidYMid meet"/>`
  :iconGroup(type,x+NX/2-16,y+4,32,inf.color);
 const vlanIdMatch=String(n.vlan||parts.name||'').match(/(?:^|\b)VLAN[\s:#-]*(\d{1,4})\b|^(\d{1,4})$/i);
 const vlanId=(n.type==='vlan_segment'||n.type==='svi_interface')?(vlanIdMatch?.[1]||vlanIdMatch?.[2]||''):'';
 const vlanBadge=vlanId?`<text x="${x+NX/2+15}" y="${y+40}" text-anchor="middle" fill="#fff" font-family="system-ui" font-size="9" font-weight="800" paint-order="stroke" stroke="#0e1e32" stroke-width="2" pointer-events="none">${escapeHTML(vlanId)}</text>`:'';
 const labelSvg=layout.lines.map((line,i)=>`<tspan x="${x+NX/2}" y="${y+layout.firstY+i*layout.lineHeight}">${escapeHTML(line)}</tspan>`).join('');
 const ipLines=sp?.ips||parts.ips;
 const nameLastY=y+layout.firstY+(layout.lines.length-1)*layout.lineHeight;
 const ipY=nameLastY+17;
 const atlas115Dims=atlas115IconSize(n),atlas115Box=atlasScaledEquipmentMetrics(n).iconBox;
 const iconScaleTransform=atlasNodeVisualTransform(x+NX/2,y+20,atlas115Dims.w/40,atlas115Dims.h/36);
 const textScaleTransform=atlasNodeVisualTransform(x+NX/2,y+layout.firstY);
 const ipSvg=ipLines.map((line,i)=>`<tspan x="${x+NX/2}" y="${ipY+i*13}">${escapeHTML(line)}</tspan>`).join('');
 const dx=sp?.dx||0,dy=sp?.dy||0;
 const leader=(Math.hypot(dx,dy-(atlasScaledEquipmentMetrics(n).baseDy))>30)?`<path class="atlas-label-leader" d="M ${x+NX/2} ${y+20+18*ATLAS_DEVICE_SCALE} L ${x+NX/2+dx} ${y+layout.firstY+dy-layout.font*ATLAS_DEVICE_SCALE}" stroke="${inf.color}" stroke-width="2" stroke-dasharray="6 8" opacity=".45" fill="none" pointer-events="none"/>`:'';
 return `<g class="node ${chosen?'selected':''}" data-id="${escapeHTML(n.id)}" style="--node-color:${inf.color}"><title>${escapeHTML(parts.raw)}${n.ip?' · '+escapeHTML(n.ip):''}</title><rect class="node-frame" x="${atlas115Box.x}" y="${atlas115Box.y}" width="${atlas115Box.w}" height="${atlas115Box.h}" rx="8" fill="transparent" stroke="none" pointer-events="all"/><g class="atlas-device-symbol" transform="${iconScaleTransform}"><rect class="node-icon-box" x="${x+NX/2-20}" y="${y+2}" width="40" height="36" rx="8" fill="#0d1d30" stroke="${inf.color}" stroke-opacity=".34" stroke-width=".7"/>${iconMarkup}${vlanBadge}</g>${leader}<g class="atlas-device-caption" data-label-id="${escapeHTML(n.id)}" data-label-x="${sp?.x??0}" data-label-y="${sp?.y??0}" data-label-w="${sp?.w??0}" data-label-h="${sp?.h??0}" data-label-overlap="${sp?.overlap??0}" transform="translate(${dx} ${dy})"><g class="atlas-caption-visual" transform="${textScaleTransform}"><text class="node-label" text-anchor="middle" font-size="${layout.font}" font-weight="800" font-family="system-ui" fill="#f0faff">${labelSvg}</text>${ipSvg?`<text class="node-subtitle" text-anchor="middle" font-size="11" font-family="monospace" fill="#a2e3f5">${ipSvg}</text>`:''}</g></g>${overview&&chosen&&document.body.classList.contains('atlas-admin-edit')?`<g class="atlas115-resize-handle" data-resize-node="${escapeHTML(n.id)}" aria-label="Изменить размер значка" transform="translate(${atlas115Box.x+atlas115Box.w-12} ${atlas115Box.y+atlas115Box.h-12})"><rect class="atlas115-resize-bg" x="-11" y="-11" width="33" height="33" rx="7"/><path class="atlas115-resize-mark" d="M -1 13 L 13 -1 M 7 13 L 13 7"/></g>`:''}</g>`;

}).join('');const edgeLabels=brief?'':g.edges.map(e=>{if(!e.label)return '';const route=routes.get(e.id);return route?renderEdgeLabel(e,route,edgePlan.get(e.id)):'';}).join('');return zoneSvg(g)+edges+ns+edgeLabels;}
function svgMarkup(g,metadata=false){const body=innerSVG(g);const meta=metadata?`<metadata id="network-atlas-data">${escapeHTML(JSON.stringify(g))}</metadata>`:'';return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${g.width||1600} ${g.height||1330}" width="${g.width||1600}" height="${g.height||1330}">${meta}<rect width="100%" height="100%" fill="#0c192b"/>${body}</svg>`;}
const atlasEditorAutoLayoutFingerprint=new WeakMap();
function atlasEditorSpacingFingerprint(g){
 return (g.nodes||[]).map(n=>[n.id,n.x,n.y,n.label,n.ip,n.type,n.showIp,n.vlan].join(':')).join('|');
}
function atlasEnsureEditorAutoSpacing(g){
 // Never rewrite the original coordinate map of an unrecognized Draw.io
 // drawing merely because the editor opened it.
 if(g?.atlasSourceFidelityMode)return;
 // During a drag keep the node under the pointer. Snap to a free location on
 // release; source Draw.io XML is serialized ONLY by an explicit save action.
 if(drag||atlas115ResizeDrag||atlas117Drag)return;
 const state=atlasEditorSpacingFingerprint(g);
 if(atlasEditorAutoLayoutFingerprint.get(g)===state)return;
 const arranged=atlasElasticLayoutGraph(g,{alreadyExpanded:!!g.atlasElasticAutoLayout});
 if(arranged&&arranged.nodes){
  g.nodes=arranged.nodes;g.zones=arranged.zones;g.width=arranged.width;g.height=arranged.height;
  g.atlasOptimizedView=true;g.atlasAutoDistanceVisual=true;g.atlasElasticAutoLayout=true;
 }
 atlasEditorAutoLayoutFingerprint.set(g,atlasEditorSpacingFingerprint(g));
}
function renderGraphOnly(){const g=selectedGraph(),svg=el('networkSVG');if(!g||!svg)return;
 atlasEnsureEditorAutoSpacing(g);
 // Automatic visual geometry is kept in the editor draft. Source Draw.io
 // isn't written by loading or showing the diagram.
 const geometry=innerSVG(g,true);
 svg.setAttribute('viewBox',`0 0 ${g.width||1600} ${g.height||1330}`);
 svg.innerHTML=geometry;atlas117PaintSelection(svg);setCanvasPixels();
 el('count').textContent=`${g.nodes.length} устройств · ${g.edges.length} связей`;scheduleMiniBase();}
function renderPalette(){
 const place=el('devicePalette');if(!place)return;
 let controls=el('atlasPaletteControls');
 if(!controls){
  controls=document.createElement('div');controls.id='atlasPaletteControls';controls.className='atlas-palette-controls';
  controls.innerHTML='<input id="atlasPaletteSearch" type="search" placeholder="Найти оборудование…" aria-label="Поиск оборудования" autocomplete="off"><select id="atlasPaletteFamily" aria-label="Категория оборудования"><option value="">Все категории</option></select><output id="atlasPaletteCount" aria-live="polite"></output>';
  place.before(controls);
  const sel=controls.querySelector('select');for(const family of DEVICE_FAMILIES){const option=document.createElement('option');option.value=family;option.textContent=family;sel.append(option);}const other=document.createElement('option');other.value='Другие';other.textContent='Другие';sel.append(other);
 }
 const total=Object.entries(TYPES).filter(([k])=>k!=='text').length;
 document.querySelector('.palette-head .pill')?.replaceChildren(document.createTextNode(total+' типов'));
 place.innerHTML=Object.entries(TYPES).filter(([key])=>key!=='text').map(([key,info])=>`<button type="button" class="palette-item" draggable="true" data-kind="${key}" data-family="${escapeHTML(info.family)}" style="--type:${info.color}" title="Добавить: ${escapeHTML(info.name)}"><span class="palette-icon"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">${iconGroup(key,0,0,48,info.color)}</svg></span><span class="palette-label"><b>${escapeHTML(info.code)}</b><small>${escapeHTML(info.name)}</small></span></button>`).join('');
 place.querySelectorAll('[data-kind]').forEach(b=>{b.onclick=()=>{if(atlas113InsertEdgeId)atlas113InsertOnEdge(b.dataset.kind);else addNode(b.dataset.kind);};b.ondragstart=evt=>{evt.dataTransfer.setData('text/plain','network-atlas:'+b.dataset.kind);evt.dataTransfer.effectAllowed='copy';};});
 const apply=()=>{const term=el('atlasPaletteSearch').value.toLocaleLowerCase('ru').trim(),family=el('atlasPaletteFamily').value;let visible=0;
  for(const btn of place.querySelectorAll('[data-kind]')){const info=TYPES[btn.dataset.kind];btn.hidden=!!(family&&info.family!==family)||!!(term&&!`${info.name} ${info.code} ${btn.dataset.kind}`.toLocaleLowerCase('ru').includes(term));if(!btn.hidden)visible++;}
  el('atlasPaletteCount').textContent=`Показано ${visible} из ${total}`;
 };
 el('atlasPaletteSearch').oninput=apply;el('atlasPaletteFamily').onchange=apply;apply();
}
function svgDimensions(){
 const g=selectedGraph();if(g)return {width:g.width||1600,height:g.height||1330};
 const img=el('legacyDiagram');if(img)return {width:Number(img.dataset.baseWidth)||1600,height:Number(img.dataset.baseHeight)||1100};
 return null;
}
function zoomTarget(){return el('networkSVG')||el('legacyDiagram');}
function updateZoomControls(){
 el('zoomLabel').textContent=Math.round(zoom*100)+'%';
 const enabled=!!(selectedGraph()||active().legacySvg);
 for(const id of ['zoomOut','zoomIn','zoomFit','zoom100','panToggle','focusToggle'])el(id).disabled=!enabled;
 el('panToggle').classList.toggle('active',panMode);el('panToggle').setAttribute('aria-pressed',String(panMode));
 el('focusToggle').setAttribute('aria-pressed',String(focusMode));
 el('focusToggle').textContent=focusMode?'⛶ Выйти из полного экрана':'⛶ На весь экран';if(el('atlas113FullscreenHeader'))el('atlas113FullscreenHeader').textContent=focusMode?'⛶ Выйти':'⛶ На весь экран';
 el('zoomOut').disabled=!enabled||zoom<=ZOOM_MIN;el('zoomIn').disabled=!enabled||zoom>=ZOOM_MAX;
 el('viewport').classList.toggle('is-pan',panMode||spacePan);
}
function setCanvasPixels(){
 const canvas=zoomTarget(),d=svgDimensions();if(!canvas||!d)return;
 canvas.style.width=(d.width*zoom)+'px';canvas.style.height=(d.height*zoom)+'px';
 canvas.style.transform=`translate(${canvasPanX}px,${canvasPanY}px)`;
}
function setZoom(factor,clientX=null,clientY=null){
 const canvas=zoomTarget(),v=el('viewport');if(!canvas)return;
 const newZoom=Math.min(ZOOM_MAX,Math.max(ZOOM_MIN,Math.round(Number(factor)*1000)/1000));
 if(!Number.isFinite(newZoom))return;
 const r=v.getBoundingClientRect(),cx=clientX??(r.left+r.width/2),cy=clientY??(r.top+r.height/2);
 const before=canvas.getBoundingClientRect(),x=(cx-before.left)/zoom,y=(cy-before.top)/zoom;
 const oldBrief=zoom<.23;zoom=newZoom;setCanvasPixels();if(oldBrief!==(zoom<.23)&&selectedGraph()?.nodes.length>=350)renderGraphOnly();
 const after=canvas.getBoundingClientRect();
 v.scrollLeft+=after.left+x*zoom-cx;
 v.scrollTop+=after.top+y*zoom-cy;
 updateZoomControls();requestMiniDraw();
}
// Changes the sheet dimensions, NOT the viewport zoom (saved in graph / original Draw.io).
function atlasCanvasBounds(g){
 const neededW=Math.max(300,...g.nodes.map(n=>n.x+(n.type==='text'?190:NX)+12),...(g.zones||[]).map(z=>Number(z[1])+Number(z[3])+12));
 const neededH=Math.max(300,...g.nodes.map(n=>n.y+(n.type==='text'?48:NY)+12),...(g.zones||[]).map(z=>Number(z[2])+Number(z[4])+12));
 return {width:Math.ceil(neededW),height:Math.ceil(neededH)};
}
function atlasApplySpacing20(){
 const g=selectedGraph();if(!g||g.nodes.length<2)return notice('Нужно не менее двух объектов',true);
 // Preserve the original center distances and topology; no modification until this click.
 const result=atlasSpreadGraph(g);g.nodes=result.nodes;g.zones=result.zones;g.width=result.width;g.height=result.height;
 g.atlasOptimizedView=true;g.atlasExpandedSpacing=20;
 save();render();fitWholeScheme();notice('Интервалы +20% · линии перестроены · отмена доступна');
}
function atlasOpenCanvasSize(){
 const g=selectedGraph();if(!g)return notice('Откройте редактируемую схему',true);
 el('atlasCanvasWidth').value=String(Math.round(g.width||1600));
 el('atlasCanvasHeight').value=String(Math.round(g.height||1330));
 const dialog=el('atlasCanvasSizeDialog');if(dialog.parentElement!==document.body)document.body.append(dialog);dialog.showModal();el('atlasCanvasWidth').focus();
}
function atlasGrowCanvas(which){
 for(const dimension of which==='both'?['width','height']:[which]){
  const input=el(dimension==='width'?'atlasCanvasWidth':'atlasCanvasHeight');
  input.value=String(Math.min(200000,Math.ceil((Number(input.value)||300)*1.25)));
 }
}
function atlasApplyCanvasSize(e){
 e.preventDefault();const g=selectedGraph();if(!g)return;
 const w=Number(el('atlasCanvasWidth').value),h=Number(el('atlasCanvasHeight').value);
 if(!Number.isSafeInteger(w)||!Number.isSafeInteger(h)||w<300||h<300||w>200000||h>200000){notice('Ширина и высота должны быть целыми числами от 300 до 200 000',true);return;}
 const bounds=atlasCanvasBounds(g);
 if(w<bounds.width||h<bounds.height){notice('Поле слишком маленькое: для существующих элементов нужно не менее '+bounds.width+' × '+bounds.height,true);return;}
 if(w===g.width&&h===g.height){el('atlasCanvasSizeDialog').close();return;}
 g.width=w;g.height=h;if(directDrawioEdit)directDrawioEdit.manualCanvasSize=true;
 save();render();el('atlasCanvasSizeDialog').close();
 notice('Размер рабочего поля: '+w+' × '+h+' (масштаб оборудования не изменён)');
}
function fitWholeScheme(){
 const canvas=zoomTarget(),v=el('viewport'),d=svgDimensions();if(!canvas||!d)return;
 canvasPanX=0;canvasPanY=0;setCanvasPixels();
 const style=getComputedStyle(v),padX=(parseFloat(style.paddingLeft)||0)+(parseFloat(style.paddingRight)||0),padY=(parseFloat(style.paddingTop)||0)+(parseFloat(style.paddingBottom)||0);
 const factor=Math.min((v.clientWidth-padX-18)/d.width,(v.clientHeight-padY-18)/d.height);
 setZoom(Math.max(ZOOM_MIN,Math.min(ZOOM_MAX,factor)));
 // Fit is always centered, even after a long pan at another zoom.
 v.scrollLeft=Math.max(0,(v.scrollWidth-v.clientWidth)/2);
 v.scrollTop=Math.max(0,(v.scrollHeight-v.clientHeight)/2);
 requestMiniDraw();
}
function centerOnWorld(x,y){
 const canvas=zoomTarget(),v=el('viewport');if(!canvas)return;
 const vr=v.getBoundingClientRect(),sr=canvas.getBoundingClientRect();
 v.scrollLeft+=(sr.left+Number(x)*zoom)-(vr.left+v.clientWidth/2);
 v.scrollTop+=(sr.top+Number(y)*zoom)-(vr.top+v.clientHeight/2);
 requestMiniDraw();
}
function legacySvgSize(xml){
 try{const node=new DOMParser().parseFromString(xml,'image/svg+xml').documentElement;
 const vb=(node.getAttribute('viewBox')||'').trim().split(/[\s,]+/).map(Number);
 const toPx=(raw)=>{if(!raw)return NaN;const m=String(raw).trim().match(/^([0-9]+(?:\.[0-9]+)?)\s*(px|mm|cm|in|pt|pc)?$/i);if(!m)return NaN;const scale={px:1,mm:96/25.4,cm:96/2.54,in:96,pt:96/72,pc:16};return Number(m[1])*scale[(m[2]||'px').toLowerCase()];};
 let w=toPx(node.getAttribute('width')),h=toPx(node.getAttribute('height'));
 if(!Number.isFinite(w)||w<=0)w=vb.length===4?vb[2]:1600;
 if(!Number.isFinite(h)||h<=0)h=vb.length===4?vb[3]:1100;
 return {width:Math.max(300,Math.min(10000,w||1600)),height:Math.max(300,Math.min(10000,h||1100))};
 }catch(_){return {width:1600,height:1100};}
}
function render(){
 const entry=active(),v=el('viewport'),changed=renderedDiagramId!==selected;
 if(renderedDiagramId&&zoomTarget())viewportSnapshots.set(renderedDiagramId,{zoom,x:v.scrollLeft,y:v.scrollTop,px:canvasPanX,py:canvasPanY});
 const previous=changed?viewportSnapshots.get(selected):{zoom,x:v.scrollLeft,y:v.scrollTop};
 if(changed){zoom=previous?.zoom??1;canvasPanX=previous?.px??0;canvasPanY=previous?.py??0;atlasCloseInspector();atlas117Selected.clear();atlas117Drag=null;atlas117DiagramId=selected;}
 showTree();el('viewTitle').textContent=entry.name;
 el('viewSubtitle').textContent=entry.type==='folder'?'Раздел сетевой документации':entry.graph?'Клик / двойной клик по линии — подпись · Колесо — масштаб · Пробел + мышь — сдвиг':'Векторная подложка без распознанных узлов';
 const g=selectedGraph();el('repairDrawio').hidden=!(g&&g.nodes.some(n=>n.sourceDrawioId));for(const id of ['newNode','newText','newLink','removeNode','exportSVG','exportJSON','atlasCanvasSize','atlasAutoSpread'])el(id).disabled=!g;
 el('atlas117Select').disabled=!g;el('atlas117ExportPdf').disabled=!g;el('atlas117ExportDrawio').disabled=!g;atlas117PaintButton();
 el('newLink').classList.toggle('active',linkMode);el('count').textContent=g?`${g.nodes.length} устройств · ${g.edges.length} связей`:'Раздел / документ';
 el('status').textContent=linkMode?'Режим связи: выберите первое и второе устройство. ESC отменяет режим.':'LOCAL · Линия: клик — выбор, двойной клик — подпись · Колесо — масштаб · Пробел — сдвиг.';
 v.replaceChildren();
 if(entry.type==='folder')v.innerHTML='<div class="empty"><strong>Раздел: '+escapeHTML(entry.name)+'</strong><span>Добавьте схему или вложенный раздел слева</span></div>';
 else if(entry.legacySvg){const img=document.createElement('img');img.id='legacyDiagram';img.className='canvas';img.alt='Импортированный SVG (только просмотр)';img.src='data:image/svg+xml;base64,'+btoa(unescape(encodeURIComponent(entry.legacySvg)));const d=legacySvgSize(entry.legacySvg);img.dataset.baseWidth=d.width;img.dataset.baseHeight=d.height;v.append(img);}
 else if(g){const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.id='networkSVG';svg.setAttribute('viewBox',`0 0 ${g.width||1600} ${g.height||1330}`);svg.classList.add('canvas');v.append(svg);renderGraphOnly();bindSvg(svg);}
 renderedDiagramId=selected;
 setCanvasPixels();
 if(previous){v.scrollLeft=previous.x;v.scrollTop=previous.y;}
 else if(zoomTarget())fitWholeScheme();
 miniBase=null;el('miniMapPanel').hidden=!g;
 if(g)scheduleMiniBase();
 updateZoomControls();renderInspector();atlasRefreshInspectorButton();
}

// ACTIONS-117: marquee selects graph nodes (and free text), never rewrites edges.
function atlas117PaintButton(){
 const b=el('atlas117Select');if(!b)return;
 b.setAttribute('aria-pressed',String(atlas117Mode));b.classList.toggle('active',atlas117Mode);
 document.body.classList.toggle('atlas117-marquee-active',atlas117Mode);
}
function atlas117Toggle(value=!atlas117Mode){
 atlas117Mode=!!value;atlas117Drag=null;atlas117Selected.clear();
 if(atlas117Mode){linkMode=false;linkFrom=null;panMode=false;spacePan=false;updateZoomControls();}
 atlas117PaintButton();renderGraphOnly();
 if(atlas117Mode)notice('Потяните рамку по пустому полю, затем перетащите любое выделенное устройство. ESC — выход.');
}
function atlas117PaintSelection(svg){
 if(!svg)return;
 if(atlas117Selected.size){for(const el of svg.querySelectorAll('.node[data-id]')){
  el.classList.toggle('atlas117-node-selected',atlas117Selected.has(el.dataset.id));
 }}
 if(atlas117Drag?.kind==='marquee'){
  const {x1,y1,x2,y2}=atlas117Drag;
  const rect=document.createElementNS('http://www.w3.org/2000/svg','rect');
  rect.id='atlas117MarqueeRect';rect.setAttribute('x',String(Math.min(x1,x2)));
  rect.setAttribute('y',String(Math.min(y1,y2)));rect.setAttribute('width',String(Math.abs(x2-x1)));
  rect.setAttribute('height',String(Math.abs(y2-y1)));rect.setAttribute('class','atlas117-rubberband');
  rect.setAttribute('pointer-events','none');svg.append(rect);
 }
}
function atlas117PointerDown(evt,svg){
 const g=selectedGraph();if(!g)return;
 const p=svgPoint(evt,svg);if(!Number.isFinite(p.x)||!Number.isFinite(p.y))return;
 const hit=evt.target.closest?.('.node[data-id]');
 if(hit){
  const id=hit.dataset.id;
  if(!atlas117Selected.has(id))atlas117Selected=new Set([id]);
  const originals=new Map(g.nodes.filter(n=>atlas117Selected.has(n.id)).map(n=>[n.id,{x:Number(n.x),y:Number(n.y)}]));
  atlas117Drag={kind:'move',pointerId:evt.pointerId,firstX:p.x,firstY:p.y,originals,changed:false};
 }else{
  atlas117Selected.clear();atlas117Drag={kind:'marquee',pointerId:evt.pointerId,x1:p.x,y1:p.y,x2:p.x,y2:p.y};
 }
 selectedNode=null;selectedEdge=null;selectedZone=null;atlasCloseInspector();
 drag=null;atlas115ResizeDrag=null;linkMode=false;renderGraphOnly();
 try{svg.setPointerCapture(evt.pointerId);}catch(_){ }
 evt.preventDefault();evt.stopPropagation();
}
function atlas117PointerMove(evt,svg){
 const d=atlas117Drag;if(!d||d.pointerId!==evt.pointerId)return;
 const p=svgPoint(evt,svg);if(!Number.isFinite(p.x)||!Number.isFinite(p.y))return;
 if(d.kind==='marquee'){
  d.x2=p.x;d.y2=p.y;
  const rect=svg.querySelector('#atlas117MarqueeRect');
  if(rect){rect.setAttribute('x',Math.min(d.x1,p.x));rect.setAttribute('y',Math.min(d.y1,p.y));rect.setAttribute('width',Math.abs(p.x-d.x1));rect.setAttribute('height',Math.abs(p.y-d.y1));}
 }else{
  const g=selectedGraph();if(!g)return;
  let dx=p.x-d.firstX,dy=p.y-d.firstY;
  for(const origin of d.originals.values()){dx=Math.max(dx,-origin.x);dy=Math.max(dy,-origin.y);}
  for(const n of g.nodes){const origin=d.originals.get(n.id);if(!origin)continue;
   n.x=Math.round(Math.min(200000,Math.max(0,origin.x+dx)));
   n.y=Math.round(Math.min(200000,Math.max(0,origin.y+dy)));
  }
  d.changed=d.changed||Math.abs(dx)>0.3||Math.abs(dy)>0.3;
  // Keep graph layout out of the user-controlled movement.
  atlasEditorAutoLayoutFingerprint.set(g,atlasEditorSpacingFingerprint(g));
  renderGraphOnly();
 }
 evt.preventDefault();
}
function atlas117PointerEnd(svg){
 const d=atlas117Drag;if(!d)return;
 if(d.kind==='marquee'){
  const left=Math.min(d.x1,d.x2),right=Math.max(d.x1,d.x2),top=Math.min(d.y1,d.y2),bottom=Math.max(d.y1,d.y2);
  const chosen=new Set();const g=selectedGraph();
  if(g&&right-left>=4&&bottom-top>=4){for(const n of g.nodes){
   const b=atlasScaledEquipmentMetrics(n).box;
   if(b.x<right&&b.x+b.w>left&&b.y<bottom&&b.y+b.h>top)chosen.add(n.id);
  }}
  atlas117Selected=chosen;
  notice(chosen.size?'Выбрано элементов: '+chosen.size+' · тяните за любой из них':'В рамке нет устройств');
 }else if(d.changed){
  const g=selectedGraph();if(g){
   for(const n of g.nodes){if(d.originals.has(n.id)){
    const b=atlasScaledEquipmentMetrics(n).box;atlasEnsureEditorSpace(g,b.x,b.y,b.w,b.h);
    if(directDrawioEdit&&n.sourceDrawioId)directDrawioEdit.manualNodes.add(n.sourceDrawioId);
   }}
   atlasEditorAutoLayoutFingerprint.set(g,atlasEditorSpacingFingerprint(g));
   save();notice('Группа перемещена: '+d.originals.size+' элементов');
  }
 }
 atlas117Drag=null;renderGraphOnly();
}

// ACTIONS-117: offline editable Draw.io export and dependency-free PDF export.
function atlas117DrawioXml(g){
 const ids=new Map();g.nodes.forEach((n,i)=>ids.set(n.id,'n'+(i+1)));
 const nodes=g.nodes.map((n,i)=>{
  const id=ids.get(n.id),b=atlasScaledEquipmentMetrics(n).box;
  const attrs=`atlasType="${escapeHTML(n.type||'switch')}" atlasIp="${escapeHTML(n.ip||'')}" atlasMac="${escapeHTML(n.mac||'')}" atlasVlan="${escapeHTML(n.vlan||'')}" atlasNote="${escapeHTML(n.note||'')}" atlasLevel="${escapeHTML(n.level||'')}" atlasIconW="${Number(n.atlasIconW)||240}" atlasIconH="${Number(n.atlasIconH)||216}" atlasShowIp="${n.showIp===false?'0':'1'}" atlasTextSize="${Number(n.textFontSize)||14}" atlasTextWrap="${Number(n.textWrapWidth)||340}" atlasTextColor="${escapeHTML(n.textFontColor||'#f3fcff')}" atlasTextBold="${n.textFontBold===false?'0':'1'}"`;
  const text=n.type==='text';
  const color=TYPES[n.type]?.color||'#40d7f0';const style=text?'text;html=0;align=center;verticalAlign=middle;':'rounded=1;whiteSpace=wrap;html=0;fillColor=#18354a;strokeColor='+color+';fontColor=#f3fcff;';
  return `<mxCell id="${id}" value="${escapeHTML(n.label||'')}" ${attrs} style="${style}" vertex="1" parent="1"><mxGeometry x="${Number(n.x)||0}" y="${Number(n.y)||0}" width="${text?Math.max(120,b.w):Math.max(40,b.w)}" height="${text?Math.max(30,b.h):Math.max(40,b.h)}" as="geometry"/></mxCell>`;
 }).join('');
 const links=g.edges.filter(e=>ids.has(e.from)&&ids.has(e.to)).map((e,i)=>{
  const color=e.kind==='fiber'?'#1ecbff':'#b8e9f5';
  return `<mxCell id="e${i+1}" value="${escapeHTML(e.label||'')}" atlasKind="${escapeHTML(e.kind||'copper')}" atlasLabelT="${Number.isFinite(Number(e.labelT))?Number(e.labelT):.5}" atlasLabelOffset="${Number.isFinite(Number(e.labelOffset))?Number(e.labelOffset):-18}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=0;strokeColor=${color};strokeWidth=2;endArrow=none;" edge="1" parent="1" source="${ids.get(e.from)}" target="${ids.get(e.to)}"><mxGeometry relative="1" as="geometry"/></mxCell>`;
 }).join('');
 const model=`<mxGraphModel dx="${Number(g.width)||1600}" dy="${Number(g.height)||1200}" grid="1" gridSize="10" page="1" pageScale="1" pageWidth="${Number(g.width)||1600}" pageHeight="${Number(g.height)||1200}" atlasCanvasWidth="${Number(g.width)||1600}" atlasCanvasHeight="${Number(g.height)||1200}"><root><mxCell id="0"/><mxCell id="1" parent="0"/>${nodes}${links}</root></mxGraphModel>`;
 return `<?xml version="1.0" encoding="UTF-8"?><mxfile host="app.diagrams.net" version="24.0.0"><diagram name="${escapeHTML(g.name||'Схема')}">${model}</diagram></mxfile>`;
}
function atlas117ExportDrawio(){
 const g=selectedGraph();if(!g)return;
 download(nameSafe(g.name)+'.drawio',atlas117DrawioXml(g),'application/xml;charset=utf-8');
 notice('Схема Draw.io экспортирована');
}
// ACTIONS-118: content bounds (not whole sheet) drive the PDF page fit.
// Computation is on a clone, because layout planning adjusts canvas dimensions.
function atlas118PdfBounds(g,plan){
 let minX=Infinity,minY=Infinity,maxX=-Infinity,maxY=-Infinity;
 function pt(x,y){x=Number(x);y=Number(y);if(!Number.isFinite(x)||!Number.isFinite(y))return;minX=Math.min(minX,x);minY=Math.min(minY,y);maxX=Math.max(maxX,x);maxY=Math.max(maxY,y);}
 function box(b){if(!b)return;const x=Number(b.x),y=Number(b.y),w=Number(b.w),h=Number(b.h);if([x,y,w,h].every(Number.isFinite)&&w>=0&&h>=0){pt(x,y);pt(x+w,y+h);}}
 for(const n of g.nodes||[]){
  const m=atlasScaledEquipmentMetrics(n);
  if(m.isText)box(m.box);else box(m.iconBox);
  const cap=plan.labelPlan.get(n.id);if(cap)box(cap);else if(!m.isText)box(m.captionBox);
 }
 for(const z of g.zones||[])if(Array.isArray(z)&&z.length>=5)box({x:Number(z[1]),y:Number(z[2]),w:Number(z[3]),h:Number(z[4])});
 for(const r of plan.routes.values()){
  if(r.routePoints?.length)for(const p of r.routePoints)pt(p[0],p[1]);
  else{pt(r.x1,r.y1);pt(r.x2,r.y2);}
 }
 for(const label of plan.edgePlan.values())box(label.box);
 if(!Number.isFinite(minX)||!Number.isFinite(minY)||!Number.isFinite(maxX)||!Number.isFinite(maxY))return {x:0,y:0,w:1200,h:900};
 // Physical margin in diagram units, not the arbitrary large background canvas.
 const margin=55;
 const x=Math.floor(minX-margin),y=Math.floor(minY-margin);
 return {x,y,w:Math.max(160,Math.ceil(maxX+margin-x)),h:Math.max(120,Math.ceil(maxY+margin-y))};
}
async function atlas117ExportPdf(){
 const original=selectedGraph();if(!original)return;
 try{
  const format=await atlasPick('Размер страницы PDF',[{value:'A4',label:'A4'},{value:'A3',label:'A3'},{value:'A2',label:'A2'},{value:'A1',label:'A1'},{value:'A0',label:'A0'}]);
  if(!format)return;
  const pages={A4:[842,595],A3:[1191,842],A2:[1684,1191],A1:[2384,1684],A0:[3370,2384]};
  const [pageW,pageH]=pages[format];
  const g=JSON.parse(JSON.stringify(original));
  const plan=atlasPlanVisualGeometry(g),area=atlas118PdfBounds(g,plan);
  const body=innerSVG(g,false,plan);
  const svgMarkupText=`<svg xmlns="http://www.w3.org/2000/svg" width="${area.w}" height="${area.h}" viewBox="${area.x} ${area.y} ${area.w} ${area.h}"><style>${AB_ATLAS_SVG_STYLES}</style><rect x="${area.x}" y="${area.y}" width="${area.w}" height="${area.h}" fill="#0c192b"/>${body}</svg>`;
  const svgBlob=new Blob([svgMarkupText],{type:'image/svg+xml;charset=utf-8'});
  const url=URL.createObjectURL(svgBlob);
  const image=new Image();
  try{
   await new Promise((resolve,reject)=>{image.onload=resolve;image.onerror=()=>reject(Error('SVG не удалось отрисовать'));image.src=url;});
   const gw=area.w,gh=area.h;
   const scale=Math.min(3,4200/Math.max(gw,gh));
   const canvas=document.createElement('canvas');canvas.width=Math.max(1,Math.round(gw*scale));canvas.height=Math.max(1,Math.round(gh*scale));
   const ctx=canvas.getContext('2d');if(!ctx)throw Error('Нет Canvas 2D');
   ctx.fillStyle='#0c192b';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.drawImage(image,0,0,canvas.width,canvas.height);
   const base64=canvas.toDataURL('image/jpeg',.93).split(',')[1];
   const binary=atob(base64),jpeg=new Uint8Array(binary.length);
   for(let i=0;i<binary.length;i++)jpeg[i]=binary.charCodeAt(i);
   const margin=20,ratio=Math.min((pageW-2*margin)/gw,(pageH-2*margin)/gh),w=gw*ratio,h=gh*ratio,x=(pageW-w)/2,y=(pageH-h)/2;
   const commands=`q\n${w.toFixed(3)} 0 0 ${h.toFixed(3)} ${x.toFixed(3)} ${y.toFixed(3)} cm\n/Im1 Do\nQ\n`;
   const enc=new TextEncoder(),parts=[];let length=0;const offsets=[];
   const put=(value)=>{const bytes=typeof value==='string'?enc.encode(value):value;parts.push(bytes);length+=bytes.length;};
   put('%PDF-1.4\n');
   const obj=(i,body)=>{offsets[i]=length;put(`${i} 0 obj\n`);put(body);put('\nendobj\n');};
   obj(1,'<< /Type /Catalog /Pages 2 0 R >>');
   obj(2,'<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
   obj(3,`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageW} ${pageH}] /Resources << /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>`);
   obj(4,`<< /Length ${enc.encode(commands).length} >>\nstream\n${commands}endstream`);
   offsets[5]=length;put('5 0 obj\n');
   put(`<< /Type /XObject /Subtype /Image /Width ${canvas.width} /Height ${canvas.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.length} >>\nstream\n`);
   put(jpeg);put('\nendstream\nendobj\n');
   const xref=length;
   put('xref\n0 6\n0000000000 65535 f \n');
   for(let i=1;i<=5;i++)put(String(offsets[i]).padStart(10,'0')+' 00000 n \n');
   put(`trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
   const pdfBlob=new Blob(parts,{type:'application/pdf'}),href=URL.createObjectURL(pdfBlob),a=document.createElement('a');
   a.href=href;a.download=nameSafe(original.name)+'.pdf';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(href),15000);
   notice('PDF '+format+': схема масштабирована по содержимому');
  }finally{URL.revokeObjectURL(url);}
 }catch(e){notice('PDF: '+e.message,true);}
}
function svgPoint(evt,svg){const p=svg.createSVGPoint();p.x=evt.clientX;p.y=evt.clientY;const matrix=svg.getScreenCTM();if(!matrix)return {x:0,y:0};return p.matrixTransform(matrix.inverse());}
function bindSvg(svg){
 let labelDrag=null;
 svg.onpointerdown=evt=>{
  if(atlas117Mode&&evt.button===0&&!spacePan&&!panMode){atlas117PointerDown(evt,svg);return;}
  if(evt.button!==0||panMode||spacePan||panDrag)return;
  const handle=evt.target.closest('.atlas115-resize-handle');
  if(handle&&!linkMode){const g=selectedGraph(),n=g?.nodes.find(x=>x.id===handle.dataset.resizeNode);
   if(!n||n.type==='text')return;
   const p=svgPoint(evt,svg),sz=atlas115IconSize(n);
   atlas115ResizeDrag={id:n.id,pointerId:evt.pointerId,px:p.x,py:p.y,w:sz.w,h:sz.h};
   drag=null;labelDrag=null;svg.setPointerCapture(evt.pointerId);evt.preventDefault();evt.stopPropagation();return;
  }
  const hitNode=evt.target.closest('.node');
  if(hitNode){const g=selectedGraph(),n=g?.nodes.find(x=>x.id===hitNode.dataset.id);if(!n)return;
   if(linkMode){if(n.type==='text')return notice('Надпись нельзя соединить кабелем',true);if(!linkFrom){linkFrom=n.id;notice('Выберите второе устройство');}else if(linkFrom!==n.id){g.edges.push({id:uniq(),from:linkFrom,to:n.id,label:'',kind:'copper',route:'orthogonal'});linkMode=false;linkFrom=null;save();render();notice('Связь добавлена');}return;}
   selectedNode=n.id;selectedEdge=null;selectedZone=null;renderInspector();atlasRefreshInspectorButton();renderGraphOnly();if(document.body.classList.contains('atlas-admin-edit'))atlasOpenInspector();const p=svgPoint(evt,svg);
   drag={id:n.id,dx:Number(n.x)-p.x,dy:Number(n.y)-p.y};svg.setPointerCapture(evt.pointerId);return;
  }
  const hitZone=evt.target.closest('.zone');if(hitZone&&!linkMode){
   const idx=Number(hitZone.dataset.zoneIndex),g=selectedGraph();if(!g?.zones?.[idx])return;
   selectedZone=idx;selectedNode=null;selectedEdge=null;renderInspector();atlasRefreshInspectorButton();renderGraphOnly();if(document.body.classList.contains('atlas-admin-edit'))atlasOpenInspector();return;
  }
  const hitEdge=evt.target.closest('.edge-group, .edge-label-bubble');if(hitEdge&&!linkMode){
   selectedNode=null;selectedZone=null;selectedEdge=hitEdge.dataset.edgeId;
   if(evt.target.closest('.edge-label-bubble'))labelDrag={id:selectedEdge};
   renderGraphOnly();renderInspector();atlasRefreshInspectorButton();if(document.body.classList.contains('atlas-admin-edit'))atlasOpenInspector();if(labelDrag)svg.setPointerCapture(evt.pointerId);
  }
 };
 svg.ondblclick=async evt=>{
  const hit=evt.target.closest('.node');
  if(hit){const n=selectedGraph()?.nodes.find(x=>x.id===hit.dataset.id);if(!n)return;const name=await atlasPrompt('Новое название',n.label);if(name?.trim()){n.label=cleanText(name,n.type==='text'?4000:800);save();renderGraphOnly();renderInspector();notice('Название изменено');}return;}
  const zone=evt.target.closest('.zone');if(zone){const g=selectedGraph(),idx=Number(zone.dataset.zoneIndex),z=g?.zones?.[idx];if(!z)return;
   const name=await atlasPrompt('Название области Draw.io',z[0]);if(name===null)return;z[0]=cleanText(name,800);selectedZone=idx;save();renderGraphOnly();renderInspector();return;}
  const edgeGroup=evt.target.closest('.edge-group, .edge-label-bubble');if(!edgeGroup)return;
  const e=selectedGraph()?.edges.find(x=>x.id===edgeGroup.dataset.edgeId);if(!e)return;
  const label=await atlasPrompt('Текст на линии (например, Gi1/0/48 · VLAN 100 · 10G)',e.label||'');
  if(label===null)return;
  e.label=cleanText(label,4000);selectedEdge=e.id;selectedNode=null;save();renderGraphOnly();renderInspector();notice('Подпись на линии сохранена');
 };
 svg.onpointermove=evt=>{
  if(atlas117Drag){atlas117PointerMove(evt,svg);return;}
  if(atlas115ResizeDrag){
   if(atlas115ResizeDrag.pointerId!==evt.pointerId)return;
   const n=selectedGraph()?.nodes.find(x=>x.id===atlas115ResizeDrag.id);if(!n)return;
   const p=svgPoint(evt,svg);if(!Number.isFinite(p.x)||!Number.isFinite(p.y))return;
   atlas115StoreSize(n,atlas115ResizeDrag.w+(p.x-atlas115ResizeDrag.px)*2,atlas115ResizeDrag.h+(p.y-atlas115ResizeDrag.py)*2);
   const size=atlas115IconSize(n);atlasEnsureEditorSpace(selectedGraph(),n.x+NX/2-size.w/2,n.y+20-size.h/2,size.w,size.h);
   renderGraphOnly();evt.preventDefault();return;
  }
  if(labelDrag){const g=selectedGraph(),e=g?.edges.find(x=>x.id===labelDrag.id);if(!e)return;
   const a=g.nodes.find(n=>n.id===e.from),b=g.nodes.find(n=>n.id===e.to);if(!a||!b)return;
   const p=svgPoint(evt,svg),m=edgeGeometry(e,a,b),denom=Math.max(1,m.len*m.len);
   e.labelT=Math.round(Math.min(.95,Math.max(.05,((p.x-m.x1)*m.dx+(p.y-m.y1)*m.dy)/denom))*100)/100;
   e.labelOffset=Math.round(Math.max(-120,Math.min(120,(-(p.x-m.x1)*m.dy+(p.y-m.y1)*m.dx)/m.len)));
   renderGraphOnly();return;
  }
  if(!drag)return;const g=selectedGraph(),n=g?.nodes.find(x=>x.id===drag.id);if(!n)return;
  const p=svgPoint(evt,svg),w=n.type==='text'?190:NX,h=n.type==='text'?48:NY;
  n.x=Math.round(Math.max(0,Math.min(200000-w,p.x+drag.dx)));
  n.y=Math.round(Math.max(0,Math.min(200000-h,p.y+drag.dy)));
  atlasEnsureEditorSpace(g,n.x,n.y,w,h);renderGraphOnly();
 };
 function finishDrag(){if(atlas117Drag){atlas117PointerEnd(svg);return;}if(drag||labelDrag||atlas115ResizeDrag){
   const movedId=drag?.id,resizedId=atlas115ResizeDrag?.id;drag=null;labelDrag=null;atlas115ResizeDrag=null;renderGraphOnly();
   if(movedId&&directDrawioEdit){const n=selectedGraph()?.nodes.find(v=>v.id===movedId);if(n?.sourceDrawioId)directDrawioEdit.manualNodes.add(n.sourceDrawioId);}
   if(resizedId&&directDrawioEdit){const n=selectedGraph()?.nodes.find(v=>v.id===resizedId);if(n?.sourceDrawioId)directDrawioEdit.manualNodes.add(n.sourceDrawioId);}
   save();renderInspector();}}
 svg.onpointerup=finishDrag;
 svg.onpointercancel=finishDrag;
}


// ACTIONS-113: choosing an icon from Sukuna while a cable is selected splices the graph.
let atlas113InsertEdgeId=null;
function atlas113SetInsertEdge(id){
 const g=selectedGraph();if(!g||!g.edges.some(e=>e.id===id))return;
 atlas113InsertEdgeId=id;
 const button=el('atlas112SukunaButton');if(button){const popup=el('atlas112PalettePopup');if(popup?.hidden)button.click();}
 notice('Выберите тип оборудования у Сукуны — он встанет между двумя концами соединения');
}
function atlas113InsertOnEdge(type){
 const g=selectedGraph(),id=atlas113InsertEdgeId;atlas113InsertEdgeId=null;
 const e=g?.edges.find(x=>x.id===id),a=g?.nodes.find(n=>n.id===e?.from),b=g?.nodes.find(n=>n.id===e?.to);
 if(!e||!a||!b||!TYPES[type])return notice('Соединение недоступно',true);
 if(g.nodes.length>=2500||g.edges.length>=10000)return notice('Достигнут лимит устройств или связей',true);
 const route=atlasPlanVisualGeometry(g).routes.get(e.id)||edgeGeometry(e,a,b),points=route.routePoints?.length?route.routePoints:[[route.x1,route.y1],[route.x2,route.y2]];
 let span=0;const lengths=[];
 for(let i=1;i<points.length;i++){const n=Math.hypot(points[i][0]-points[i-1][0],points[i][1]-points[i-1][1]);lengths.push(n);span+=n;}
 let left=span/2,p=points[0];
 for(let i=1;i<points.length;i++){
  const len=lengths[i-1];if(i<points.length-1&&left>len){left-=len;continue;}
  const t=len?Math.min(1,left/len):0;p=[points[i-1][0]+(points[i][0]-points[i-1][0])*t,points[i-1][1]+(points[i][1]-points[i-1][1])*t];break;
 }
 const w=type==='text'?190:NX,h=type==='text'?48:NY;
 const x=Math.max(0,Math.round(p[0]-w/2)),y=Math.max(0,Math.round(p[1]-h/2));
 const node={id:uniq(),label:type==='text'?'Надпись на соединении':newNodeName(type,g),ip:'',mac:'',type,vlan:'',note:'',x,y};
 const oldTo=e.to;
 // Defer structural edits until everything is validated.
 const second={id:uniq(),from:node.id,to:oldTo,label:'',kind:linkType(e),route:e.route==='straight'?'straight':'orthogonal'};
 atlasEnsureEditorSpace(g,x,y,w,h);
 g.nodes.push(node);e.to=node.id;e.route=e.route==='straight'?'straight':'orthogonal';
 if(e.sourceDrawioWaypoints)delete e.sourceDrawioWaypoints;
 g.edges.push(second);selectedNode=node.id;selectedEdge=null;selectedZone=null;
 save();render();if(document.body.classList.contains('atlas-admin-edit'))atlasOpenInspector();
 notice('Оборудование вставлено в соединение — теперь это две отдельные связи');
}

function renderInspector(){const div=el('inspector'),g=selectedGraph();if(!g){div.innerHTML='<p class="muted">Откройте схему, чтобы добавить оборудование.</p>';return;}
 if(selectedZone!==null&&g.zones?.[selectedZone]){const z=g.zones[selectedZone];
  div.innerHTML=`<div class="panel-section"><div class="panel-title">Область / группа Draw.io</div>
  <label class="field">Название группы<textarea id="atlasZoneName" rows="3" maxlength="800">${escapeHTML(z[0])}</textarea></label>
  <label class="field">X <input id="atlasZoneX" type="number" step="1" value="${z[1]}"></label>
  <label class="field">Y <input id="atlasZoneY" type="number" step="1" value="${z[2]}"></label>
  <label class="field">Ширина <input id="atlasZoneW" type="number" min="50" step="1" value="${z[3]}"></label>
  <label class="field">Высота <input id="atlasZoneH" type="number" min="50" step="1" value="${z[4]}"></label>
  <div class="btnbar"><button id="applyAtlasZone" class="btn primary">Сохранить область</button></div></div>`;
  el('applyAtlasZone').onclick=()=>{const old=[...z];z[0]=cleanText(el('atlasZoneName').value,800);z[1]=Number(el('atlasZoneX').value)||0;z[2]=Number(el('atlasZoneY').value)||0;z[3]=Math.max(50,Number(el('atlasZoneW').value)||50);z[4]=Math.max(50,Number(el('atlasZoneH').value)||50);if(directDrawioEdit&&z.slice(1).some((v,i)=>v!==old[i+1]))directDrawioEdit.manualZones.add(selectedZone);save();renderGraphOnly();renderInspector();notice('Область обновлена');};return;
 }
 const n=g.nodes.find(n=>n.id===selectedNode);if(n&&n.type==='text'){
  div.innerHTML=`<div class="panel-section"><div class="panel-title"><span>Редактировать надпись Draw.io</span></div>
  <label class="field">Текст, включая заголовки ЦОД и приложения<textarea id="atlasTextContent" rows="7" maxlength="4000">${escapeHTML(n.label||'')}</textarea></label>
  <label class="field">Размер шрифта в ATLAS (8–48)<input id="atlasTextFontSize" type="number" min="8" max="48" value="${atlasTextFont(n)}"></label>
  <label class="field">Ширина переноса (120–2400)<input id="atlasTextWrapWidth" type="number" min="120" max="2400" value="${atlasTextWrap(n)}"></label>
  <label class="field">Цвет надписи<input id="atlasTextFontColor" type="color" value="${atlasTextColor(n)}"></label>
  <label class="field checkbox-field"><input id="atlasTextFontBold" type="checkbox" ${n.textFontBold!==false?'checked':''}> Полужирный текст</label>
  <label class="field">X <input id="atlasTextX" type="number" step="1" value="${Math.round(n.x)}"></label>
  <label class="field">Y <input id="atlasTextY" type="number" step="1" value="${Math.round(n.y)}"></label>
  <div class="btnbar"><button class="btn primary" id="applyAtlasText">Сохранить текст</button><button class="btn danger" id="deleteSelected">Удалить</button></div></div>
  <div class="graph-note">Клик по любой видимой части надписи выделяет её; двойной клик — быстрое изменение текста. Можно перетаскивать.</div>`;
  el('applyAtlasText').onclick=()=>{const was={x:n.x,y:n.y};n.label=cleanText(el('atlasTextContent').value,4000);n.textFontSize=Math.max(8,Math.min(48,Number(el('atlasTextFontSize').value)||14));n.textWrapWidth=Math.max(120,Math.min(2400,Number(el('atlasTextWrapWidth').value)||340));n.textFontColor=el('atlasTextFontColor').value;n.textFontBold=el('atlasTextFontBold').checked;n.x=Math.max(0,Number(el('atlasTextX').value)||0);n.y=Math.max(0,Number(el('atlasTextY').value)||0);if(directDrawioEdit&&(n.x!==was.x||n.y!==was.y))directDrawioEdit.manualNodes.add(n.sourceDrawioId);atlasEnsureEditorSpace(g,n.x,n.y,atlasScaledEquipmentMetrics(n).box.w,atlasScaledEquipmentMetrics(n).box.h);save();renderGraphOnly();renderInspector();notice('Надпись сохранена');};
  el('deleteSelected').onclick=removeSelected;return;
 }
 if(n){const type=TYPES[n.type==='switch'&&roleFor(n)==='core'?'core':n.type]||TYPES.switch;div.innerHTML=`<div class="panel-section"><div class="panel-title atlas-pane-line"><span>Устройство / надпись</span><button type="button" class="atlas-panel-btn small" id="atlasInspectorMore" data-atlas-more="1" title="Действия с устройством">⋯</button></div><div class="type-preview" style="color:${type.color}"><svg viewBox="0 0 48 48">${iconGroup(n.type,0,0,48,type.color)}</svg><strong>${escapeHTML(type.name)}</strong></div><label class="field">Название / подпись<textarea id="nodeLabel" rows="${n.label.includes('\n')?5:2}" maxlength="800">${escapeHTML(n.label)}</textarea></label>${n.type!=='text'?`<label class="field">IP-адрес<input id="nodeIP" maxlength="80" value="${escapeHTML(n.ip||'')}"></label><label class="field">MAC-адрес<input id="nodeMAC" maxlength="40" value="${escapeHTML(n.mac||'')}" placeholder="AA:BB:CC:DD:EE:FF"></label><label class="field">VLAN<input id="nodeVlan" maxlength="120" value="${escapeHTML(n.vlan||'')}"></label><label class="field checkbox-field"><input id="showIp" type="checkbox" ${n.showIp!==false?'checked':''}>Показывать IP на карточке</label>`:''}<div class="atlas115-size-controls"><label class="field">Ширина значка<input type="number" id="atlas115IconWidth" min="72" max="720" step="1" value="${atlas115IconSize(n).w}"></label><label class="field">Высота значка<input type="number" id="atlas115IconHeight" min="65" max="648" step="1" value="${atlas115IconSize(n).h}"></label></div><p class="atlas115-size-help">Или потяните угол выбранного значка на схеме — линии останутся подключены.</p><label class="field">Тип значка<select id="nodeType">${Object.entries(TYPES).map(([t,info])=>`<option value="${t}" ${t===n.type?'selected':''}>${escapeHTML(info.name)}</option>`).join('')}</select></label><label class="field">Уровень / рамка<select id="nodeLevel">${Object.entries(levels).map(([k,v])=>`<option value="${k}" ${roleFor(n)===k?'selected':''}>${v}</option>`).join('')}</select></label><div class="btnbar"><button class="btn primary" id="apply">Сохранить</button><button class="btn danger" id="deleteSelected">Удалить</button></div></div><div class="graph-note">Двойной клик по значку — переименовать; перетаскивание — переместить.</div>`;
 el('apply').onclick=()=>{const newType=el('nodeType').value;n.label=cleanText(el('nodeLabel').value,800)||n.label;if(n.type!=='text'){n.ip=cleanText(el('nodeIP').value,80);n.mac=cleanText(el('nodeMAC').value,40);n.vlan=cleanText(el('nodeVlan').value,120);n.showIp=el('showIp').checked;}if(el('atlas115IconWidth')&&el('atlas115IconHeight'))atlas115StoreSize(n,el('atlas115IconWidth').value,el('atlas115IconHeight').value);n.type=TYPES[newType]?newType:'switch';n.level=el('nodeLevel').value;save();render();notice('Элемент изменён');};el('deleteSelected').onclick=removeSelected;el('nodeLabel').onkeydown=evt=>{if(evt.key==='Enter'&&evt.ctrlKey)el('apply').click();};return;}
 const e=g.edges.find(e=>e.id===selectedEdge);if(e){
  const a=g.nodes.find(n=>n.id===e.from),b=g.nodes.find(n=>n.id===e.to);
  const at=Math.round((Number.isFinite(Number(e.labelT))?Number(e.labelT):.5)*100);
  const offset=Number.isFinite(Number(e.labelOffset))?Number(e.labelOffset):-18;
  div.innerHTML=`<div class="panel-section"><div class="panel-title atlas-pane-line"><span>Подпись на линии</span><button type="button" class="atlas-panel-btn small" id="atlasInspectorMore" data-atlas-more="1" title="Действия с линией">⋯</button></div><p class="muted small">${escapeHTML(a?.label||'?')} → ${escapeHTML(b?.label||'?')}</p><label class="field">Текст на соединении<textarea id="edgeLabel" rows="5" maxlength="4000" placeholder="Например: Gi1/0/48 · 10G · VLAN 100">${escapeHTML(e.label||'')}</textarea></label><label class="field">Тип линии<select id="edgeKind">${Object.entries(LINK_STYLES).map(([k,s])=>`<option value="${k}" ${linkType(e)===k?'selected':''}>${escapeHTML(s.name)}</option>`).join('')}</select></label><label class="field">Маршрут кабеля<select id="atlas113EdgeRoute"><option value="orthogonal" ${e.route!=='straight'?'selected':''}>Угловой (90°)</option><option value="straight" ${e.route==='straight'?'selected':''}>Прямой</option></select></label><label class="field">Положение подписи на линии<div class="edge-label-actions"><input id="edgeLabelT" type="range" min="5" max="95" step="1" value="${at}"><output id="edgeLabelTVal">${at}%</output></div></label><label class="field">Отступ подписи от линии (−120…120)<input id="edgeLabelOffset" type="number" min="-120" max="120" step="1" value="${offset}"></label><div class="btnbar"><button class="btn primary" id="applyEdge">Сохранить</button><button class="btn" id="edgeCenter">По центру</button><button class="btn danger" id="deleteSelected">Удалить связь</button></div><div class="edge-label-tip">Текст появится непосредственно на линии. Двойной клик по линии — быстрое редактирование, подпись можно перетащить мышью. Для новой связи сначала соедините два устройства.</div></div>`;
  div.querySelector('.panel-section .btnbar').insertAdjacentHTML('afterend','<div class="atlas113-edge-actions"><button type="button" class="btn" id="atlas113InsertDevice">Оборудование на линии</button><button type="button" class="btn" id="atlas113EdgeCaption">Любая надпись</button></div>');
  el('atlas113InsertDevice').onclick=()=>atlas113SetInsertEdge(e.id);
  el('atlas113EdgeCaption').onclick=()=>{el('edgeLabel').focus();el('edgeLabel').select();};
  el('edgeLabelT').oninput=()=>{el('edgeLabelTVal').textContent=el('edgeLabelT').value+'%';};
  el('applyEdge').onclick=()=>{e.label=cleanText(el('edgeLabel').value,4000);e.kind=el('edgeKind').value;e.route=el('atlas113EdgeRoute').value;e.labelT=Number(el('edgeLabelT').value)/100;e.labelOffset=Math.min(120,Math.max(-120,Number(el('edgeLabelOffset').value)||0));save();renderGraphOnly();renderInspector();notice('Подпись линии сохранена');};
  el('edgeCenter').onclick=()=>{e.labelT=.5;e.labelOffset=-18;save();renderGraphOnly();renderInspector();notice('Подпись размещена по центру');};
  el('deleteSelected').onclick=removeSelected;return;
 }
 div.innerHTML='<p class="muted">Выберите устройство или линию на схеме. Подпись соединения можно задать здесь и перетащить по линии.</p>';
}
function newNodeName(type,g){const code=TYPES[type].code;let idx=1;while(g.nodes.some(n=>n.label===`${code}-NEW-${String(idx).padStart(2,'0')}`))idx++;return `${code}-NEW-${String(idx).padStart(2,'0')}`;}

/* Make the editable Draw.io page grow automatically when objects approach its
 * right/bottom edges. This changes graph size only during an explicit edit. */
function atlasEnsureEditorSpace(g,x,y,w,h){
 if(!atlasFinite(x)||!atlasFinite(y)||!atlasFinite(w)||!atlasFinite(h))return;
 const room=320,step=500,limit=200000;
 const desiredW=Math.max(g.width||1600,Math.min(limit,Math.ceil((x+w+room)/step)*step));
 const desiredH=Math.max(g.height||1330,Math.min(limit,Math.ceil((y+h+room)/step)*step));
 if(desiredW<=g.width&&desiredH<=g.height)return;
 g.width=desiredW;g.height=desiredH;
 const svg=el('networkSVG');
 if(svg){svg.setAttribute('viewBox',`0 0 ${g.width} ${g.height}`);setCanvasPixels();}
}
function atlasFinite(n){return Number.isFinite(Number(n));}
function atlasClamp(v,min,max){return Math.min(max,Math.max(min,v));}
function atlasNodeSpawnPoint(g,w,h,pos){
 const baseW=Math.max(300,Number(g?.width)||1600),baseH=Math.max(300,Number(g?.height)||1330);
 const fallback={x:baseW/2,y:baseH/2};
 let raw=pos&&atlasFinite(pos.x)&&atlasFinite(pos.y)?{x:Number(pos.x),y:Number(pos.y)}:fallback;
 const v=el('viewport'),svg=el('networkSVG');
 if((!pos||!atlasFinite(pos.x)||!atlasFinite(pos.y))&&v&&svg){
  const rect=v.getBoundingClientRect();
  try{
   const probe=svgPoint({clientX:rect.left+v.clientWidth/2,clientY:rect.top+v.clientHeight/2},svg);
   if(atlasFinite(probe.x)&&atlasFinite(probe.y)&&Math.abs(Number(probe.x))<=baseW*8&&Math.abs(Number(probe.y))<=baseH*8)raw={x:Number(probe.x),y:Number(probe.y)};
  }catch(_){/* fallback stays centered */}
 }
 const minX=w/2,minY=h/2,maxX=Math.max(minX,baseW-w/2),maxY=Math.max(minY,baseH-h/2);
 return {x:atlasClamp(raw.x,minX,maxX),y:atlasClamp(raw.y,minY,maxY)};
}
function addNode(type,pos){const g=selectedGraph();if(!g)return notice('Сначала откройте схему',true);if(!TYPES[type])type='switch';if(g.nodes.length>=2500)return notice('Достигнут лимит 2500 элементов',true);const w=type==='text'?190:NX,h=type==='text'?48:NY,spawn=atlasNodeSpawnPoint(g,w,h,pos);const n={id:uniq(),label:type==='text'?'Новая надпись':type==='vlan_segment'?'VLAN — укажите ID':type==='svi_interface'?'SVI — укажите VLAN':newNodeName(type,g),ip:'',type,vlan:'',note:'',x:Math.round(Math.max(0,spawn.x-w/2)),y:Math.round(Math.max(0,spawn.y-h/2))};if(atlasFinite(n.x)&&atlasFinite(n.y))atlasEnsureEditorSpace(g,n.x,n.y,w,h);g.nodes.push(n);selectedNode=n.id;selectedEdge=null;linkMode=false;linkFrom=null;save();render();centerOnWorld(n.x+w/2,n.y+h/2);if(document.body.classList.contains('atlas-admin-edit'))atlasOpenInspector();const f=el('nodeLabel');if(f){f.focus();f.select();}notice('Элемент добавлен: '+TYPES[type].name);}
async function removeSelected(){const g=selectedGraph();if(!g)return;const n=g.nodes.find(n=>n.id===selectedNode);if(n){if(!await atlasConfirm('Удалить «'+n.label+'» и все его соединения?'))return;g.nodes=g.nodes.filter(x=>x.id!==n.id);g.edges=g.edges.filter(e=>e.from!==n.id&&e.to!==n.id);selectedNode=null;}
 else{const e=g.edges.find(e=>e.id===selectedEdge);if(!e)return notice('Сначала выберите устройство или связь',true);if(!await atlasConfirm('Удалить выбранное соединение?'))return;g.edges=g.edges.filter(x=>x.id!==e.id);selectedEdge=null;}save();render();notice('Выбранный элемент удалён');}
function download(name,content,type){const blob=new Blob([content],{type}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function nameSafe(s){return String(s).replace(/[^\w\dА-Яа-яЁё-]/g,'_').slice(0,60)||'scheme';}
function validateGraph(g){if(!g||!Array.isArray(g.nodes)||!Array.isArray(g.edges))throw Error('Не найдены массивы nodes и edges');if(g.nodes.length>2500||g.edges.length>10000)throw Error('Схема превышает ограничения');const ids=new Set();for(const n of g.nodes){if(typeof n.id!=='string'||!n.id||ids.has(n.id)||typeof n.label!=='string'||!Number.isFinite(Number(n.x))||!Number.isFinite(Number(n.y)))throw Error('Неверный или дублированный узел сети');ids.add(n.id);n.type=TYPES[n.type]?n.type:'switch';n.x=Number(n.x);n.y=Number(n.y);n.label=cleanText(n.label,n.type==='text'?4000:800);if(n.type==='text'){n.textFontSize=atlasTextFont(n);n.textWrapWidth=atlasTextWrap(n);n.textFontColor=atlasTextColor(n);n.textFontBold=n.textFontBold!==false;}n.ip=cleanText(n.ip,80);n.mac=cleanText(n.mac,40);n.vlan=cleanText(n.vlan,120);n.note=cleanText(n.note,160);}for(const e of g.edges){if(!ids.has(e.from)||!ids.has(e.to))throw Error('Связь с отсутствующим устройством');e.id=typeof e.id==='string'&&e.id?e.id:uniq();e.label=cleanText(e.label,4000);e.route=e.route==='straight'?'straight':'orthogonal';e.labelT=Number.isFinite(Number(e.labelT))?Math.max(.05,Math.min(.95,Number(e.labelT))):.5;e.labelOffset=Number.isFinite(Number(e.labelOffset))?Math.max(-120,Math.min(120,Number(e.labelOffset))):-18;if(e.kind&&!LINK_STYLES[e.kind])e.kind='copper';}g.width=Math.min(200000,Math.max(300,Number(g.width)||1600));g.height=Math.min(200000,Math.max(300,Number(g.height)||1330));g.name=cleanText(g.name||'Импортированная схема',120);g.schema='network-atlas-v1';if(!Array.isArray(g.zones))g.zones=g.nodes.length>=40&&g.name.includes('Корпоративная сеть')?clone(DEMO_ZONES):[];return g;}
function attachGraph(g){g=validateGraph(g);const folder=targetFolder(),item={id:uniq(),type:'diagram',name:g.name,graph:g};folder.children.push(item);expanded.add(folder.id);selected=item.id;selectedNode=null;selectedEdge=null;save();render();notice('Импортировано: '+g.nodes.length+' устройств');}
function validateProject(p){if(!p||p.schema!=='network-atlas-project-v1'||!p.root||p.root.type!=='folder')throw Error('Неверный формат проекта');let count=0;const seen=new Set();function walk(entry,depth){if(depth>32||++count>1500||!entry||typeof entry.id!=='string'||!entry.id||seen.has(entry.id))throw Error('Слишком большая или повреждённая структура');seen.add(entry.id);entry.name=cleanText(entry.name,120);if(entry.type==='folder'){if(!Array.isArray(entry.children))throw Error('Некорректный раздел');for(const c of entry.children)walk(c,depth+1);}else if(entry.type==='diagram'){if(entry.graph)validateGraph(entry.graph);else if(typeof entry.legacySvg!=='string')throw Error('Некорректная схема');}else throw Error('Неизвестный тип элемента');}walk(p.root,0);return p.root;}
function firstDiagram(entry){if(entry.type==='diagram')return entry.id;for(const c of entry.children||[]){const id=firstDiagram(c);if(id)return id;}return null;}
function sanitizeSvg(doc){if(doc.querySelector('parsererror'))throw Error('Некорректный SVG');if(doc.querySelector('script,foreignObject,iframe,object,embed'))throw Error('SVG содержит потенциально исполняемый код');for(const e of doc.querySelectorAll('*'))for(const a of [...e.attributes]){if(/^on/i.test(a.name))throw Error('SVG с обработчиками событий запрещён');if(/(?:^|:)href$/i.test(a.name)&&!(a.value.startsWith('#')||/^data:image\/(?:png|jpeg|gif|webp);base64,/i.test(a.value)))throw Error('Внешние ресурсы SVG не поддерживаются');if(/url\s*\(\s*[\'\"]?(?!#)/i.test(a.value))throw Error('Внешние ссылки SVG не поддерживаются');}return doc;}
// NETWORK ATLAS v0.6 — diagrams.net (.drawio/.xml) offline importer.
// Exact draw.io style/layout rendering isn't reproduced: nodes and edges are mapped to editable atlas elements.
let lastDrawioReport='';
function drawioXML(text){
 if(typeof text!=='string'||text.length>12*1024*1024)throw Error('Страница draw.io превышает ограничение 12 МБ');
 if(/<!DOCTYPE|<!ENTITY/i.test(text))throw Error('DTD/ENTITY запрещены для XML схем');
 const doc=new DOMParser().parseFromString(text,'application/xml');
 if(doc.querySelector('parsererror'))throw Error('Ошибка синтаксиса XML');
 return doc;
}
function drawioText(html,preserveLines=false){
 const source=String(html??'').replace(/<br\s*\/?\s*>/gi,'\n').replace(/<\/(?:div|p)>/gi,'\n').replace(/<[^>]*>/g,' ');
 const d=document.createElement('textarea');d.innerHTML=source;
 const value=(d.value||'').replace(/\r/g,'').replace(/\u00a0/g,' ').replace(/[ \t]+/g,' ').replace(/ *\n */g,'\n').replace(/\n{3,}/g,'\n').trim();
 return cleanText(preserveLines?value:value.replace(/\s+/g,' '),4000);
}
async function uncompressDrawio(base64){
 if(typeof DecompressionStream!=='function')throw Error('Браузер не поддерживает DEFLATE. Обновите Chromium/Chrome/Firefox либо сохраните draw.io без сжатия.');
 let bytes;
 try{const str=atob(base64.replace(/\s+/g,''));bytes=Uint8Array.from(str,c=>c.charCodeAt(0));}
 catch(e){throw Error('Некорректные данные Base64 страницы draw.io');}
 let reader;
 try{reader=new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();}
 catch(e){throw Error('Браузер не поддерживает raw DEFLATE: используйте несжатый файл draw.io');}
 const chunks=[];let length=0;
 try{
  while(true){const part=await reader.read();if(part.done)break;length+=part.value.length;
   if(length>12*1024*1024){await reader.cancel().catch(()=>{});throw Error('Распакованная схема превышает 12 МБ');}
   chunks.push(part.value);
  }
 }catch(e){if(/12 МБ/.test(e.message))throw e;throw Error('Не удалось распаковать сжатую страницу draw.io');}
 const output=new Uint8Array(length);let pos=0;for(const block of chunks){output.set(block,pos);pos+=block.length;}
 const encoded=new TextDecoder('utf-8',{fatal:true}).decode(output);
 try{return decodeURIComponent(encoded);}catch(e){throw Error('Не удалось декодировать текст страницы draw.io');}
}
function drawioType(style,label){
 const raw=(style+';'+label).toLowerCase();
 const isText=/(?:^|;)text(?:;|$)|shape=text(?:;|$)|whiteSpace=wrap;html=1;[^;]*text=1/i.test(style);
 if(isText)return 'text';
 if(/^\s*(?:VLAN\s*[-:#]?\s*\d{1,4}\b|VLAN\b(?:\s*[-–:]\s*|\s+)(?:сегмент|segment|users|management)\b)/i.test(String(label).trim()))return 'vlan_segment';
 if(/^\s*SVI(?:\s|[-_:])/i.test(String(label).trim()))return 'svi_interface';
 if(/firewall|fire.?wall|security appliance|\bfw[-_ ]|asa\b|fortigate|checkpoint|palo alto/.test(raw))return 'firewall';
 if(/\bcore\b|core[-_ ]|pricon=core|backbone.switch/.test(raw))return 'core';
 if(/router|routing|pricon=.*router|\brtr[-_ ]/.test(raw))return 'router';
 if(/switch|catalyst|nexus|s[235]000|\bsw[-_ ]|pricon=l[23]|layer.?[23]/.test(raw))return 'switch';
 if(/storage|database|disk|\bnas\b|\bsan\b|cylinder/.test(raw))return 'storage';
 if(/server|\bvm[-_ ]|esxi|hypervisor|rack/.test(raw))return 'server';
 if(/cloud|internet|\bwan\b|\bisp\b/.test(raw))return 'cloud';
 if(/wireless|wifi|wi-fi|wlan|access.?point|\bap[-_ ]/.test(raw))return 'wifi';
 if(/camera|cctv|webcam|\bcam[-_ ]/.test(raw))return 'camera';
 if(/phone|telephone|voip|\bsip[-_ ]/.test(raw))return 'phone';
 if(/\bups\b|power.supply|battery/.test(raw))return 'ups';
 if(/desktop|computer|workstation|laptop|\bpc[-_ ]|\bclient\b/.test(raw))return 'client';
 return 'generic';
}
function drawioNum(s,fallback=0){if(s===null||s===undefined||String(s).trim()==='')return fallback;const n=Number(s);return Number.isFinite(n)&&Math.abs(n)<=1000000?n:fallback;}
// v0.9.1: preserve import labels, and prevent fixed-size ATLAS cards from overlapping.
// Draw.io geometry can be smaller than the 174x72 card used by this editor.
function drawioSpreadNodes(nodes,report){
 const stepX=NX+18,stepY=NY+18,unitX=stepX,unitY=stepY;
 const buckets=new Map();let moved=0,unplaced=0;
 const key=(ix,iy)=>ix+','+iy;
 function blocks(x,y,w,h){
  const out=[];
  for(let ix=Math.floor(x/unitX);ix<=Math.floor((x+w)/unitX);ix++)
   for(let iy=Math.floor(y/unitY);iy<=Math.floor((y+h)/unitY);iy++)out.push(key(ix,iy));
  return out;
 }
 function clear(x,y,w,h){
  if(x<0||y<0||x+w>10000||y+h>10000)return false;
  const seen=new Set();
  for(const k of blocks(x-18,y-18,w+36,h+36)){
   for(const q of buckets.get(k)||[]){if(seen.has(q))continue;seen.add(q);
    if(x<q.x+q.w+18&&x+w+18>q.x&&y<q.y+q.h+18&&y+h+18>q.y)return false;
   }
  }
  return true;
 }
 function insert(q){for(const k of blocks(q.x,q.y,q.w,q.h)){if(!buckets.has(k))buckets.set(k,[]);buckets.get(k).push(q);}}
 // Work in original visual order so more elements stay close to their source position.
 const order=nodes.map((n,i)=>({n,i})).sort((a,b)=>a.n.y-b.n.y||a.n.x-b.n.x||a.i-b.i);
 for(const {n} of order){
  const w=n.type==='text'?190:NX,h=n.type==='text'?48:NY,ox=n.x,oy=n.y;
  let found=false;
  for(let r=0;r<=68&&!found;r++){
   const offsets=[];
   for(let dx=-r;dx<=r;dx++)for(let dy=-r;dy<=r;dy++){
    if(Math.max(Math.abs(dx),Math.abs(dy))===r)offsets.push([dx,dy]);
   }
   offsets.sort((a,b)=>(a[0]*stepX)**2+(a[1]*stepY)**2-((b[0]*stepX)**2+(b[1]*stepY)**2));
   for(const [dx,dy] of offsets){
    const x=Math.round(ox+dx*stepX),y=Math.round(oy+dy*stepY);
    if(!clear(x,y,w,h))continue;
    n.x=x;n.y=y;insert({x,y,w,h});found=true;
    if(x!==ox||y!==oy)moved++;
    break;
   }
  }
  if(!found){unplaced++;insert({x:n.x,y:n.y,w,h});}
 }
 if(moved)report.push('РАЗМЕЩЕНИЕ: '+moved+' карточек сдвинуты для предотвращения перекрытий; маршруты линий автоматически перестроены.');
 if(unplaced)report.push('ВНИМАНИЕ: '+unplaced+' карточек не удалось разместить без пересечений в пределах холста 10000×10000.');
 return {moved,unplaced};
}

function parseDrawioPage(xml,name,report,options={}){
 const doc=drawioXML(xml);const model=doc.documentElement.localName==='mxGraphModel'?doc.documentElement:doc.querySelector('mxGraphModel');
 if(!model)throw Error('В странице '+name+' отсутствует mxGraphModel');
 const rootModel=model.querySelector('root');if(!rootModel)throw Error('В странице '+name+' отсутствует корневой слой');
 const cells=new Map();
 for(const cell of rootModel.querySelectorAll('mxCell')){
  const wrap=cell.parentElement;const wrapper=(wrap&&/^(?:object|UserObject)$/i.test(wrap.localName))?wrap:null;
  const id=wrapper?.getAttribute('id')||cell.getAttribute('id');if(!id)continue;
  if(cells.has(id))throw Error('Повторяющийся ID элемента '+id);
  const geom=cell.querySelector('mxGeometry');
  cells.set(id,{id,vertex:cell.getAttribute('vertex')==='1',edge:cell.getAttribute('edge')==='1',
   parent:cell.getAttribute('parent')||'',source:cell.getAttribute('source')||'',target:cell.getAttribute('target')||'',
   style:cell.getAttribute('style')||'',atlas:{type:cell.getAttribute('atlasType'),ip:cell.getAttribute('atlasIp'),mac:cell.getAttribute('atlasMac'),vlan:cell.getAttribute('atlasVlan'),note:cell.getAttribute('atlasNote'),level:cell.getAttribute('atlasLevel'),kind:cell.getAttribute('atlasKind'),labelT:cell.getAttribute('atlasLabelT'),labelOffset:cell.getAttribute('atlasLabelOffset'),textSize:cell.getAttribute('atlasTextSize'),textWrap:cell.getAttribute('atlasTextWrap'),textColor:cell.getAttribute('atlasTextColor'),textBold:cell.getAttribute('atlasTextBold'),iconW:cell.getAttribute('atlasIconW'),iconH:cell.getAttribute('atlasIconH'),showIp:cell.getAttribute('atlasShowIp')},label:drawioText(wrapper?.getAttribute('label')??wrapper?.getAttribute('value')??wrapper?.getAttribute('name')??cell.getAttribute('value')??'',cell.getAttribute('vertex')==='1'),
   x:drawioNum(geom?.getAttribute('x')),y:drawioNum(geom?.getAttribute('y')),
   w:Math.max(1,drawioNum(geom?.getAttribute('width'),120)),h:Math.max(1,drawioNum(geom?.getAttribute('height'),60)),
   waypoints:[...(geom?.querySelector('Array[as="points"]')?.children||[])].filter(x=>x.localName==='mxPoint').map(pt=>({x:drawioNum(pt.getAttribute('x')),y:drawioNum(pt.getAttribute('y'))}))});
 }
 const absCache=new Map();function abs(id,trail=new Set()){
  const item=cells.get(id);if(!item)return {x:0,y:0};if(absCache.has(id))return absCache.get(id);
  if(trail.has(id))throw Error('Цикл вложенных групп в draw.io');trail.add(id);
  const parent=cells.get(item.parent),up=(parent?.vertex)?abs(parent.id,trail):{x:0,y:0};
  const res={x:item.x+up.x,y:item.y+up.y};absCache.set(id,res);trail.delete(id);return res;
 }
 const vertices=[...cells.values()].filter(x=>x.vertex);
 const physical=[...cells.values()].filter(x=>x.edge);
 if(vertices.length>2500||physical.length>10000)throw Error('Превышены лимиты 2500 узлов / 10000 связей');
 const parentIds=new Set(vertices.map(x=>x.parent));
 const endpointIds=new Set(physical.flatMap(e=>[e.source,e.target]));
 const groups=vertices.filter(v=>parentIds.has(v.id)&&!endpointIds.has(v.id));
 const groupIds=new Set(groups.map(g=>g.id));
 const actual=vertices.filter(v=>!groupIds.has(v.id));
 const positions=[...vertices.map(c=>({...abs(c.id),w:c.w,h:c.h}))];
 let minX=Math.min(0,...positions.map(p=>p.x)),minY=Math.min(0,...positions.map(p=>p.y));
 let maxX=Math.max(0,...positions.map(p=>p.x+p.w)),maxY=Math.max(0,...positions.map(p=>p.y+p.h));
 const fac=options.preserveGeometry?1:Math.min(1.55,9200/Math.max(1,maxX-minX),9200/Math.max(1,maxY-minY));
 if(fac<.8)report.push('ПРЕДУПРЕЖДЕНИЕ: крупная схема уменьшена для ограничения холста 10000×10000');
 const xx=x=>Math.round((x-(options.preserveGeometry?0:minX))*fac+(options.preserveGeometry?0:70)),yy=y=>Math.round((y-(options.preserveGeometry?0:minY))*fac+(options.preserveGeometry?0:70));
 const nodes=[],mapId=new Map();let approximated=0,images=0,unnamed=0;
 const typeCounts=new Map();
 for(const c of actual){const p=abs(c.id),type=TYPES[c.atlas.type]?c.atlas.type:drawioType(c.style,c.label);
  let label=c.label;
  if(!label){unnamed++;const count=(typeCounts.get(type)||0)+1;typeCounts.set(type,count);
   label=(type==='text'?'Надпись':(TYPES[type]?.name||'Объект'))+' №'+count;
   if(unnamed<=15)report.push('Отсутствует подпись: назначено «'+label+'» [draw.io ID '+c.id+']; исходный ID сохранён в свойствах импорта.');
  }
  if(type==='generic'){approximated++;if(approximated<=15)report.push('Неопознанный тип, заменён значком OBJ: '+label+' [draw.io ID '+c.id+']');}
  if(/image=|shape=image|data:image/i.test(c.style)){images++;if(images<=10)report.push('Изображение заменено значком: '+label+' [draw.io ID '+c.id+']');}
  const id='drawio-'+uniq();mapId.set(c.id,id);
  nodes.push({id,label:cleanText(label,type==='text'?4000:800),ip:cleanText(c.atlas.ip||'',160),mac:cleanText(c.atlas.mac||'',80),type,x:xx(p.x),y:yy(p.y),vlan:cleanText(c.atlas.vlan||'',80),note:cleanText(c.atlas.note||(!c.label?'Исходная фигура без подписи':''),800),level:c.atlas.level||undefined,showIp:c.atlas.showIp!=='0',atlasIconW:c.atlas.iconW?Number(c.atlas.iconW):undefined,atlasIconH:c.atlas.iconH?Number(c.atlas.iconH):undefined,sourceDrawioId:c.id,sourceDrawioStyle:c.style,
    ...(type==='text'?{textFontSize:Math.max(8,Math.min(48,Number(c.atlas.textSize)||14)),textWrapWidth:Math.max(120,Math.min(2400,Number(c.atlas.textWrap)||340)),textFontColor:/^#[0-9a-f]{6}$/i.test(c.atlas.textColor||'')?c.atlas.textColor:'#f3fcff',textFontBold:c.atlas.textBold!=='0'}:{})});
 }
 const edges=[];let missing=0;
 for(const c of physical){if(!mapId.has(c.source)||!mapId.has(c.target)){
   missing++;if(missing<=20)report.push('Связь без двух распознанных концов пропущена: '+(c.label||c.id));continue;
  }
  const style=c.style.toLowerCase();const kind=/dashed=1|dashpattern=/.test(style)?'backup':/fiber|optic|optical/.test(style+' '+c.label.toLowerCase())?'fiber':'copper';
  edges.push({id:uniq(),from:mapId.get(c.source),to:mapId.get(c.target),label:cleanText(c.label,240),kind:LINK_STYLES[c.atlas.kind]?c.atlas.kind:kind,labelT:Number.isFinite(Number(c.atlas.labelT))&&c.atlas.labelT!==null?Number(c.atlas.labelT):.5,labelOffset:Number.isFinite(Number(c.atlas.labelOffset))&&c.atlas.labelOffset!==null?Number(c.atlas.labelOffset):-18,sourceDrawioId:c.id,sourceDrawioStyle:c.style,sourceDrawioWaypoints:(c.waypoints||[]).map(p=>{const up=cells.get(c.parent)?.vertex?abs(c.parent):{x:0,y:0};return [p.x+up.x,p.y+up.y];})});
 }
 const zones=groups.map(c=>{const p=abs(c.id);return [c.label||'Группа',xx(p.x),yy(p.y),Math.max(120,Math.round(c.w*fac)),Math.max(80,Math.round(c.h*fac))]});
 const placement=options.preserveGeometry?{moved:0,unplaced:0}:drawioSpreadNodes(nodes,report);
 if(unnamed)report.push('НАЗВАНИЯ: '+unnamed+' элементов без исходной подписи; вместо внутренних идентификаторов присвоены нейтральные имена.');
 const canvasW=Number(model.getAttribute('atlasCanvasWidth'))||0;
 const canvasH=Number(model.getAttribute('atlasCanvasHeight'))||0;
 const w=Math.max(300,canvasW,...nodes.map(n=>n.x+(n.type==='text'?190:NX)+(canvasW?12:65)),...zones.map(z=>z[1]+z[3]+(canvasW?12:65)));
 const h=Math.max(300,canvasH,...nodes.map(n=>n.y+(n.type==='text'?48:NY)+(canvasH?12:65)),...zones.map(z=>z[2]+z[4]+(canvasH?12:65)));
 const graph=validateGraph({schema:'network-atlas-v1',name:cleanText(name||'Страница draw.io',120),width:Math.min(200000,w),height:Math.min(200000,h),nodes,edges,zones});
 // Source-first policy: foreign diagrams.net coordinates and explicitly
 // routed connections must not be rearranged or silently reinterpreted.
 // Atlas-native mxCells opt into the earlier responsive re-layout automatically.
 const atlasNativeCount=actual.filter(c=>!!c.atlas.type).length;
 graph.atlasSourceFidelityMode=!!actual.length&&atlasNativeCount/actual.length<.95;
 graph.atlasSourceStats={sourceVertices:vertices.length,sourceEdges:physical.length,
  renderedVertices:nodes.length,renderedEdges:edges.length,missingEdges:missing,
  genericShapes:approximated,replacedImages:images,
  explicitBends:physical.filter(c=>c.waypoints?.length).length};
 graph.atlasGroupIds=groups.map(c=>c.id);graph.atlasExpandedSpacing=Number(model.getAttribute('atlasExpandedSpacing')||0);graph.atlasOptimizedView=graph.atlasExpandedSpacing===20;graph.atlasAntiStickCm=Number(model.getAttribute('atlasAntiStickCm')||0);graph.atlasOptimizedView=graph.atlasSourceFidelityMode?false:(graph.atlasOptimizedView||graph.atlasAntiStickCm===2);
 report.push('СТРАНИЦА '+graph.name+': '+nodes.length+' объектов, '+edges.length+' связей, '+zones.length+' областей; без подписи '+unnamed+', сдвинуто '+placement.moved+', заменены значки '+approximated+', изображения '+images+', потеряны связи '+missing+'.');
 return {graph,stats:{nodes:nodes.length,edges:edges.length,approximated,images,missing,unnamed,moved:placement.moved,unplaced:placement.unplaced}};
}
async function decodeDrawioPages(text){
 const doc=drawioXML(text),root=doc.documentElement,pages=[];
 if(root.localName==='mxGraphModel')return [{name:'Страница 1',xml:text}];
 if(root.localName!=='mxfile')throw Error('Ожидается файл <mxfile> или <mxGraphModel>');
 const diagrams=[...root.children].filter(n=>n.localName==='diagram');
 if(!diagrams.length)throw Error('Нет страниц <diagram>');
 if(diagrams.length>50)throw Error('Максимум 50 страниц в одном файле');
 for(let i=0;i<diagrams.length;i++){
  const part=diagrams[i],name=cleanText(part.getAttribute('name')||`Страница ${i+1}`,120);
  const direct=[...part.children].find(n=>n.localName==='mxGraphModel');
  let xml=direct?new XMLSerializer().serializeToString(direct):String(part.textContent||'').trim();
  if(!direct){if(xml.startsWith('<mxGraphModel')){/* already uncompressed as escaped text */}
   else xml=await uncompressDrawio(xml);
  }
  pages.push({name,xml});
 }
 return pages;
}
async function importDrawio(file){
 const report=['NETWORK ATLAS v0.6 — отчёт импорта diagrams.net','Источник: '+file.name,'Время: '+new Date().toISOString(),''];
 const pages=await decodeDrawioPages(await file.text());
 if(pages.length===1&&pages[0].name==='Страница 1')pages[0].name=cleanText(file.name.replace(/\.(drawio|xml)$/i,''),120);
 const parsed=[];for(const p of pages)parsed.push(parseDrawioPage(p.xml,p.name,report,{preserveGeometry:true}));
 if(!parsed.length)throw Error('Файл draw.io не содержит схем');
 const folder=targetFolder();let added,chosen;
 if(parsed.length===1){const g=parsed[0].graph;added={id:uniq(),type:'diagram',name:g.name,graph:g};folder.children.push(added);chosen=added;}
 else{
  const dir={id:uniq(),type:'folder',name:cleanText(file.name.replace(/\.(drawio|xml)$/i,'')+' · draw.io',120),children:[]};
  parsed.forEach(p=>dir.children.push({id:uniq(),type:'diagram',name:p.graph.name,graph:p.graph}));
  folder.children.push(dir);expanded.add(dir.id);chosen=dir.children[0];added=dir;
 }
 expanded.add(folder.id);selected=chosen.id;selectedNode=null;selectedEdge=null;save();render();
 const totals=parsed.reduce((a,p)=>{Object.keys(a).forEach(k=>a[k]+=p.stats[k]);return a;},{nodes:0,edges:0,approximated:0,images:0,missing:0,unnamed:0,moved:0,unplaced:0});
 const details=`Импорт: ${pages.length} стр., ${totals.nodes} элементов, ${totals.edges} связей, ${totals.unnamed} без подписи, ${totals.moved} раздвинуто`;
 if(totals.approximated||totals.images||totals.missing)report.push('ВАЖНО: Atlas не является полным рендерером diagrams.net; отсутствующие связи, нестандартные фигуры и изображения нельзя считать достоверно отображёнными. Оригинал не изменён.');
 report.push('Для сторонних Draw.io сохранены исходные координаты устройств и ручные изгибы линий, если они заданы. Автоматическое изменение геометрии отключено во избежание ложной топологии.');
 lastDrawioReport=report.join('\n');el('drawioReport').hidden=false;
 notice(details+(totals.approximated||totals.images||totals.missing?` · есть упрощения (${totals.approximated} OBJ, ${totals.images} изображений, ${totals.missing} связей); скачайте отчёт`:'') ,false);
 return {pages:pages.length,...totals};
}
async function importFile(file){if(!file)return;const ext=file.name.split('.').pop().toLowerCase();const max=ext==='cdr'?30:(ext==='drawio'||ext==='xml')?20:8;if(file.size>max*1024*1024)return notice('Лимит файла — '+max+' МБ',true);if(ext==='drawio'||ext==='xml'){try{await importDrawio(file);}catch(e){notice('Ошибка draw.io: '+e.message,true);}return;}if(ext==='cdr'){
  try{
   if(location.protocol==='file:')throw Error('Для CDR нужен локальный сервер: запустите python3 server.py и откройте http://127.0.0.1:8765');
   const rsp=await fetch('/api/cdr/convert',{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:file});
   let info;try{info=await rsp.json();}catch(_){throw Error('Конвертер недоступен. Запустите python3 server.py.');}
   if(!rsp.ok)throw Error(info.error||'Конвертация завершилась ошибкой');
   const xml=info.svg;sanitizeSvg(new DOMParser().parseFromString(xml,'image/svg+xml'));
   if(new Blob([xml]).size>2*1024*1024){download(file.name.replace(/\.cdr$/i,'.svg'),xml,'image/svg+xml;charset=utf-8');throw Error('Схема больше 2 МБ после конвертации. SVG скачан для сохранности; в проект не записан (лимит localStorage).');}
   const folder=targetFolder(),item={id:uniq(),name:cleanText(file.name.replace(/\.cdr$/i,'')+' · CDR',120),type:'diagram',legacySvg:xml};
   folder.children.push(item);expanded.add(folder.id);selected=item.id;selectedNode=null;selectedEdge=null;
   save();render();if(document.body.classList.contains('atlas-city-mode'))citySwitchMode('diagrams');
   requestAnimationFrame(()=>fitWholeScheme());notice('CDR преобразован в SVG · текстовых фрагментов: '+info.text_count+' · только просмотр, без выделения устройств');
  }catch(e){notice('CDR: '+e.message,true);}return;
 }if(ext==='json'){try{const obj=JSON.parse(await file.text());if(obj.schema==='network-atlas-project-v1'){const parsed=validateProject(obj);if(!await atlasConfirm('Заменить текущее дерево разделов загруженным проектом? Сначала сохраните резервную копию.'))return;root=parsed;selected=firstDiagram(root)||root.id;selectedNode=null;selectedEdge=null;expanded=new Set([root.id]);save();render();notice('Проект восстановлен из JSON');}else attachGraph(obj);}catch(e){notice('Ошибка JSON: '+e.message,true);}return;}
 if(ext==='svg'){try{const xml=await file.text(),doc=sanitizeSvg(new DOMParser().parseFromString(xml,'image/svg+xml')),meta=doc.getElementById('network-atlas-data');if(meta){attachGraph(JSON.parse(meta.textContent));return;}const folder=targetFolder(),item={id:uniq(),name:file.name,type:'diagram',legacySvg:xml};folder.children.push(item);selected=item.id;selectedNode=null;selectedEdge=null;save();render();notice('Обычный SVG: только просмотр, не структурный редактор');}catch(e){notice('Ошибка SVG: '+e.message,true);}return;}notice('Поддерживаются JSON, SVG, DRAWIO, XML и CDR через локальный сервер.',true);}
// Repair an already-imported graph without discarding user-edited labels or changing device links.
async function repairImportedDrawio(){
 const g=selectedGraph();if(!g||!g.nodes.some(n=>n.sourceDrawioId))return notice('Это не редактируемая схема Draw.io',true);
 if(!await atlasConfirm('Исправить автоматические названия и раздвинуть наложенные карточки? Сначала будет скачан JSON исходной схемы.'))return;
 download(nameSafe(g.name)+'-before-repair.json',JSON.stringify(g,null,2),'application/json;charset=utf-8');
 const counts=new Map(),existing=new Set(g.nodes.map(n=>n.label)),report=[];let renamed=0;
 for(const n of g.nodes){
  if(!n.sourceDrawioId||n.label!=='Объект '+n.sourceDrawioId)continue;
  const type=TYPES[n.type]?n.type:'generic',base=type==='text'?'Надпись':TYPES[type].name;
  let next,count=counts.get(type)||0;
  do{count++;next=base+' №'+count;}while(existing.has(next));
  counts.set(type,count);existing.add(next);n.label=next;
  if(!n.note)n.note='Исходная фигура без подписи';renamed++;
 }
 const result=drawioSpreadNodes(g.nodes,report);
 if(!renamed&&!result.moved){notice('Исправление не требуется');return;}
 g.width=Math.min(10000,Math.max(g.width,300,...g.nodes.map(n=>n.x+(n.type==='text'?190:NX)+65)));
 g.height=Math.min(10000,Math.max(g.height,300,...g.nodes.map(n=>n.y+(n.type==='text'?48:NY)+65)));
 save();render();fitWholeScheme();
 notice('Исправлено: '+renamed+' названий, раздвинуто '+result.moved+' карточек'+(result.unplaced?'; '+result.unplaced+' пересечений требует внимания':''));
}

function bindDrop(){const v=el('viewport');v.addEventListener('dragover',evt=>{const data=evt.dataTransfer.types;if(data&&[...data].some(t=>t==='text/plain')&&selectedGraph()){evt.preventDefault();evt.dataTransfer.dropEffect='copy';el('networkSVG')?.classList.add('drop-ready');}});v.addEventListener('dragleave',()=>el('networkSVG')?.classList.remove('drop-ready'));v.addEventListener('drop',evt=>{el('networkSVG')?.classList.remove('drop-ready');const raw=evt.dataTransfer.getData('text/plain');if(!raw.startsWith('network-atlas:'))return;evt.preventDefault();const t=raw.slice(14),svg=el('networkSVG');if(!TYPES[t]||!svg)return;const point=svgPoint(evt,svg);addNode(t,point);});}
function bindEvents(){el('addFolder').onclick=()=>addItem('folder');el('addDiagram').onclick=()=>addItem('diagram');el('newNode').onclick=()=>addNode('switch');el('newText').onclick=()=>addNode('text');el('newLink').onclick=()=>{if(atlas117Mode)atlas117Toggle(false);linkMode=!linkMode;linkFrom=null;render();if(linkMode)notice('Выберите два устройства для соединения');};el('removeNode').onclick=removeSelected;el('atlas117Select').onclick=()=>atlas117Toggle();el('atlas117ExportPdf').onclick=atlas117ExportPdf;el('atlas117ExportDrawio').onclick=atlas117ExportDrawio;el('importBtn').onclick=()=>el('fileInput').click();el('drawioReport').onclick=()=>{if(lastDrawioReport)download('network-atlas-drawio-import-report.txt',lastDrawioReport,'text/plain;charset=utf-8');};el('repairDrawio').onclick=repairImportedDrawio;el('fileInput').onchange=async evt=>{await importFile(evt.target.files?.[0]);evt.target.value='';};el('exportJSON').onclick=()=>{const g=selectedGraph();if(g)download(nameSafe(g.name)+'.json',JSON.stringify(g,null,2),'application/json;charset=utf-8');};el('exportSVG').onclick=()=>{const g=selectedGraph();if(g)download(nameSafe(g.name)+'.svg',svgMarkup(g,true),'image/svg+xml;charset=utf-8');};el('backupProject').onclick=()=>download('network-atlas-project.json',JSON.stringify({schema:'network-atlas-project-v1',version:'0.5',root},null,2),'application/json;charset=utf-8');el('zoomOut').onclick=()=>setZoom(zoom/1.2);el('zoomIn').onclick=()=>setZoom(zoom*1.2);el('zoomFit').onclick=fitWholeScheme;el('zoom100').onclick=()=>setZoom(1);el('panToggle').onclick=()=>{panMode=!panMode;updateZoomControls();};el('atlasEditSelection').onclick=()=>{document.querySelector('.app')?.classList.contains('atlas-inspector-open')?atlasCloseInspector():atlasOpenInspector();};el('atlasInspectorClose').onclick=atlasCloseInspector;el('atlasEditorMore').onclick=atlasEditorMenu;
 el('atlasCanvasSize').onclick=atlasOpenCanvasSize;el('atlasAutoSpread').onclick=atlasApplySpacing20;
 el('atlasCanvasSizeForm').addEventListener('submit',atlasApplyCanvasSize);
 el('atlasCanvasCancel').onclick=()=>el('atlasCanvasSizeDialog').close();
 for(const b of document.querySelectorAll('[data-canvas-grow]'))b.addEventListener('click',()=>atlasGrowCanvas(b.dataset.canvasGrow));el('focusToggle').onclick=()=>setFocusMode(!focusMode);el('reset').onclick=async()=>{if(!await atlasConfirm('Удалить локальные изменения и восстановить демонстрацию?'))return;root=initial();selected='fullmap';selectedNode=null;selectedEdge=null;zoom=1;viewportSnapshots.clear();renderedDiagramId=null;expanded=new Set(['root','company','moscow','dc']);save();render();notice('Демо восстановлено');};document.addEventListener('keydown',evt=>{const tag=evt.target?.tagName;if(tag==='INPUT'||tag==='TEXTAREA'||tag==='SELECT'||evt.target?.isContentEditable)return;if(evt.key==='Escape'&&atlas117Mode){atlas117Toggle(false);evt.preventDefault();return;}if(evt.key==='Escape'&&document.querySelector('.app')?.classList.contains('atlas-inspector-open')){atlasCloseInspector();evt.preventDefault();return;}if(evt.key==='Escape'&&focusMode){setFocusMode(false);evt.preventDefault();}if(evt.key==='Escape'&&linkMode){linkMode=false;linkFrom=null;render();}if(!evt.ctrlKey&&!evt.metaKey&&!evt.altKey&&zoomTarget()&&!document.body.classList.contains('atlas-catalog-mode')){if(evt.code==='Space'){spacePan=true;updateZoomControls();evt.preventDefault();}else if(evt.key==='f'||evt.key==='F'){fitWholeScheme();evt.preventDefault();}else if(evt.key==='0'){setZoom(1);evt.preventDefault();}else if(evt.key==='+'||evt.key==='='){setZoom(zoom*1.2);evt.preventDefault();}else if(evt.key==='-'||evt.key==='_'){setZoom(zoom/1.2);evt.preventDefault();}}if((evt.key==='Delete'||evt.key==='Backspace')&&selectedGraph()&&(selectedNode||selectedEdge||selectedZone!==null)){evt.preventDefault();removeSelected();}});bindDrop();bindZoomNavigation();}
function atlasCloseInspector(){const app=document.querySelector('.app');app?.classList.remove('atlas-inspector-open');el('atlasEditSelection')?.setAttribute('aria-expanded','false');document.body.classList.remove('atlas114-inspector-open');el('atlas114Itadori')?.setAttribute('aria-expanded','false');}
function atlasOpenInspector(){if(!(selectedNode||selectedEdge||selectedZone!==null))return;
 if(!atlasPanelVisible('inspector'))atlasPanelSet('inspector',true);
 document.querySelector('.app')?.classList.add('atlas-inspector-open');el('atlasEditSelection')?.setAttribute('aria-expanded','true');document.body.classList.add('atlas114-inspector-open');el('atlas114Itadori')?.setAttribute('aria-expanded','true');
 renderInspector();}
function atlasRefreshInspectorButton(){const b=el('atlasEditSelection');if(b)b.disabled=!(selectedGraph()&&(selectedNode||selectedEdge||selectedZone!==null));if(b?.disabled)atlasCloseInspector();}
function atlasEditorMenu(){const b=el('atlasEditorMore');atlasPopup(b,[
 {label:'↶ Отменить (Ctrl+Z)',action:()=>el('atlasUndo').click()},
 {label:'↷ Повторить (Ctrl+Y)',action:()=>el('atlasRedo').click()},
 {label:'▣ Резервные копии',action:()=>el('atlasOpenBackup').click()},
 {label:'↓ Текущая схема JSON',action:()=>el('exportJSON').click()},
 {label:'↓ Текущая схема SVG',action:()=>el('exportSVG').click()},
 {label:'↓ Схемы проекта',action:()=>el('backupProject').click()},
 {label:atlasPanelVisible('sidebar')?'◀ Скрыть дерево':'▶ Показать дерево',action:()=>atlasPanelSet('sidebar',!atlasPanelVisible('sidebar'))},
 {label:'⚙ Настройка панелей',action:()=>el('atlasPanelsBtn').click()}
 ]);}
// ACTIONS-113 FULLSCREEN-ORTHOGONAL: keep tools, Sukuna palette and inspector available.
function setFocusMode(on){
 focusMode=!!on;document.body.classList.toggle('atlas113-fullscreen',focusMode);
 document.body.classList.remove('atlas-focus');
 document.querySelector('.app').style.top='';
 updateZoomControls();
 if(focusMode){
  if(!document.fullscreenElement&&document.documentElement.requestFullscreen){
   document.documentElement.requestFullscreen().catch(()=>{notice('Полноэкранный режим браузера недоступен: расширено рабочее поле',true);});
  }
 }else if(document.fullscreenElement&&document.exitFullscreen){document.exitFullscreen().catch(()=>{});}
 requestAnimationFrame(()=>{if(zoomTarget()&&!document.body.classList.contains('atlas-catalog-mode'))fitWholeScheme();});
}
document.addEventListener('fullscreenchange',()=>{
 if(!document.fullscreenElement&&focusMode){focusMode=false;document.body.classList.remove('atlas113-fullscreen');updateZoomControls();}
});
function bindZoomNavigation(){
 const v=el('viewport'),map=el('miniMapCanvas');
 el('miniMapCollapse').onclick=()=>{const box=el('miniMapPanel'),off=box.classList.toggle('collapsed');el('miniMapCollapse').setAttribute('aria-expanded',String(!off));el('miniMapCollapse').textContent=off?'+':'−';if(!off)requestMiniDraw();};
 v.addEventListener('wheel',evt=>{
  if(!zoomTarget()||document.body.classList.contains('atlas-catalog-mode'))return;
  evt.preventDefault();
  if(evt.shiftKey){v.scrollLeft+=evt.deltaY;v.scrollTop+=evt.deltaX;requestMiniDraw();return;}
  const dy=evt.deltaY*(evt.deltaMode===1?16:evt.deltaMode===2?v.clientHeight:1);
  setZoom(zoom*Math.exp(-dy*.0015),evt.clientX,evt.clientY);
 },{passive:false});
 // Capture phase: prevent SVG nodes from starting a device drag while panning.
 v.addEventListener('pointerdown',evt=>{
   if(atlas117Mode&&evt.button===0)return; // marquee must reach SVG instead of the canvas pan capture.
   if(!zoomTarget()||!(evt.button===0||evt.button===1))return;
   const onInteractive=!!evt.target.closest?.('.node,.edge-group,.edge-label-bubble');
   if(evt.button===0&&!(panMode||spacePan)&&onInteractive)return;
   panDrag={id:evt.pointerId,x:evt.clientX,y:evt.clientY,px:canvasPanX,py:canvasPanY};
   v.setPointerCapture(evt.pointerId);v.classList.add('is-panning');evt.preventDefault();evt.stopPropagation();
 },true);
 v.addEventListener('pointermove',evt=>{
   if(!panDrag||panDrag.id!==evt.pointerId)return;
   canvasPanX=panDrag.px+evt.clientX-panDrag.x;
   canvasPanY=panDrag.py+evt.clientY-panDrag.y;
   setCanvasPixels();requestMiniDraw();evt.preventDefault();
 });
 const endPan=evt=>{if(panDrag&&panDrag.id===evt.pointerId){panDrag=null;v.classList.remove('is-panning');}};
 v.addEventListener('pointerup',endPan);v.addEventListener('pointercancel',endPan);v.addEventListener('lostpointercapture',endPan);
 v.addEventListener('scroll',requestMiniDraw,{passive:true});
 v.addEventListener('auxclick',evt=>{if(evt.button===1)evt.preventDefault();});
 document.addEventListener('keyup',evt=>{if(evt.code==='Space'){spacePan=false;updateZoomControls();}});
 window.addEventListener('blur',()=>{spacePan=false;panDrag=null;updateZoomControls();});
 window.addEventListener('resize',()=>{if(focusMode){document.querySelector('.app').style.top=document.querySelector('.atlas-modebar').getBoundingClientRect().height+'px';}requestMiniDraw();});
 map.onpointerdown=evt=>{if(!selectedGraph())return;map.setPointerCapture(evt.pointerId);miniNavigate(evt);evt.preventDefault();};
 map.onpointermove=evt=>{if(map.hasPointerCapture(evt.pointerId))miniNavigate(evt);};
}
function miniLayout(g){const canvas=el('miniMapCanvas'),m=8,k=Math.min((canvas.width-2*m)/g.width,(canvas.height-2*m)/g.height);return {x:(canvas.width-g.width*k)/2,y:(canvas.height-g.height*k)/2,k};}
function scheduleMiniBase(){if(miniBasePending)return;miniBasePending=true;requestAnimationFrame(()=>{miniBasePending=false;paintMiniBase();requestMiniDraw();});}
function paintMiniBase(){
 const g=selectedGraph(),canvas=el('miniMapCanvas');miniBase=null;if(!g)return;
 const off=document.createElement('canvas');off.width=canvas.width;off.height=canvas.height;const ctx=off.getContext('2d');if(!ctx)return;
 const t=miniLayout(g);ctx.fillStyle='#06131f';ctx.fillRect(0,0,off.width,off.height);
 ctx.fillStyle='#0d2535';ctx.fillRect(t.x,t.y,g.width*t.k,g.height*t.k);
 for(const z of g.zones||[]){if(!Array.isArray(z)||z.length!==5)continue;ctx.strokeStyle='#244d69';ctx.lineWidth=.8;ctx.strokeRect(t.x+Number(z[1])*t.k,t.y+Number(z[2])*t.k,Number(z[3])*t.k,Number(z[4])*t.k);}
 const byId=new Map(g.nodes.map(n=>[n.id,n]));ctx.lineWidth=.8;
 for(const e of g.edges){const a=byId.get(e.from),b=byId.get(e.to);if(!a||!b)continue;ctx.strokeStyle=(LINK_STYLES[linkType(e)]||LINK_STYLES.copper).color;ctx.globalAlpha=.47;ctx.beginPath();ctx.moveTo(t.x+(Number(a.x)+NX/2)*t.k,t.y+(Number(a.y)+NY/2)*t.k);ctx.lineTo(t.x+(Number(b.x)+NX/2)*t.k,t.y+(Number(b.y)+NY/2)*t.k);ctx.stroke();}
 ctx.globalAlpha=1;
 for(const n of g.nodes){ctx.fillStyle=(TYPES[n.type]||TYPES.switch).color;const x=t.x+Number(n.x)*t.k,y=t.y+Number(n.y)*t.k;ctx.fillRect(x,y,Math.max(2,NX*t.k),Math.max(2,NY*t.k));}
 miniBase=off;
}
function requestMiniDraw(){if(miniDrawPending)return;miniDrawPending=true;requestAnimationFrame(()=>{miniDrawPending=false;drawMini();});}
function drawMini(){
 const canvas=el('miniMapCanvas'),g=selectedGraph(),v=el('viewport'),svg=el('networkSVG');if(!g||!svg||!miniBase)return;
 const ctx=canvas.getContext('2d');if(!ctx)return;const t=miniLayout(g);
 ctx.clearRect(0,0,canvas.width,canvas.height);ctx.drawImage(miniBase,0,0);
 const vr=v.getBoundingClientRect(),sr=svg.getBoundingClientRect(),left=Math.max(0,(vr.left-sr.left)/zoom),top=Math.max(0,(vr.top-sr.top)/zoom),right=Math.min(g.width,(vr.right-sr.left)/zoom),bottom=Math.min(g.height,(vr.bottom-sr.top)/zoom);
 const x=t.x+left*t.k,y=t.y+top*t.k,w=Math.max(2,(right-left)*t.k),h=Math.max(2,(bottom-top)*t.k);
 ctx.fillStyle='#63ddff20';ctx.fillRect(x,y,w,h);ctx.strokeStyle='#e5ffff';ctx.lineWidth=1.5;ctx.strokeRect(x,y,w,h);
 el('miniMapInfo').textContent=`${g.nodes.length} узлов`;
}
function miniNavigate(evt){
 const g=selectedGraph(),canvas=el('miniMapCanvas');if(!g)return;
 const box=canvas.getBoundingClientRect(),pX=(evt.clientX-box.left)*canvas.width/box.width,pY=(evt.clientY-box.top)*canvas.height/box.height,t=miniLayout(g);
 centerOnWorld(Math.max(0,Math.min(g.width,(pX-t.x)/t.k)),Math.max(0,Math.min(g.height,(pY-t.y)/t.k)));
}
renderPalette();bindEvents();render();
/* NETWORK ATLAS v0.3 — isolated directory of nested buttons + local binary attachments */
const CATALOG_KEY='network-atlas-catalog-v1';
const CATALOG_DB='network-atlas-catalog-files-v1';
const CATALOG_MODE_KEY='network-atlas-ui-mode-v1';
const CATALOG_FILE_LIMIT=50*1024*1024;
const CATALOG_ARCHIVE_LIMIT=250*1024*1024;
const CATALOG_MAX_ITEMS=1500;
let catalogRoot={id:'catalog-root',type:'folder',name:'Моя документация',children:[]};
let catalogCurrent='catalog-root';
let catalogUploadFolder='catalog-root';
let catalogEditHandler=null;
let catalogMenuOpen=null;

function catalogFind(id,entry=catalogRoot,parent=null){
 if(entry.id===id)return {entry,parent};
 for(const child of entry.children||[]){const result=catalogFind(id,child,entry);if(result)return result;}
 return null;
}
function catalogWalk(entry=catalogRoot,depth=0,seen=new Set()){
 if(depth>40||seen.size>=CATALOG_MAX_ITEMS||!entry||typeof entry.id!=='string'||!entry.id||seen.has(entry.id)||typeof entry.name!=='string'||!['folder','file'].includes(entry.type))throw Error('Повреждённая структура каталога');
 seen.add(entry.id);
 if(entry.type==='folder'){
  if(!Array.isArray(entry.children))throw Error('Отсутствует список вложенных кнопок');
  for(const child of entry.children)catalogWalk(child,depth+1,seen);
 }else if(typeof entry.blobId!=='string'||!entry.blobId||!Number.isFinite(Number(entry.size))||Number(entry.size)<0)throw Error('Отсутствуют данные о вложении');
 return seen;
}
function catalogFiles(entry=catalogRoot,out=[]){if(entry.type==='file')out.push(entry);for(const child of entry.children||[])catalogFiles(child,out);return out;}
function catalogStore(){try{localStorage.setItem(CATALOG_KEY,JSON.stringify({root:catalogRoot,current:catalogCurrent}));if(atlasReady)atlasScheduleSnapshot();return true;}catch(err){notice('Не удалось сохранить каталог. Экспортируйте архив ZIP: '+err.message,true);return false;}}
function catalogLoad(){
 try{const saved=JSON.parse(localStorage.getItem(CATALOG_KEY)||'null');if(saved?.root){catalogWalk(saved.root);if(saved.root.id!=='catalog-root'||saved.root.type!=='folder')throw Error('Неизвестный корень');catalogRoot=saved.root;catalogCurrent=catalogFind(saved.current)?.entry.type==='folder'?saved.current:catalogRoot.id;}}
 catch(err){notice('Не удалось открыть прежний каталог: '+err.message,true);}
}
function catalogOpenDb(){return new Promise((resolve,reject)=>{
 if(!window.indexedDB)return reject(Error('IndexedDB недоступен в этом браузере'));
 const req=indexedDB.open(CATALOG_DB,1);
 req.onupgradeneeded=()=>{if(!req.result.objectStoreNames.contains('files'))req.result.createObjectStore('files',{keyPath:'id'});};
 req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error||Error('Не удалось открыть IndexedDB'));req.onblocked=()=>reject(Error('Хранилище заблокировано другой вкладкой'));
});}
async function catalogDbAction(mode,callback){const db=await catalogOpenDb();try{return await new Promise((resolve,reject)=>{
 const tx=db.transaction('files',mode),store=tx.objectStore('files');let result;
 tx.oncomplete=()=>resolve(result);tx.onerror=()=>reject(tx.error||Error('Ошибка IndexedDB'));tx.onabort=()=>reject(tx.error||Error('Транзакция отменена'));
 try{result=callback(store,tx);}catch(e){try{tx.abort();}catch(_){/* already aborted */}reject(e);}
});}finally{db.close();}}
async function catalogGetBlob(id){const db=await catalogOpenDb();try{return await new Promise((resolve,reject)=>{
 const tx=db.transaction('files','readonly'),req=tx.objectStore('files').get(id);
 req.onsuccess=()=>resolve(req.result?.blob||null);req.onerror=()=>reject(req.error);
});}finally{db.close();}}
async function catalogPutBlob(id,blob){return catalogDbAction('readwrite',store=>{store.put({id,blob});});}
async function catalogDeleteBlobs(ids){if(!ids.length)return;return catalogDbAction('readwrite',store=>{for(const id of ids)store.delete(id);});}
async function catalogReplaceBlobs(entries){return catalogDbAction('readwrite',store=>{store.clear();for(const item of entries)store.put(item);});}
const catalogFolderIcon=`<svg viewBox="0 0 36 36" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 10q0-2 2-2h9l4 4h11q2 0 2 2v15q0 2-2 2H6q-2 0-2-2z"/><path d="M4 14h28"/></svg>`;
const catalogFileIcon=`<svg viewBox="0 0 36 36" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 3h11l8 9v19q0 2-2 2H10q-2 0-2-2V5q0-2 2-2z"/><path d="M21 3v10h8M13 21h11m-11 6h9"/></svg>`;
function catalogWord(n,one,few,many){const value=Math.abs(Number(n)||0);return value%100>=11&&value%100<=14?many:value%10===1?one:value%10>=2&&value%10<=4?few:many;}
function catalogBytes(size){if(size<1024)return size+' Б';if(size<1024*1024)return (size/1024).toFixed(1)+' КБ';return (size/(1024*1024)).toFixed(1)+' МБ';}
function catalogDialog(title,value,callback){
 catalogEditHandler=callback;el('catalogDialogTitle').textContent=title;el('catalogNameInput').value=value||'';
 el('catalogOverlay').hidden=false;setTimeout(()=>{el('catalogNameInput').focus();el('catalogNameInput').select();},0);
}
function catalogCloseDialog(){if(el('catalogOverlay'))el('catalogOverlay').hidden=true;catalogEditHandler=null;}
function catalogNameSubmit(event){event.preventDefault();const val=cleanText(el('catalogNameInput').value,120);if(!val){notice('Название не может быть пустым',true);return;}const cb=catalogEditHandler;catalogCloseDialog();cb?.(val);}
function catalogCreate(parentId){const item=catalogFind(parentId)?.entry;if(!item||item.type!=='folder')return notice('Раздел не найден',true);if(catalogWalk().size>=CATALOG_MAX_ITEMS)return notice('Достигнут лимит элементов',true);
 catalogDialog('Новая кнопка внутри «'+item.name+'»','Новая кнопка',name=>{item.children.push({id:uniq(),type:'folder',name,children:[]});catalogStore();catalogRender();notice('Кнопка создана');});
}
function catalogRename(id){const item=catalogFind(id)?.entry;if(!item)return;catalogDialog('Переименовать',item.name,name=>{if(item.type==='file'){if(!item.originalName)item.originalName=item.name;if(!item.originalExt)item.originalExt=abFileNameExtension(item.name);}item.name=name;catalogStore();catalogRender();if(abPreviewEntry?.id===item.id)abEl('atlasBuilderPreviewName').textContent=item.name;});}
async function catalogRemove(id){const found=catalogFind(id);if(!found||!found.parent)return;const {entry,parent}=found;const attachments=catalogFiles(entry).map(f=>f.blobId);
 if(!await atlasConfirm('Удалить «'+entry.name+'»'+(attachments.length?' вместе с '+attachments.length+' файлом(ами)':'')+'? Отменить удаление нельзя.'))return;
 try{await catalogDeleteBlobs(attachments);parent.children=parent.children.filter(c=>c.id!==id);if(catalogCurrent===id||!catalogFind(catalogCurrent))catalogCurrent=parent.id;catalogStore();catalogRender();notice('Элемент удалён');}catch(e){notice('Удаление не завершено: '+e.message,true);}
}
function catalogOpenFolder(id){const folder=catalogFind(id)?.entry;if(!folder||folder.type!=='folder')return;catalogCurrent=id;catalogMenuOpen=null;catalogStore();catalogRender();}
function catalogChooseFiles(id){const folder=catalogFind(id)?.entry;if(!folder||folder.type!=='folder')return;catalogUploadFolder=id;el('catalogFilesInput').click();}
async function catalogUpload(files){const folder=catalogFind(catalogUploadFolder)?.entry;if(!folder||folder.type!=='folder')return;
 let added=0;for(const file of files){if(!file||!file.name)continue;if(file.size>CATALOG_FILE_LIMIT){notice('Файл «'+file.name+'» больше 50 МБ',true);continue;}
  if(catalogWalk().size>=CATALOG_MAX_ITEMS){notice('Достигнут лимит элементов',true);break;}
  const id=uniq(),item={id,type:'file',name:cleanText(file.name,120),originalName:file.name,originalExt:abFileNameExtension(file.name),blobId:id,size:file.size,mime:file.type||'application/octet-stream',addedAt:new Date().toISOString()};
  try{await catalogPutBlob(id,file);folder.children.push(item);if(!catalogStore()){folder.children.pop();await catalogDeleteBlobs([id]);break;}added++;}
  catch(e){notice('Файл «'+file.name+'» не сохранён: '+e.message,true);}
 }
 catalogRender();if(abActive())abRender();if(added&&document.body.classList.contains('atlas-city-mode')&&cityView.kind==='site')cityRenderSite();if(added)notice('Загружено файлов: '+added);
}
async function catalogDownload(entry){try{const blob=await catalogGetBlob(entry.blobId);if(!blob)throw Error('Файл отсутствует в локальном хранилище');const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=abFileDownloadName(entry);a.style.display='none';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),15000);}catch(e){notice('Не удалось скачать: '+e.message,true);}}
function catalogPath(folderId){const path=[];function scan(entry){if(entry.id===folderId){path.push(entry);return true;}for(const child of entry.children||[]){if(scan(child)){path.unshift(entry);return true;}}return false;}scan(catalogRoot);return path;}
function catalogRender(){
 if(!el('catalogScreen'))return;
 if(!catalogFind(catalogCurrent)||catalogFind(catalogCurrent)?.entry.type!=='folder')catalogCurrent=catalogRoot.id;
 const current=catalogFind(catalogCurrent).entry;
 el('catalogHeading').textContent=current.name;
 const bc=el('catalogBreadcrumbs');bc.replaceChildren();const path=catalogPath(catalogCurrent);
 path.forEach((item,i)=>{if(i){const s=document.createElement('span');s.className='catalog-chevron';s.textContent='›';bc.append(s);}const b=document.createElement('button');b.type='button';b.className='catalog-crumb';b.textContent=item.name;b.onclick=()=>catalogOpenFolder(item.id);bc.append(b);});
 const folders=current.children.filter(x=>x.type==='folder'),files=current.children.filter(x=>x.type==='file');
 el('catalogFoldersCount').textContent=folders.length+' '+catalogWord(folders.length,'кнопка','кнопки','кнопок');el('catalogFilesCount').textContent=files.length+' '+catalogWord(files.length,'файл','файла','файлов');
 el('catalogGoUp').disabled=path.length<=1;
 const grid=el('catalogFolders');grid.replaceChildren();
 if(!folders.length){const p=document.createElement('div');p.className='catalog-empty';p.textContent='Здесь пока нет кнопок. Нажмите «+ Кнопка».';grid.append(p);}
 for(const entry of folders)grid.append(catalogMakeCard(entry));
 const fileGrid=el('catalogFileList');fileGrid.replaceChildren();
 if(!files.length){const p=document.createElement('div');p.className='catalog-empty';p.textContent='Файлов пока нет. Их можно загрузить в любой раздел.';fileGrid.append(p);}
 for(const entry of files)fileGrid.append(catalogMakeCard(entry));
}
function catalogTool(label,title,cls,callback){const b=document.createElement('button');b.type='button';b.className='catalog-tool '+(cls||'');b.textContent=label;b.title=title;b.setAttribute('aria-label',title);b.onclick=e=>{e.stopPropagation();callback();};return b;}
function catalogMakeCard(entry){const isFolder=entry.type==='folder',wrap=document.createElement('article');wrap.className='catalog-card'+(isFolder?'':' catalog-card-file');wrap.dataset.catalogId=entry.id;
 const button=document.createElement('button');button.type='button';button.className='catalog-card-main';button.title=isFolder?'Открыть раздел':'Скачать файл';button.onclick=()=>isFolder?catalogOpenFolder(entry.id):catalogDownload(entry);
 const image=document.createElement('span');image.className='catalog-card-icon';image.innerHTML=isFolder?catalogFolderIcon:catalogFileIcon;
 const copy=document.createElement('span');copy.className='catalog-card-copy';const name=document.createElement('span');name.className='catalog-card-name';name.textContent=entry.name;const detail=document.createElement('span');detail.className='catalog-card-desc';detail.textContent=isFolder?entry.children.filter(i=>i.type==='folder').length+' '+catalogWord(entry.children.filter(i=>i.type==='folder').length,'кнопка','кнопки','кнопок')+' · '+entry.children.filter(i=>i.type==='file').length+' '+catalogWord(entry.children.filter(i=>i.type==='file').length,'файл','файла','файлов'):catalogBytes(entry.size||0);copy.append(name,detail);button.append(image,copy);wrap.append(button);
 const tools=document.createElement('div');tools.className='catalog-card-tools';
 if(isFolder)tools.append(catalogTool('+','Добавить внутрь раздела','plus',()=>catalogToggleMenu(entry.id,wrap)));
 tools.append(catalogTool('⋯','Действия: переименовать или удалить','atlas-card-more',()=>atlasPopup(tools.lastChild,[{label:'✎ Переименовать',action:()=>catalogRename(entry.id)},{separator:true},{label:'× Удалить',danger:true,action:()=>catalogRemove(entry.id)}])));
 wrap.append(tools);return wrap;
}
function catalogToggleMenu(id,card){const existing=card.querySelector('.catalog-card-menu');document.querySelectorAll('.catalog-card-menu').forEach(e=>e.remove());if(existing)return;
 const menu=document.createElement('div');menu.className='catalog-card-menu';
 const folder=document.createElement('button');folder.textContent='+ Вложенная кнопка';folder.onclick=e=>{e.stopPropagation();menu.remove();catalogCreate(id);};
 const upload=document.createElement('button');upload.textContent='↑ Загрузить файлы';upload.onclick=e=>{e.stopPropagation();menu.remove();catalogChooseFiles(id);};menu.append(folder,upload);card.append(menu);
}
function catalogSwitchMode(mode){const active=mode==='catalog';if(active&&focusMode)setFocusMode(false);document.body.classList.toggle('atlas-catalog-mode',active);if(el('catalogScreen'))el('catalogScreen').hidden=!active;el('modeCatalog').classList.toggle('active',active);el('modeDiagrams').classList.toggle('active',!active);el('modeCatalog').setAttribute('aria-pressed',active?'true':'false');el('modeDiagrams').setAttribute('aria-pressed',active?'false':'true');
 try{localStorage.setItem(CATALOG_MODE_KEY,active?'catalog':'diagrams');}catch(_){}
 if(active)catalogRender();
}
function catalogCrc(bytes){if(!catalogCrc.table){catalogCrc.table=new Uint32Array(256);for(let i=0;i<256;i++){let c=i;for(let k=0;k<8;k++)c=(c&1)?0xedb88320^(c>>>1):c>>>1;catalogCrc.table[i]=c>>>0;}}
 let crc=0xffffffff;for(let i=0;i<bytes.length;i++)crc=catalogCrc.table[(crc^bytes[i])&255]^(crc>>>8);return (crc^0xffffffff)>>>0;
}
const catalogEnc=new TextEncoder();
const catalogDec=new TextDecoder('utf-8',{fatal:true});
function catalogZipHeader(size){const bytes=new Uint8Array(size);return {bytes,view:new DataView(bytes.buffer)};}
async function catalogZipPack(entries){let offset=0,parts=[],central=[];
 for(const {name,blob} of entries){const filename=catalogEnc.encode(name);if(filename.length>65535||blob.size>0xffffffff)throw Error('Слишком длинное имя или большой файл');
  const binary=new Uint8Array(await blob.arrayBuffer()),crc=catalogCrc(binary),size=binary.length;
  const head=catalogZipHeader(30+filename.length),h=head.view;h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x0800,true);h.setUint16(8,0,true);h.setUint32(14,crc,true);h.setUint32(18,size,true);h.setUint32(22,size,true);h.setUint16(26,filename.length,true);head.bytes.set(filename,30);
  parts.push(head.bytes,blob);const ch=catalogZipHeader(46+filename.length),c=ch.view;c.setUint32(0,0x02014b50,true);c.setUint16(4,20,true);c.setUint16(6,20,true);c.setUint16(8,0x0800,true);c.setUint16(10,0,true);c.setUint32(16,crc,true);c.setUint32(20,size,true);c.setUint32(24,size,true);c.setUint16(28,filename.length,true);c.setUint32(42,offset,true);ch.bytes.set(filename,46);central.push(ch.bytes);offset+=head.bytes.length+size;
 }
 const centerOffset=offset,centerSize=central.reduce((s,x)=>s+x.length,0);const end=catalogZipHeader(22),e=end.view;e.setUint32(0,0x06054b50,true);e.setUint16(8,central.length,true);e.setUint16(10,central.length,true);e.setUint32(12,centerSize,true);e.setUint32(16,centerOffset,true);
 return new Blob([...parts,...central,end.bytes],{type:'application/zip'});
}
async function catalogZipExport(){const files=catalogFiles();const total=files.reduce((s,f)=>s+(f.size||0),0);if(total>CATALOG_ARCHIVE_LIMIT)return notice('Архив больше 250 МБ. Разделите каталог для резервного копирования.',true);
 el('catalogExport').disabled=true;try{const entries=[{name:'catalog.json',blob:new Blob([JSON.stringify({schema:'network-atlas-catalog-v1',root:catalogRoot,createdAt:new Date().toISOString()},null,2)],{type:'application/json'})}];
  for(const file of files){const blob=await catalogGetBlob(file.blobId);if(!blob)throw Error('Отсутствует файл: '+file.name);entries.push({name:'files/'+file.blobId,blob});}
  const zip=await catalogZipPack(entries),url=URL.createObjectURL(zip),a=document.createElement('a');a.href=url;a.download='network-atlas-catalog-backup.zip';a.click();setTimeout(()=>URL.revokeObjectURL(url),20000);notice('Архив ZIP создан: '+files.length+' '+catalogWord(files.length,'файл','файла','файлов'));
 }catch(e){notice('Не удалось создать архив: '+e.message,true);}finally{el('catalogExport').disabled=false;}
}
function catalogZipRead(buf){const data=new Uint8Array(buf),v=new DataView(buf);let end=-1;for(let off=data.length-22;off>=Math.max(0,data.length-66000);off--)if(v.getUint32(off,true)===0x06054b50){end=off;break;}
 if(end<0)throw Error('Не найден конец ZIP');if(v.getUint16(end+4,true)||v.getUint16(end+6,true))throw Error('Многотомный ZIP не поддерживается');
 const count=v.getUint16(end+10,true),length=v.getUint32(end+12,true),start=v.getUint32(end+16,true);if(count>CATALOG_MAX_ITEMS||start+length>data.length)throw Error('Некорректный каталог ZIP');
 let offset=start;const items=new Map();
 for(let i=0;i<count;i++){if(offset+46>data.length||v.getUint32(offset,true)!==0x02014b50)throw Error('Повреждённая структура ZIP');
  const flags=v.getUint16(offset+8,true),method=v.getUint16(offset+10,true),crc=v.getUint32(offset+16,true),sz=v.getUint32(offset+20,true),rawSize=v.getUint32(offset+24,true),nl=v.getUint16(offset+28,true),extra=v.getUint16(offset+30,true),comment=v.getUint16(offset+32,true),pos=v.getUint32(offset+42,true);
  if(method!==0||flags&1||sz!==rawSize||offset+46+nl+extra+comment>data.length)throw Error('Неподдерживаемый ZIP (ожидается архив NETWORK ATLAS)');
  const name=catalogDec.decode(data.subarray(offset+46,offset+46+nl));if(items.has(name))throw Error('Дублированный файл в архиве');
  if(pos+30>data.length||v.getUint32(pos,true)!==0x04034b50)throw Error('Ошибка заголовка вложения');
  const startData=pos+30+v.getUint16(pos+26,true)+v.getUint16(pos+28,true);if(startData+sz>data.length)throw Error('Обрезанный файл в ZIP');
  const content=data.slice(startData,startData+sz);if(catalogCrc(content)!==crc)throw Error('Контрольная сумма не совпала: '+name);
  items.set(name,content);offset+=46+nl+extra+comment;
 }
 return items;
}
async function catalogZipImport(file){if(!file)return;if(file.size>CATALOG_ARCHIVE_LIMIT+5*1024*1024)return notice('Архив превышает ограничение 255 МБ',true);
 try{const items=catalogZipRead(await file.arrayBuffer()),raw=items.get('catalog.json');if(!raw)throw Error('В архиве отсутствует catalog.json');const payload=JSON.parse(catalogDec.decode(raw));if(payload.schema!=='network-atlas-catalog-v1'||!payload.root||payload.root.id!=='catalog-root'||payload.root.type!=='folder')throw Error('Неизвестный формат каталога');
  catalogWalk(payload.root);const files=catalogFiles(payload.root),blobIds=new Set(),fileRows=[];
  for(const item of files){if(blobIds.has(item.blobId))throw Error('Повторный ID файла');blobIds.add(item.blobId);const content=items.get('files/'+item.blobId);if(!content||content.byteLength!==item.size)throw Error('Не найдено вложение: '+item.name);fileRows.push({id:item.blobId,blob:new Blob([content],{type:item.mime||'application/octet-stream'})});}
  if(items.size!==files.length+1)throw Error('Неожиданные файлы внутри ZIP');
  if(!await atlasConfirm('Восстановить каталог из ZIP? Текущие кнопки и прикреплённые файлы каталога будут заменены. Схемы не затрагиваются.'))return;
  await catalogReplaceBlobs(fileRows);catalogRoot=payload.root;catalogCurrent=catalogRoot.id;catalogStore();catalogRender();notice('Восстановлено: '+files.length+' '+catalogWord(files.length,'файл','файла','файлов'));
 }catch(e){notice('Ошибка восстановления ZIP: '+e.message,true);}
}
function catalogBind(){catalogLoad();
 el('modeCatalog').onclick=()=>catalogSwitchMode('catalog');el('modeDiagrams').onclick=()=>catalogSwitchMode('diagrams');
 el('catalogNewFolder').onclick=()=>catalogCreate(catalogCurrent);el('catalogUpload').onclick=()=>catalogChooseFiles(catalogCurrent);
 el('catalogGoUp').onclick=()=>{const p=catalogPath(catalogCurrent);if(p.length>1)catalogOpenFolder(p[p.length-2].id);};
 el('catalogFilesInput').onchange=async e=>{const files=[...e.target.files];e.target.value='';await catalogUpload(files);};
 el('catalogExport').onclick=catalogZipExport;el('catalogImport').onclick=()=>el('catalogImportInput').click();
 el('catalogImportInput').onchange=async e=>{const file=e.target.files[0];e.target.value='';await catalogZipImport(file);};
 el('catalogRenameCurrent').dataset.atlasMore='1';el('catalogRenameCurrent').onclick=()=>atlasPopup(el('catalogRenameCurrent'),[{label:'✎ Переименовать раздел',action:()=>catalogRename(catalogCurrent)},{label:'+ Вложенная кнопка',action:()=>catalogCreate(catalogCurrent)},{label:'↑ Загрузить файлы',action:()=>catalogChooseFiles(catalogCurrent)}]);
 el('catalogEditForm').onsubmit=catalogNameSubmit;el('catalogModalCancel').onclick=catalogCloseDialog;
 el('catalogOverlay').onclick=e=>{if(e.target===el('catalogOverlay'))catalogCloseDialog();};
 document.addEventListener('keydown',e=>{if(e.key==='Escape'){catalogCloseDialog();document.querySelectorAll('.catalog-card-menu').forEach(m=>m.remove());}});
 document.addEventListener('click',e=>{if(!e.target.closest('.catalog-tool.plus,.catalog-card-menu'))document.querySelectorAll('.catalog-card-menu').forEach(m=>m.remove());});
 const drop=el('catalogDrop');drop.ondragover=e=>{if([...e.dataTransfer.types].includes('Files')){e.preventDefault();drop.classList.add('drag-active');}};
 drop.ondragleave=()=>drop.classList.remove('drag-active');drop.ondrop=async e=>{e.preventDefault();drop.classList.remove('drag-active');catalogUploadFolder=catalogCurrent;await catalogUpload([...e.dataTransfer.files]);};
 let mode='diagrams';try{mode=localStorage.getItem(CATALOG_MODE_KEY)||'diagrams';}catch(_){}
 catalogSwitchMode(mode==='catalog'?'catalog':'diagrams');
}
catalogBind();
// NETWORK ATLAS v0.7: city navigation, districts, sites and links to the v0.6 editor/catalog.
// Independent storage key. No legacy data is rewritten on load.
const CITY_KEY='network-atlas-city-v1';
const CITY_MODE_KEY='network-atlas-mode-v07';
const CITY_STATUS={active:'В эксплуатации',planned:'Проект',work:'Реконструкция',unknown:'Не указано'};
const CITY_KINDS={office:'Административный объект',dc:'Дата-центр',comm:'Узел связи',social:'Городской объект',security:'Безопасность',energy:'Энергетика',other:'Другое'};
const CITY_POSITIONS=[[540,340],[550,118],[215,340],[875,340],[550,555],[200,570],[900,585],[205,115],[875,118]];
const CITY_SITE_OFFSETS=[[0,-48],[-59,0],[60,10],[-5,47],[-82,-39],[87,-47],[88,61],[-95,57]];
const CITY_DEMO_DISTRICTS=['Центральный','Северный','Западный','Восточный','Южный'];
const CITY_DEMO_SITES=[
 ['Центральный','Центральный узел связи','comm'],['Центральный','Административный корпус','office'],['Центральный','Городской ЦОД','dc'],
 ['Северный','Северный узел агрегации','comm'],['Северный','Техническая площадка № 1','office'],
 ['Западный','Западный филиал','office'],['Западный','Резервный узел связи','comm'],
 ['Восточный','Восточный ЦОД','dc'],['Восточный','Восточный филиал','office'],['Восточный','Центр видеонаблюдения','security'],
 ['Южный','Южный узел связи','comm'],['Южный','Объект электроснабжения','energy']
];
function cityDefault(){const districts=CITY_DEMO_DISTRICTS.map((name,i)=>({id:'sample-district-'+i,name,x:CITY_POSITIONS[i][0],y:CITY_POSITIONS[i][1]}));const sites=CITY_DEMO_SITES.map(([name,label,kind],i)=>({id:'sample-site-'+i,districtId:districts.find(d=>d.name===name).id,name:label,kind,status:'unknown',address:'',notes:'',diagramFolderId:null,catalogFolderId:null,floors:i===1?[['1','Серверная'],['2','Пользователи'],['3','Отделы'],['4','Бухгалтерия'],['5','Руководство']].map(([num,title])=>({id:'sample-floor-'+num,number:Number(num),name:title,diagramId:null,diagramFolderId:null,catalogFolderId:null})):[]}));return {schema:'network-atlas-city-v1',demo:true,districts,sites,links:[]};}
function cityValidated(value){
 if(!value||value.schema!=='network-atlas-city-v1'||!Array.isArray(value.districts)||!Array.isArray(value.sites))throw Error('Неверная структура карты города');
 if(value.districts.length>120||value.sites.length>15000)throw Error('Достигнут лимит количества объектов');
 const seen=new Set(),did=new Set();for(const d of value.districts){if(!d||typeof d.id!=='string'||!/^[\w-]{1,90}$/.test(d.id)||seen.has(d.id)||typeof d.name!=='string'||!d.name.trim())throw Error('Повреждены данные района');seen.add(d.id);did.add(d.id);d.name=cleanText(d.name,120);d.x=Math.max(70,Math.min(1030,Number(d.x)||550));d.y=Math.max(80,Math.min(625,Number(d.y)||320));}
 for(const s of value.sites){if(!s||typeof s.id!=='string'||!/^[\w-]{1,90}$/.test(s.id)||seen.has(s.id)||!did.has(s.districtId)||typeof s.name!=='string'||!s.name.trim())throw Error('Повреждены данные объекта');seen.add(s.id);s.name=cleanText(s.name,120);s.kind=CITY_KINDS[s.kind]?s.kind:'other';s.status=CITY_STATUS[s.status]?s.status:'unknown';s.address=cleanText(s.address||'',180);s.notes=cleanText(s.notes||'',350);s.diagramFolderId=typeof s.diagramFolderId==='string'?s.diagramFolderId:null;s.catalogFolderId=typeof s.catalogFolderId==='string'?s.catalogFolderId:null;if(!Array.isArray(s.floors))s.floors=[];if(s.floors.length>200)throw Error('На одном объекте не более 200 этажей');const floorIds=new Set();for(const f of s.floors){if(!f||typeof f.id!=='string'||!/^[\w-]{1,90}$/.test(f.id)||floorIds.has(f.id)||typeof f.name!=='string'||!f.name.trim())throw Error('Повреждены данные этажа');floorIds.add(f.id);f.name=cleanText(f.name,120);f.number=Math.max(-20,Math.min(300,Math.trunc(Number(f.number)||0)));for(const field of ['diagramId','diagramFolderId','catalogFolderId'])f[field]=typeof f[field]==='string'?f[field]:null;}}
 if(!Array.isArray(value.links))value.links=[];
 if(value.links.length>30000)throw Error('Слишком много межобъектных связей');
 const siteIds=new Set(value.sites.map(s=>s.id)),linkIds=new Set();
 for(const link of value.links){if(!link||typeof link.id!=='string'||!/^[\w-]{1,90}$/.test(link.id)||linkIds.has(link.id)||!siteIds.has(link.from)||!siteIds.has(link.to)||link.from===link.to)throw Error('Повреждена межобъектная связь');linkIds.add(link.id);link.kind=['fiber','copper','wireless','logical'].includes(link.kind)?link.kind:'logical';link.label=cleanText(link.label||'',160);}
 return value;
}
let cityData;try{cityData=cityValidated(JSON.parse(localStorage.getItem(CITY_KEY)||'null'));}catch(_){cityData=cityDefault();}
let cityView={kind:'city',districtId:null,siteId:null};
let cityMapPage=0;
const citySelectedFloors={};
let cityFloorPreviewUrl=null;
function cityClearFloorPreview(){if(cityFloorPreviewUrl){URL.revokeObjectURL(cityFloorPreviewUrl);cityFloorPreviewUrl=null;}}
function citySave(){try{localStorage.setItem(CITY_KEY,JSON.stringify(cityData));if(atlasReady)atlasMarkSaved('city');return true;}catch(e){notice('Не удалось сохранить карту города: '+e.message,true);return false;}}
function cityDistrict(id){return cityData.districts.find(x=>x.id===id)||null;}
function citySite(id){return cityData.sites.find(x=>x.id===id)||null;}
function citySites(id){return cityData.sites.filter(x=>x.districtId===id);}
function cityCountGraphs(entry=root){return (entry.type==='diagram'?1:0)+(entry.children||[]).reduce((s,c)=>s+cityCountGraphs(c),0);}
function cityNodesIn(entry=root,out=[]){if(entry.type==='diagram')out.push(entry);for(const c of entry.children||[])cityNodesIn(c,out);return out;}
function cityFilesIn(folder){if(!folder)return [];const rows=[];for(const ch of folder.children||[]){if(ch.type==='file')rows.push(ch);else if(ch.type==='folder')rows.push(...cityFilesIn(ch));}return rows;}
function cityFolderGraphs(folder){return folder?cityNodesIn(folder,[]):[];}
function cityStatusTag(status){return `<span class="city-status" data-status="${escapeHTML(status)}">${escapeHTML(CITY_STATUS[status]||CITY_STATUS.unknown)}</span>`;}
function cityIcon(kind){const map={office:'▥',dc:'▤',comm:'⌁',social:'⌂',security:'◇',energy:'ϟ',other:'▣'};return map[kind]||map.other;}
function citySvgBuilding(x,y,height=39,kind='office',status='unknown'){
 const base=kind==='dc'?'#3389c2':kind==='comm'?'#1b9eab':kind==='security'?'#6d86c7':kind==='energy'?'#a77b47':'#357b99';
 const h=Math.max(22,Math.min(75,height)),bx=Math.round(x),by=Math.round(y);
 return `<g transform="translate(${bx} ${by})"><ellipse cx="0" cy="14" rx="31" ry="12" fill="#2ae4ef" opacity=".11"/><path d="M-23 ${-h+9} L0 ${-h-5} L23 ${-h+9} L0 ${-h+23}Z" fill="#417f9b" stroke="#62d9ee" stroke-width="1"/><path d="M-23 ${-h+9} L0 ${-h+23} L0 12 L-23 -2Z" fill="#14394d" stroke="#2b839d"/><path d="M0 ${-h+23} L23 ${-h+9} L23 -2 L0 12Z" fill="${base}" stroke="#3fa7bd"/><g opacity=".7" stroke="#78e9f1" stroke-width="2"><path d="M-16 ${-h+30}v8 M-9 ${-h+34}v7 M-16 ${-h+49}v8 M10 ${-h+25}v7 M16 ${-h+29}v7 M9 ${-h+46}v7"/></g><path d="M-27 -1 L0 15 L27 -1" fill="none" stroke="#70f6ee" stroke-width="1" opacity=".4"/><circle r="3.2" cx="0" cy="${-h-5}" fill="${status==='planned'?'#f8ce7e':'#78f5ea'}"/></g>`;
}
function cityMapMarkup(){
 const districts=cityData.districts.slice(cityMapPage*9,(cityMapPage+1)*9);const lines=[];if(districts.length){const center=districts[0];for(const d of districts.slice(1)){lines.push(`<path d="M ${center.x} ${center.y} Q ${(center.x+d.x)/2} ${(center.y+d.y)/2-40} ${d.x} ${d.y}" fill="none" stroke="#1bd9ec" stroke-width="2" opacity=".25" stroke-dasharray="5 10"/>`);}}
 const visibleDistricts=new Map(districts.map(d=>[d.id,d]));
 const cityLinks=(cityData.links||[]).map(link=>{const a=citySite(link.from),b=citySite(link.to);if(!a||!b||a.districtId===b.districtId)return '';const da=visibleDistricts.get(a.districtId),db=visibleDistricts.get(b.districtId);if(!da||!db)return '';const hue=link.kind==='fiber'?'#3beaf4':link.kind==='wireless'?'#ffd67d':link.kind==='copper'?'#8cceff':'#bca2ff';const x1=da.x,y1=da.y,x2=db.x,y2=db.y;return `<g class="city-link-line"><title>${escapeHTML(a.name+' ↔ '+b.name+(link.label?' · '+link.label:''))}</title><path d="M${x1} ${y1} Q${(x1+x2)/2} ${(y1+y2)/2-55} ${x2} ${y2}" fill="none" stroke="${hue}" stroke-width="4" stroke-opacity=".74" stroke-dasharray="${link.kind==='wireless'?'8 7':''}"/><circle cx="${x1}" cy="${y1}" r="6" fill="${hue}"/><circle cx="${x2}" cy="${y2}" r="6" fill="${hue}"/></g>`;}).join('');
 const parts=districts.map((d,index)=>{const sites=citySites(d.id),count=sites.length;const visible=sites.slice(0,4);const buildings=visible.map((s,i)=>{const off=CITY_SITE_OFFSETS[i],x=off[0],y=off[1],h=42+((i*19+index*13)%35);return `<g class="map-building" role="button" tabindex="0" aria-label="Открыть объект ${escapeHTML(s.name)}" data-city-site="${escapeHTML(s.id)}">${citySvgBuilding(x,y,h,s.kind,s.status)}<title>${escapeHTML(s.name)}</title></g>`;}).join('');
 return `<g class="map-district" transform="translate(${d.x} ${d.y})" role="button" tabindex="0" data-city-district="${escapeHTML(d.id)}" aria-label="Открыть район ${escapeHTML(d.name)}"><ellipse class="district-outline" cx="0" cy="-2" rx="135" ry="84" fill="#0c2942cc" stroke="#2a8fa4" stroke-width="2"/><ellipse cx="0" cy="-2" rx="116" ry="68" fill="url(#districtGrid)" opacity=".54"/><path d="M-98 14 L0 -41 L98 14 L0 70Z" fill="#164158" opacity=".67" stroke="#318da1"/><path d="M-118 -13L0 48L118 -13" fill="none" stroke="#60d1e0" opacity=".15" stroke-width="1"/>${buildings}<text class="district-label" x="0" y="103" fill="#ccecf5" text-anchor="middle" font-size="17" font-weight="800">${escapeHTML(labelShort(d.name,20))}</text><text x="0" y="123" fill="#7bbaca" text-anchor="middle" font-size="12">${count} ${count===1?'объект':count>=2&&count<=4?'объекта':'объектов'}${count>4?' · +'+(count-4):''}</text></g>`;}).join('');
 return `<defs><linearGradient id="floorGlow" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#123a4f"/><stop offset="1" stop-color="#061320"/></linearGradient><pattern id="districtGrid" width="19" height="19" patternUnits="userSpaceOnUse"><path d="M0 0h19M0 0v19" stroke="#4ccfe0" stroke-opacity=".2" stroke-width=".8"/></pattern><radialGradient id="cityHeart"><stop stop-color="#2deaf2" stop-opacity=".22"/><stop offset="1" stop-color="#2deaf2" stop-opacity="0"/></radialGradient></defs>
 <g opacity=".64"><path d="M68 360 L545 86 L1039 360 L554 639 Z" fill="url(#floorGlow)" stroke="#2c6479" stroke-width="2"/><path d="M68 360 L554 639 L554 652 L68 375Z" fill="#081c2b"/><path d="M554 639 L1039 360 L1039 375 L554 652Z" fill="#051420"/><path d="M165 361 L544 147 L939 360 L554 581Z" fill="none" stroke="#2bc4d8" stroke-opacity=".23" stroke-dasharray="7 13"/><path d="M250 360 L548 199 L857 360 L549 539Z" fill="none" stroke="#2bc4d8" stroke-opacity=".17" stroke-dasharray="5 12"/></g>
 <circle cx="545" cy="350" r="235" fill="url(#cityHeart)"/><g stroke="#16506d" opacity=".21"><path d="M0 150L1100 680 M0 250L930 700 M0 385L660 700 M100 0L1100 495 M290 0L1100 390 M495 0L1100 270"/></g>${lines.join('')}${cityLinks}<circle cx="545" cy="350" r="30" fill="#06455f" stroke="#36dff2" opacity=".7"/><circle cx="545" cy="350" r="9" fill="#86f9ff" opacity=".8"/>${parts}
 <g transform="translate(24 659)" opacity=".74"><circle cx="6" cy="-7" r="5" fill="#56e6ef"/><path d="M18 -7h105" stroke="#5bc0cc"/><text x="130" y="-3" fill="#a2d1d9" font-size="10" letter-spacing="2">NETWORK ATLAS · CITY VIEW</text></g>`;
}
function cityMakeButton(label,action,kind=''){const b=document.createElement('button');b.type='button';b.className='city-control'+(kind?' '+kind:'');b.textContent=label;b.onclick=action;return b;}
function cityPage(kind,districtId=null,siteId=null){if(!el('cityScreen'))return;
 if(kind==='district'&&!cityDistrict(districtId))kind='city';if(kind==='site'&&!citySite(siteId))kind='city';
 if(kind==='site')districtId=citySite(siteId).districtId;
 cityView={kind,districtId,siteId};cityRender();window.scrollTo({top:0,behavior:'instant'});
}
function cityRenderBreadcrumb(){const bar=el('cityBreadcrumb');bar.replaceChildren();const home=cityMakeButton('⌂ Город',()=>cityPage('city'),'small');bar.append(home);if(cityView.kind!=='city'){bar.append(document.createTextNode(' / '));const district=cityDistrict(cityView.districtId);if(district)bar.append(cityMakeButton(district.name,()=>cityPage('district',district.id),'small'));if(cityView.kind==='site'){bar.append(document.createTextNode(' / '));const s=citySite(cityView.siteId);if(s){const strong=document.createElement('strong');strong.textContent=s.name;bar.append(strong);}}}}
function cityRender(){
 cityRenderBreadcrumb();for(const [id,kind] of [['cityOverview','city'],['cityDistrictView','district'],['citySiteView','site']])el(id).classList.toggle('active',cityView.kind===kind);
 if(cityView.kind==='city')cityRenderOverview();else if(cityView.kind==='district')cityRenderDistrict();else cityRenderSite();
 const title=cityView.kind==='city'?'Город на ладони':cityView.kind==='district'?cityDistrict(cityView.districtId).name:citySite(cityView.siteId).name;
 el('cityMainTitle').textContent=title;
 el('cityMainSubtitle').textContent=cityView.kind==='city'?'Все районы, объекты и сеть — в одном управляемом пространстве.':cityView.kind==='district'?'Выберите объект района для перехода к схемам и документам.':'Выберите этаж, загрузите схему или откройте редактор.';
 el('cityAddDistrict').hidden=cityView.kind!=='city';
}
function cityRenderOverview(){
 el('cityCountDistricts').textContent=cityData.districts.length;el('cityCountSites').textContent=cityData.sites.length;el('cityCountDiagrams').textContent=cityCountGraphs();el('cityCountFiles').textContent=catalogFiles().length;
 const nav=el('cityDistrictNav');nav.replaceChildren();for(const d of cityData.districts){const b=document.createElement('button');b.className='city-nav-entry';b.type='button';b.innerHTML=`<span class="city-nav-symbol">▥</span><span><span class="city-nav-name">${escapeHTML(d.name)}</span><span class="city-nav-meta">${citySites(d.id).length} объектов</span></span>`;b.onclick=()=>cityPage('district',d.id);nav.append(b);}if(!cityData.districts.length){nav.textContent='Добавьте первый район';}
 const maxPage=Math.max(0,Math.ceil(cityData.districts.length/9)-1);cityMapPage=Math.max(0,Math.min(cityMapPage,maxPage));el('cityMap').innerHTML=cityMapMarkup();
 const pager=el('cityMapPager');pager.replaceChildren();if(maxPage>0){const row=document.createElement('span');row.className='city-map-page';const prev=cityMakeButton('‹',()=>{cityMapPage--;cityRenderOverview();});prev.disabled=cityMapPage===0;const label=document.createElement('span');label.textContent='Районы '+(cityMapPage*9+1)+'–'+Math.min((cityMapPage+1)*9,cityData.districts.length)+' из '+cityData.districts.length;const next=cityMakeButton('›',()=>{cityMapPage++;cityRenderOverview();});next.disabled=cityMapPage>=maxPage;row.append(prev,label,next);pager.append(row);}else pager.textContent='Район → Здание → Этаж → Схема';
 const right=el('cityRightPanel');right.innerHTML=`<div class="city-panel-head">Общая навигация</div><h2>Цифровая инфраструктура</h2><p>Районы показаны на условной карте. Нажимайте на здания, чтобы переходить непосредственно к объекту, либо открывайте район целиком.</p><div class="city-detail-box"><h3>В одном интерфейсе</h3><div class="city-kv"><span>Районов</span><strong>${cityData.districts.length}</strong></div><div class="city-kv"><span>Объектов</span><strong>${cityData.sites.length}</strong></div><div class="city-kv"><span>Схем</span><strong>${cityCountGraphs()}</strong></div><div class="city-kv"><span>Вложений</span><strong>${catalogFiles().length}</strong></div><div class="city-kv"><span>Документированных каналов</span><strong>${(cityData.links||[]).length}</strong></div></div><div class="city-hint">Показанные районы и объекты — демонстрационные. Карта не измеряет доступность и не опрашивает оборудование.</div>`;
 const actions=document.createElement('div');actions.className='city-detail-actions';actions.append(cityMakeButton('◈ Перейти к редактору схем',()=>citySwitchMode('diagrams')),cityMakeButton('▤ Открыть каталог / кнопки',()=>citySwitchMode('catalog')));right.append(actions);
}
function cityRenderDistrict(){
 const d=cityDistrict(cityView.districtId);if(!d){cityPage('city');return;}
 const sites=citySites(d.id),aside=el('cityDistrictAside');aside.replaceChildren();const eye=document.createElement('div');eye.className='city-eyebrow';eye.textContent='РАЙОН / '+(cityData.districts.indexOf(d)+1);aside.append(eye);
 const h=document.createElement('h2');h.textContent=d.name;aside.append(h);const p=document.createElement('p');p.textContent='Объектов: '+sites.length+'. Здесь можно создавать и переименовывать площадки, затем открывать их схемы и каталоги.';aside.append(p);
 const cmds=document.createElement('div');cmds.className='city-detail-actions';const more=cityMakeButton('⋯ Действия',()=>{});more.dataset.atlasMore='1';more.onclick=()=>atlasPopup(more,[{label:'✎ Переименовать район',action:()=>cityRenameDistrict(d.id)},{separator:true},{label:'× Удалить район',danger:true,action:()=>cityRemoveDistrict(d.id)}]);cmds.append(cityMakeButton('← Весь город',()=>cityPage('city')),more);aside.append(cmds);
 el('cityDistrictTitle').textContent='Объекты / '+d.name;const grid=el('citySiteGrid');grid.replaceChildren();if(!sites.length){const empty=document.createElement('div');empty.className='city-empty';empty.textContent='Объектов пока нет. Нажмите «+ Объект». ';grid.append(empty);}
 for(const s of sites){const card=document.createElement('div');card.className='city-card';card.innerHTML=`<div><span class="city-card-symbol">${cityIcon(s.kind)}</span><h3>${escapeHTML(s.name)}</h3><p>${escapeHTML(CITY_KINDS[s.kind])}</p></div><div class="city-card-bottom">${cityStatusTag(s.status)}<div class="city-card-actions"></div></div>`;
 const open=()=>cityPage('site',d.id,s.id);card.onclick=open;card.tabIndex=0;card.setAttribute('role','button');card.setAttribute('aria-label','Открыть объект '+s.name);card.onkeydown=e=>{if(e.target===card&&(e.key==='Enter'||e.key===' ')){e.preventDefault();open();}};
 const tools=card.querySelector('.city-card-actions');const more=cityMakeButton('⋯',()=>{});more.classList.add('atlas-card-more');more.dataset.atlasMore='1';more.setAttribute('aria-label','Действия с объектом '+s.name);more.onclick=e=>{e.stopPropagation();atlasPopup(more,[{label:'✎ Переименовать',action:()=>cityRenameSite(s.id)},{label:'⚙ Свойства объекта',action:()=>cityEditSite(s.id)},{label:'↗ Переместить',action:()=>cityMoveSite(s.id)},{separator:true},{label:'× Удалить с карты',danger:true,action:()=>cityRemoveSite(s.id)}]);};tools.append(more);grid.append(card);
 }
}
function citySiteGraphFolder(s){const found=s?.diagramFolderId?findNode(s.diagramFolderId):null;return found?.entry.type==='folder'?found.entry:null;}
function citySiteCatalogFolder(s){const found=s?.catalogFolderId?catalogFind(s.catalogFolderId):null;return found?.entry.type==='folder'?found.entry:null;}
function cityRenderSite(){
 cityClearFloorPreview();
 const s=citySite(cityView.siteId);if(!s){cityPage('city');return;}
 const d=cityDistrict(s.districtId),aside=el('citySiteAside');aside.replaceChildren();
 aside.innerHTML=`<div class="city-eyebrow">ЗДАНИЕ / ${escapeHTML(d?.name||'')}</div><h2>${escapeHTML(s.name)}</h2><p>${escapeHTML(CITY_KINDS[s.kind])}</p><div class="city-detail-box"><div class="city-kv"><span>Этажей</span><strong>${(s.floors||[]).length}</strong></div><div class="city-kv"><span>Статус</span>${cityStatusTag(s.status)}</div><div class="city-kv"><span>Адрес</span><strong>${escapeHTML(s.address||'Не указан')}</strong></div></div>`;
 const commands=document.createElement('div');commands.className='city-detail-actions';
 const more=cityMakeButton('⋯ Здание',()=>{});more.dataset.atlasMore='1';more.onclick=()=>atlasPopup(more,[{label:'✎ Переименовать',action:()=>cityRenameSite(s.id)},{label:'⚙ Свойства',action:()=>cityEditSite(s.id)},{label:'↗ Переместить',action:()=>cityMoveSite(s.id)},{separator:true},{label:'× Удалить с карты',danger:true,action:()=>cityRemoveSite(s.id)}]);
 commands.append(cityMakeButton('← Район',()=>cityPage('district',d.id)),more);aside.append(commands);
 const box=el('citySiteContent');box.replaceChildren();
 const floors=[...(s.floors||[])].sort((a,b)=>b.number-a.number);
 const active=cityFloorSelected(s);
 const building=document.createElement('div');building.className='atlas-building';building.innerHTML=`<section class="atlas-building-visual"><div class="atlas-building-caption">${escapeHTML(s.name)} · Разрез здания</div><div class="atlas-building-art"><div class="atlas-building-tower" id="atlasBuildingTower"></div></div></section><section class="atlas-floor-directory"><div class="atlas-floors-heading"><div><div class="atlas-building-caption">Этажи объекта</div><strong>${floors.length} ${floors.length===1?'этаж':'этажей'}</strong></div><button class="city-control primary small" id="atlasFloorAdd">+ Этаж</button></div><div class="atlas-floor-list" id="atlasFloorList"></div></section>`;
 box.append(building);
 el('atlasFloorAdd').onclick=()=>cityAddFloor(s.id);
 const tower=el('atlasBuildingTower'),floorList=el('atlasFloorList');
 for(const f of floors){
  const choose=()=>{citySelectedFloors[s.id]=f.id;cityRenderSite();};
  const facade=document.createElement('button');facade.className='atlas-building-window'+(active?.id===f.id?' active':'');facade.type='button';facade.textContent=f.number+' этаж · '+f.name;facade.title=f.name;facade.onclick=choose;if(floors.length<=7||floors.indexOf(f)<6||active?.id===f.id)tower.append(facade);
  const row=document.createElement('div');row.className='atlas-floor-row';const sel=document.createElement('button');sel.type='button';sel.className='atlas-floor-select'+(active?.id===f.id?' selected':'');sel.innerHTML=`<span class="atlas-floor-number">${f.number} эт.</span> ${escapeHTML(f.name)}`;sel.onclick=choose;
  const more=document.createElement('button');more.className='atlas-floor-more';more.type='button';more.textContent='⋯';more.dataset.atlasMore='1';more.setAttribute('aria-label','Действия: '+f.name);more.onclick=()=>atlasPopup(more,[{label:'✎ Переименовать',action:()=>cityRenameFloor(s.id,f.id)},{label:'# Изменить номер',action:()=>cityRenumberFloor(s.id,f.id)},{separator:true},{label:'× Убрать этаж из здания',danger:true,action:()=>cityRemoveFloor(s.id,f.id)}]);row.append(sel,more);floorList.append(row);
 }
 if(!floors.length){const empty=document.createElement('div');empty.className='atlas-floor-empty';empty.textContent='Этажей пока нет. Добавьте первый этаж — схема и файлы будут храниться отдельно.';floorList.append(empty);}
 if(active)cityRenderFloorWorkspace(s,active,box);
 const additional=document.createElement('details');additional.className='atlas-folded-details';additional.innerHTML=`<summary>Материалы здания и межобъектные связи</summary><div class="atlas-floor-toolbar"><button class="city-control small" id="atlasSiteFiles">Каталог здания</button><button class="city-control small" id="atlasSiteDiagrams">Все схемы</button><button class="city-control small" id="atlasSiteLink">+ Соединение с объектом</button></div><div class="city-link-list" id="cityLinkList"></div>`;box.append(additional);
 el('atlasSiteFiles').onclick=()=>cityOpenCatalog(s.id);el('atlasSiteDiagrams').onclick=()=>cityOpenDiagrams(s.id);el('atlasSiteLink').onclick=()=>cityOpenLinkDialog(s.id);cityRenderSiteLinks(s.id);
}
function cityFloorSelected(s){const floors=s.floors||[];let f=floors.find(x=>x.id===citySelectedFloors[s.id]);if(!f&&floors.length){f=[...floors].sort((a,b)=>a.number-b.number)[0];citySelectedFloors[s.id]=f.id;}return f||null;}
function cityFloorFind(s,floorId){return (s?.floors||[]).find(f=>f.id===floorId)||null;}
async function cityAddFloor(siteId){const s=citySite(siteId);if(!s)return;if((s.floors||[]).length>=200)return notice('Достигнут лимит этажей',true);const number=Math.max(0,...(s.floors||[]).map(f=>f.number))+1;const name=await atlasPrompt('Название этажа','Этаж '+number);if(!name?.trim())return;const f={id:'floor-'+uniq().replace(/[^\w-]/g,'').slice(0,52),number,name:cleanText(name,120),diagramId:null,diagramFolderId:null,catalogFolderId:null};s.floors=s.floors||[];s.floors.push(f);citySelectedFloors[s.id]=f.id;cityData.demo=false;citySave();cityRenderSite();notice('Этаж добавлен');}
async function cityRenameFloor(siteId,floorId){const s=citySite(siteId),f=cityFloorFind(s,floorId);if(!f)return;const name=await atlasPrompt('Название этажа',f.name);if(!name?.trim())return;f.name=cleanText(name,120);citySave();cityRenderSite();}
async function cityRenumberFloor(siteId,floorId){const s=citySite(siteId),f=cityFloorFind(s,floorId);if(!f)return;const val=await atlasPrompt('Номер этажа (например, -1, 0, 1, 2)',String(f.number));if(val===null)return;if(!/^-?\d{1,3}$/.test(val.trim())||Number(val)<-20||Number(val)>300)return notice('Номер этажа: от -20 до 300',true);if(s.floors.some(x=>x!==f&&x.number===Number(val)))return notice('Такой номер этажа уже существует',true);f.number=Number(val);citySave();cityRenderSite();}
async function cityRemoveFloor(siteId,floorId){const s=citySite(siteId),f=cityFloorFind(s,floorId);if(!f)return;if(!await atlasConfirm('Убрать «'+f.name+'» из здания? Схемы и загруженные файлы останутся в общих каталогах здания, чтобы данные не пропали.'))return;s.floors=s.floors.filter(x=>x.id!==floorId);delete citySelectedFloors[s.id];citySave();cityRenderSite();notice('Этаж убран; файлы и схемы сохранены в каталогах');}
function cityFloorCatalog(s,f,create=false){if(!f)return null;const existing=f.catalogFolderId?catalogFind(f.catalogFolderId)?.entry:null;if(existing?.type==='folder')return existing;if(!create)return null;const parent=cityEnsureCatalogFolder(s);const folder={id:uniq(),type:'folder',name:f.number+' этаж · '+f.name,children:[]};parent.children.push(folder);f.catalogFolderId=folder.id;catalogStore();citySave();return folder;}
function cityFloorDiagramFolder(s,f,create=false){const existing=f.diagramFolderId?findNode(f.diagramFolderId)?.entry:null;if(existing?.type==='folder')return existing;if(!create)return null;const parent=cityEnsureDiagramFolder(s);const folder={id:uniq(),type:'folder',name:f.number+' этаж · '+f.name,children:[]};parent.children.push(folder);f.diagramFolderId=folder.id;save();citySave();return folder;}
function cityFloorUpload(siteId,floorId){const s=citySite(siteId),f=cityFloorFind(s,floorId);if(!f)return;const folder=cityFloorCatalog(s,f,true);catalogChooseFiles(folder.id);}
function cityFloorOpenCatalog(siteId,floorId){const s=citySite(siteId),f=cityFloorFind(s,floorId);if(!f)return;const folder=cityFloorCatalog(s,f,true);catalogCurrent=folder.id;catalogStore();citySwitchMode('catalog');}
function cityFloorNewDiagram(siteId,floorId){const s=citySite(siteId),f=cityFloorFind(s,floorId);if(!f)return;const dir=cityFloorDiagramFolder(s,f,true),name=s.name+' · '+f.number+' этаж — '+f.name;const item={id:uniq(),type:'diagram',name,graph:{schema:'network-atlas-v1',name,width:1600,height:1200,nodes:[],edges:[],zones:[]}};dir.children.push(item);f.diagramId=item.id;selected=item.id;save();citySave();citySwitchMode('diagrams');render();notice('Создана схема этажа');}
function cityFloorOpenDiagram(siteId,floorId){const s=citySite(siteId),f=cityFloorFind(s,floorId);if(!f)return;const item=f.diagramId?findNode(f.diagramId)?.entry:null;if(item?.type==='diagram'){cityOpenDiagram(item.id);}else cityFloorNewDiagram(siteId,floorId);}
async function cityFloorImportDrawio(siteId,floorId,entry){const s=citySite(siteId),f=cityFloorFind(s,floorId);if(!f)return;try{const blob=await catalogGetBlob(entry.blobId);if(!blob)throw Error('Вложение отсутствует');const dir=cityFloorDiagramFolder(s,f,true);selected=dir.id;citySwitchMode('diagrams');await importDrawio(new File([blob],entry.name,{type:'application/xml'}));f.diagramId=selected;citySave();notice('Схема Draw.io связана с этажом');}catch(e){notice('Импорт Draw.io: '+e.message,true);}}
function cityRenderFloorWorkspace(s,f,box){
 const section=document.createElement('section');section.className='atlas-floor-workspace';const folder=cityFloorCatalog(s,f,false);const files=folder?cityFilesIn(folder):[];const diagram=f.diagramId?findNode(f.diagramId)?.entry:null;
 section.innerHTML=`<div class="atlas-floor-workbar"><div><div class="atlas-building-caption">Выбранный этаж</div><h2>${f.number} этаж — ${escapeHTML(f.name)}</h2></div><div class="atlas-floor-toolbar"><button class="city-control primary small" id="atlasFloorUpload">↑ Загрузить файл</button><button class="city-control small" id="atlasFloorDiagram">${diagram?'◈ Открыть схему':'+ Создать схему'}</button><button class="city-control small" id="atlasFloorCatalog">⋯ Файлы</button></div></div><p class="city-link-legend">На этаж можно загрузить CDR, Draw.io, PDF и изображения. Оригиналы остаются в каталоге и резервном ZIP.</p><div class="atlas-floor-files" id="atlasFloorFiles"></div><div class="atlas-floor-preview" id="atlasFloorPreview" hidden></div>`;box.append(section);
 el('atlasFloorUpload').onclick=()=>cityFloorUpload(s.id,f.id);el('atlasFloorDiagram').onclick=()=>cityFloorOpenDiagram(s.id,f.id);el('atlasFloorCatalog').onclick=()=>cityFloorOpenCatalog(s.id,f.id);
 const list=el('atlasFloorFiles');if(!files.length){const empty=document.createElement('div');empty.className='atlas-floor-empty';empty.textContent='Файлов пока нет. Нажмите «Загрузить файл». ';list.append(empty);}
 for(const entry of files){const card=document.createElement('div');card.className='atlas-floor-file';const title=document.createElement('strong');title.textContent='▤ '+entry.name;const meta=document.createElement('small');meta.textContent=catalogBytes(entry.size);const actions=document.createElement('div');actions.className='atlas-floor-file-actions';const download=document.createElement('button');download.textContent='Скачать';download.onclick=()=>catalogDownload(entry);actions.append(download);const ext=abStoredFileExtension(entry)||abFileNameExtension(entry.name);if(['cdr','svg','pdf','png','jpg','jpeg','webp','gif'].includes(ext)){const preview=document.createElement('button');preview.textContent='Просмотр';preview.onclick=()=>cityFloorPreviewFile(entry);actions.prepend(preview);}if(['drawio','xml'].includes(ext)){const imp=document.createElement('button');imp.textContent='В редактор';imp.onclick=()=>cityFloorImportDrawio(s.id,f.id,entry);actions.prepend(imp);}card.append(title,meta,actions);list.append(card);}
}
async function cityFloorPreviewFile(entry){const panel=el('atlasFloorPreview');if(!panel)return;cityClearFloorPreview();panel.hidden=false;panel.replaceChildren();const status=document.createElement('p');status.className='city-link-legend';status.textContent='Открываю '+entry.name+'…';panel.append(status);try{const blob=await catalogGetBlob(entry.blobId);if(!blob)throw Error('Не найдено вложение');const ext=await abResolveFileFormat(entry,blob);let display=blob;
 if(ext==='cdr'){if(location.protocol==='file:')throw Error('Для просмотра CDR нужен локальный сервер и LibreOffice. Оригинал можно скачать.');const res=await fetch('/api/cdr/convert',{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:blob});const data=await res.json();if(!res.ok)throw Error(data.error||'Конвертация CDR не удалась');sanitizeSvg(new DOMParser().parseFromString(data.svg,'image/svg+xml'));display=new Blob([data.svg],{type:'image/svg+xml'});}
 if(['drawio','xml'].includes(ext)){const pages=await decodeDrawioPages(await blob.text());if(!pages.length)throw Error('В Draw.io нет листов');display=new Blob([abDrawioUnifiedSvg(pages[0].xml,pages[0].name)],{type:'image/svg+xml'});}
 if(['jpg','jpeg','png','webp','gif'].includes(ext))display=new Blob([blob],{type:blob.type||'image/'+(ext==='jpg'?'jpeg':ext)});
 cityFloorPreviewUrl=URL.createObjectURL(display);status.textContent='Предпросмотр · '+entry.name;const frame=document.createElement('iframe');frame.setAttribute('sandbox','');frame.title='Просмотр '+entry.name;frame.src=cityFloorPreviewUrl;panel.append(frame);
 }catch(e){status.textContent='Просмотр недоступен: '+e.message;}}

async function cityStartBlankMap(){if(!await atlasConfirm('Создать пустую карту города? Все районы и объекты текущей карты будут удалены. Схемы, файлы и старые проекты останутся на месте. Перед очисткой скачайте «↓ Карта JSON»!'))return;cityData={schema:'network-atlas-city-v1',demo:false,districts:[],sites:[],links:[]};cityMapPage=0;citySave();cityPage('city');notice('Пустая карта создана, схемы и файлы не удалены.');}
async function cityAddDistrict(){if(cityData.districts.length>=120)return notice('Лимит районов — 120',true);const name=await atlasPrompt('Название нового района','Новый район');if(!name?.trim())return;const pos=CITY_POSITIONS[cityData.districts.length%CITY_POSITIONS.length];const id='district-'+uniq().replace(/[^\w-]/g,'').slice(0,50);cityData.districts.push({id,name:cleanText(name,120),x:pos[0],y:pos[1]});cityData.demo=false;cityMapPage=Math.floor((cityData.districts.length-1)/9);citySave();cityPage('district',id);}
async function cityRenameDistrict(id){const d=cityDistrict(id);if(!d)return;const name=await atlasPrompt('Переименовать район',d.name);if(!name?.trim())return;d.name=cleanText(name,120);cityData.demo=false;citySave();cityRender();}
async function cityRemoveDistrict(id){const d=cityDistrict(id);if(!d)return;const count=citySites(id).length;if(count){notice('Сначала переместите или удалите '+count+' объектов района',true);return;}if(!await atlasConfirm('Удалить пустой район «'+d.name+'» с карты?'))return;cityData.districts=cityData.districts.filter(x=>x.id!==id);citySave();cityPage('city');}
async function cityAddSite(dId){const d=cityDistrict(dId);if(!d)return;if(cityData.sites.length>=15000)return notice('Достигнут лимит объектов',true);const name=await atlasPrompt('Название объекта в районе «'+d.name+'»','Новый объект');if(!name?.trim())return;const id='site-'+uniq().replace(/[^\w-]/g,'').slice(0,50);cityData.sites.push({id,districtId:dId,name:cleanText(name,120),kind:'comm',status:'unknown',address:'',notes:'',diagramFolderId:null,catalogFolderId:null,floors:[]});cityData.demo=false;citySave();cityPage('site',dId,id);}
async function cityRenameSite(id){const s=citySite(id);if(!s)return;const name=await atlasPrompt('Новое название объекта',s.name);if(!name?.trim())return;s.name=cleanText(name,120);cityData.demo=false;citySave();cityRender();}
let cityEditingSite=null;
function cityEditSite(id){const s=citySite(id);if(!s)return;cityEditingSite=id;el('cityEditName').value=s.name;el('cityEditKind').value=s.kind;el('cityEditStatus').value=s.status;el('cityEditAddress').value=s.address||'';el('cityEditNotes').value=s.notes||'';el('cityEditModal').hidden=false;el('cityEditName').focus();}
function cityCloseEdit(){el('cityEditModal').hidden=true;cityEditingSite=null;}
function citySubmitEdit(event){event.preventDefault();const s=citySite(cityEditingSite);if(!s)return cityCloseEdit();const name=cleanText(el('cityEditName').value,120);if(!name)return notice('Укажите название объекта',true);s.name=name;s.kind=el('cityEditKind').value;s.status=el('cityEditStatus').value;s.address=cleanText(el('cityEditAddress').value,180);s.notes=cleanText(el('cityEditNotes').value,350);cityData.demo=false;cityCloseEdit();citySave();cityRender();notice('Свойства объекта сохранены');}

async function cityMoveSite(id){const s=citySite(id);if(!s)return;const value=await atlasPick('Переместить объект в район',cityData.districts.map(d=>({value:d.id,label:d.name})));if(!value)return;s.districtId=value;citySave();cityPage('site',s.districtId,s.id);}
async function cityRemoveSite(id){const s=citySite(id);if(!s)return;if(!await atlasConfirm('Убрать «'+s.name+'» с карты города? Связанные схемы и файлы НЕ удаляются.'))return;const d=s.districtId;cityData.sites=cityData.sites.filter(x=>x.id!==id);cityData.links=(cityData.links||[]).filter(x=>x.from!==id&&x.to!==id);citySave();cityPage('district',d);notice('Объект убран с карты. Файлы и схемы сохранены.');}
function cityEnsureDiagramFolder(s){let f=citySiteGraphFolder(s);if(f)return f;let group=root.children.find(x=>x.type==='folder'&&x.cityContainer===true);if(!group){group={id:uniq(),name:'Городские объекты',type:'folder',cityContainer:true,children:[]};root.children.push(group);}f={id:uniq(),type:'folder',name:s.name,children:[]};group.children.push(f);s.diagramFolderId=f.id;expanded.add(root.id);expanded.add(group.id);expanded.add(f.id);save();citySave();return f;}
function cityEnsureCatalogFolder(s){let f=citySiteCatalogFolder(s);if(f)return f;let group=(catalogRoot.children||[]).find(x=>x.type==='folder'&&x.cityContainer===true);if(!group){group={id:uniq(),type:'folder',name:'Городские объекты',cityContainer:true,children:[]};catalogRoot.children.push(group);}f={id:uniq(),type:'folder',name:s.name,children:[]};group.children.push(f);s.catalogFolderId=f.id;catalogStore();citySave();return f;}
function cityOpenDiagram(id){if(!findNode(id))return notice('Схема не найдена',true);selected=id;selectedNode=null;selectedEdge=null;linkMode=false;save();citySwitchMode('diagrams');render();}
function cityOpenDiagrams(siteId){const s=citySite(siteId);if(!s)return;const folder=cityEnsureDiagramFolder(s);selected=folder.id;save();citySwitchMode('diagrams');render();}
async function cityNewDiagram(siteId){const s=citySite(siteId);if(!s)return;const folder=cityEnsureDiagramFolder(s);const name=await atlasPrompt('Название новой схемы объекта',s.name+' — сеть');if(!name?.trim())return;const newEntry={id:uniq(),type:'diagram',name:cleanText(name,120),graph:{schema:'network-atlas-v1',name:cleanText(name,120),width:1600,height:1200,nodes:[],edges:[],zones:[]}};folder.children.push(newEntry);selected=newEntry.id;save();citySwitchMode('diagrams');render();notice('Схема создана для объекта '+s.name);}
function cityOpenCatalog(siteId){const s=citySite(siteId);if(!s)return;const folder=cityEnsureCatalogFolder(s);catalogCurrent=folder.id;catalogStore();citySwitchMode('catalog');}
function cityUploadCatalog(siteId){const s=citySite(siteId);if(!s)return;const folder=cityEnsureCatalogFolder(s);catalogCurrent=folder.id;catalogUploadFolder=folder.id;catalogStore();citySwitchMode('catalog');catalogChooseFiles(folder.id);}
function citySearchResults(query){const q=query.toLocaleLowerCase('ru').trim();if(q.length<2)return [];
 const hits=[];const add=(kind,title,sub,id)=>{if(hits.length<40&&String(title+' '+sub).toLocaleLowerCase('ru').includes(q))hits.push({kind,title,sub,id});};
 for(const d of cityData.districts)add('district',d.name,'Район',d.id);
 for(const s of cityData.sites){add('site',s.name,'Объект · '+(cityDistrict(s.districtId)?.name||'')+' · '+s.address,s.id);for(const f of s.floors||[]){if(hits.length<40&&String(f.name+' '+f.number+' '+s.name).toLocaleLowerCase('ru').includes(q))hits.push({kind:'floor',title:f.number+' этаж · '+f.name,sub:'Здание · '+s.name,id:s.id,floorId:f.id});}}
 for(const g of cityNodesIn())add('diagram',g.name,'Сетевая схема',g.id);
 function folderWalk(f){for(const c of f.children||[]){if(hits.length>=40)return;add(c.type==='folder'?'catalog-folder':'catalog-file',c.name,c.type==='folder'?'Папка каталога':'Файл каталога',c.id);if(c.type==='folder')folderWalk(c);}}folderWalk(catalogRoot);
 for(const g of cityNodesIn()){if(hits.length>=40)break;for(const n of (g.graph?.nodes||[]).slice(0,2500)){if(hits.length>=40)break;if(String([n.label,n.ip,n.mac,n.vlan,n.note].filter(Boolean).join(' ')).toLocaleLowerCase('ru').includes(q))hits.push({kind:'diagram',title:n.label,sub:'Устройство · '+g.name+' · '+(n.ip||n.mac||''),id:g.id});}}
 for(const g of cityNodesIn()){if(hits.length>=40)break;for(const edge of g.graph?.edges||[]){if(hits.length>=40)break;if(String(edge.label||'').toLocaleLowerCase('ru').includes(q))hits.push({kind:'diagram',title:edge.label,sub:'Соединение · '+g.name,id:g.id});}}
 for(const link of cityData.links||[]){if(hits.length>=40)break;const a=citySite(link.from),b=citySite(link.to);if([link.label,a?.name,b?.name].filter(Boolean).join(' ').toLocaleLowerCase('ru').includes(q))hits.push({kind:'site',title:link.label||'Межобъектный канал',sub:'Канал · '+(a?.name||'')+' ↔ '+(b?.name||''),id:link.from});}
 return hits;
}
function cityRunSearch(hit){el('citySearchResults').classList.remove('open');if(hit.kind==='district')cityPage('district',hit.id);else if(hit.kind==='floor'){citySelectedFloors[hit.id]=hit.floorId;cityPage('site',null,hit.id);}else if(hit.kind==='site')cityPage('site',null,hit.id);else if(hit.kind==='diagram')cityOpenDiagram(hit.id);else if(hit.kind==='catalog-folder'||hit.kind==='catalog-file'){const id=hit.kind==='catalog-file'?catalogFind(hit.id)?.parent?.id:hit.id;if(id&&catalogFind(id)){catalogCurrent=id;catalogStore();citySwitchMode('catalog');}}}
function cityUpdateSearch(){const input=el('citySearch');const hits=citySearchResults(input.value);const results=el('citySearchResults');results.replaceChildren();if(input.value.trim().length<2){results.classList.remove('open');return;}for(const h of hits){const btn=document.createElement('button');btn.type='button';btn.className='city-search-item';const main=document.createElement('span');main.textContent=h.title;const sub=document.createElement('small');sub.textContent=h.sub;btn.append(main,sub);btn.onclick=()=>{input.value='';cityRunSearch(h);};results.append(btn);}if(!hits.length){const msg=document.createElement('div');msg.className='city-hint';msg.textContent='Совпадений не найдено';results.append(msg);}results.classList.add('open');}
function citySwitchMode(mode){
 if(mode==='builder'){abShow();return;}
 if(mode==='city'||mode==='catalog'){abShow();return;}
 abExit();
 if(mode==='city'){if(focusMode)setFocusMode(false);document.body.classList.remove('atlas-catalog-mode');el('catalogScreen').hidden=true;document.body.classList.add('atlas-city-mode');el('cityScreen').hidden=false;el('modeDiagrams').classList.remove('active');el('modeCatalog').classList.remove('active');el('modeCity').classList.add('active');for(const id of ['modeDiagrams','modeCatalog'])el(id).setAttribute('aria-pressed','false');el('modeCity').setAttribute('aria-pressed','true');cityRender();}
 else{document.body.classList.remove('atlas-city-mode');if(el('cityScreen'))el('cityScreen').hidden=true;el('modeCity').classList.remove('active');el('modeCity').setAttribute('aria-pressed','false');catalogSwitchMode(mode==='catalog'?'catalog':'diagrams');}
 try{localStorage.setItem(CITY_MODE_KEY,mode);}catch(_){}
}
function cityBind(){
 el('modeCity').onclick=()=>citySwitchMode('city');el('modeCatalog').onclick=()=>citySwitchMode('catalog');el('modeDiagrams').onclick=()=>citySwitchMode('diagrams');
 el('cityEditForm').onsubmit=citySubmitEdit;el('cityEditCancel').onclick=cityCloseEdit;el('cityEditModal').onclick=e=>{if(e.target===el('cityEditModal'))cityCloseEdit();};
 el('cityHome').onclick=()=>cityPage('city');el('cityNewMap').onclick=cityStartBlankMap;el('cityAddDistrict').onclick=cityAddDistrict;el('cityGlobalMore').onclick=()=>atlasPopup(el('cityGlobalMore'),[{label:'↓ Сохранить карту JSON',action:()=>el('cityBackup').click()},{label:'↑ Восстановить карту JSON',action:()=>el('cityRestore').click()},{separator:true},{label:'□ Пустая карта',danger:true,action:()=>cityStartBlankMap()}]);el('cityAddSite').onclick=()=>cityAddSite(cityView.districtId);
 el('cityMap').addEventListener('click',e=>{const site=e.target.closest('[data-city-site]');if(site){const s=citySite(site.dataset.citySite);if(s)cityPage('site',s.districtId,s.id);return;}const district=e.target.closest('[data-city-district]');if(district)cityPage('district',district.dataset.cityDistrict);});
 el('cityMap').addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){const group=e.target.closest('[data-city-site],[data-city-district]');if(group){e.preventDefault();group.dispatchEvent(new MouseEvent('click',{bubbles:true}));}}});
 el('cityBackup').onclick=()=>download('network-atlas-city-map-v07.json',JSON.stringify(cityData,null,2),'application/json;charset=utf-8');
 el('cityRestore').onclick=()=>el('cityRestoreFile').click();el('cityRestoreFile').onchange=async e=>{const file=e.target.files?.[0];e.target.value='';if(!file)return;if(file.size>4*1024*1024)return notice('Карта превышает лимит 4 МБ',true);try{const imported=cityValidated(JSON.parse(await file.text()));if(!await atlasConfirm('Заменить только карту города из файла? Схемы и документы НЕ будут удалены.'))return;cityData=imported;citySave();cityPage('city');notice('Карта города импортирована');}catch(err){notice('Не удалось импортировать карту: '+err.message,true);}};
 el('citySearch').addEventListener('input',cityUpdateSearch);el('citySearch').addEventListener('keydown',e=>{if(e.key==='Escape'){el('citySearchResults').classList.remove('open');}else if(e.key==='Enter'){const hit=citySearchResults(e.target.value)[0];if(hit){e.preventDefault();e.target.value='';cityRunSearch(hit);}}});
 document.addEventListener('pointerdown',e=>{if(!e.target.closest('.city-search'))el('citySearchResults')?.classList.remove('open');});
 document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();citySwitchMode('city');cityPage('city');el('citySearch').focus();}if(e.key==='Escape'&&document.body.classList.contains('atlas-city-mode')){el('citySearchResults').classList.remove('open');if(!el('cityEditModal').hidden)cityCloseEdit();}});
 // v0.6 data and modes preserved. New UI defaults to the city only on first run.
 let mode;try{mode=localStorage.getItem(CITY_MODE_KEY);}catch(_){mode=null;}
 citySwitchMode('diagrams');
}
cityBind();

/* NETWORK ATLAS v0.8 — safety layer (additive; no migration of older storage keys). */
const ATLAS_CHECKPOINT_DB='network-atlas-checkpoints-v08';
const ATLAS_HISTORY_MAX=24;
const ATLAS_HISTORY_BYTES=14*1024*1024;
const ATLAS_CHECKPOINT_MIN_GAP=5*60*1000;
const ATLAS_BACKUP_LIMIT=CATALOG_ARCHIVE_LIMIT;
let atlasReady=false,atlasApplyingHistory=false,atlasRestoring=false,atlasBusy=false;
const atlasHistory={graph:{past:[],future:[],last:''},city:{past:[],future:[],last:''}};
let atlasSnapshotTimer=0,atlasLastSnapshot=0,atlasSnapshotBusy=false;
function atlasDomain(){if(directDrawioEdit&&selected===directDrawioEdit.item.id)return null;if(document.body.classList.contains('atlas-city-mode'))return 'city';if(document.body.classList.contains('atlas-catalog-mode'))return null;return 'graph';}
function atlasUpdateUndoUI(){
 if(directDrawioEdit&&selected===directDrawioEdit.item.id){
  el('atlasUndo').disabled=directDrawioEdit.historyIndex===0;
  el('atlasRedo').disabled=directDrawioEdit.historyIndex>=directDrawioEdit.snapshots.length-1;
  return;
 }
 const type=atlasDomain(),hist=type?atlasHistory[type]:null;el('atlasUndo').disabled=!hist||!hist.past.length;el('atlasRedo').disabled=!hist||!hist.future.length;el('atlasUndo').title=type==='city'?'Отменить действие на карте города (Ctrl+Z)':type==='graph'?'Отменить изменение схемы (Ctrl+Z)':'В режиме каталога история удаления вложений недоступна';el('atlasRedo').title=type==='city'?'Повторить действие на карте города (Ctrl+Y)':'Повторить изменение (Ctrl+Y)';}
function atlasHistoryLimit(hist){while(hist.past.length>ATLAS_HISTORY_MAX)hist.past.shift();let size=hist.past.reduce((s,x)=>s+x.length,0);while(size>ATLAS_HISTORY_BYTES&&hist.past.length>1)size-=hist.past.shift().length;}
function atlasMarkSaved(domain){if(!atlasReady||atlasRestoring)return;const hist=atlasHistory[domain];const now=JSON.stringify(domain==='graph'?root:cityData);
 if(!atlasApplyingHistory&&now!==hist.last){if(hist.last){hist.past.push(hist.last);atlasHistoryLimit(hist);}hist.future.length=0;}
 hist.last=now;atlasUpdateUndoUI();atlasScheduleSnapshot();
}
function atlasUndoRedo(isRedo=false){if(directDrawioEdit&&selected===directDrawioEdit.item.id)return directDrawioUndoRedo(isRedo);const mode=atlasDomain();if(!mode){notice('Отмена для каталога с файлами недоступна: используйте полный архив ZIP',true);return false;}
 const hist=atlasHistory[mode],from=isRedo?hist.future:hist.past,to=isRedo?hist.past:hist.future;if(!from.length)return false;
 const next=from.pop(),previous=hist.last;try{const parsed=JSON.parse(next);if(mode==='graph')validateProject({schema:'network-atlas-project-v1',root:parsed});else cityValidated(parsed);
  to.push(previous);atlasApplyingHistory=true;if(mode==='graph'){root=parsed;if(!findNode(selected))selected=firstDiagram(root)||root.id;selectedNode=null;selectedEdge=null;save();render();}
  else{cityData=parsed;citySave();if(cityView.siteId&&!citySite(cityView.siteId))cityView={kind:'city',districtId:null,siteId:null};if(cityView.districtId&&!cityDistrict(cityView.districtId))cityView={kind:'city',districtId:null,siteId:null};cityRender();}
  atlasApplyingHistory=false;hist.last=JSON.stringify(mode==='graph'?root:cityData);atlasUpdateUndoUI();atlasScheduleSnapshot();notice(isRedo?'Изменение повторено':'Изменение отменено');return true;
 }catch(e){atlasApplyingHistory=false;from.push(next);notice('Не удалось применить историю: '+e.message,true);return false;}
}
function atlasStatus(message){el('atlasBackupState').textContent=message;}
function atlasDate(ts){try{return new Date(ts).toLocaleString('ru-RU',{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});}catch(_){return String(ts);}}
function atlasSaveBlob(blob,name){const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;a.style.display='none';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);}
function atlasParseJSON(items,name){const bytes=items.get(name);if(!bytes)throw Error('В архиве отсутствует '+name);return JSON.parse(catalogDec.decode(bytes));}
function atlasValidateCatalog(payload){if(!payload||payload.schema!=='network-atlas-catalog-v1'||payload.root?.id!=='catalog-root'||payload.root?.type!=='folder')throw Error('Некорректный каталог');catalogWalk(payload.root);return payload.root;}
async function atlasCompleteZip(){const files=catalogFiles(),amount=files.reduce((s,f)=>s+Number(f.size||0),0);if(amount>ATLAS_BACKUP_LIMIT)throw Error('Размер вложений превышает 250 МБ: используйте отдельные архивы каталога');
 const manifest={schema:'network-atlas-complete-v08',version:'1.0',createdAt:new Date().toISOString(),files:files.length,warning:'Restore replaces city, diagrams, catalog and binary attachments.'};
 const asJSON=(name,value)=>({name,blob:new Blob([JSON.stringify(value,null,2)],{type:'application/json;charset=utf-8'})});
 const entries=[asJSON('manifest.json',manifest),asJSON('project.json',{schema:'network-atlas-project-v1',version:'1.0',root}),asJSON('city.json',cityData),asJSON('catalog.json',{schema:'network-atlas-catalog-v1',root:catalogRoot})];
 for(const file of files){const blob=await catalogGetBlob(file.blobId);if(!blob||blob.size!==Number(file.size))throw Error('Вложение отсутствует или повреждено: '+file.name);entries.push({name:'files/'+file.blobId,blob});}
 return catalogZipPack(entries);
}
async function atlasDownloadComplete(){if(atlasBusy)return;atlasBusy=true;el('atlasBackupDownload').disabled=true;atlasStatus('Создаётся полный ZIP с вложениями…');
 try{const blob=await atlasCompleteZip();if(blob.size>ATLAS_BACKUP_LIMIT+5*1024*1024)throw Error('Готовый архив больше 255 МБ');
  atlasSaveBlob(blob,'network-atlas-full-'+new Date().toISOString().slice(0,10)+'.zip');atlasStatus('Полный архив: '+catalogBytes(blob.size)+'. Сохраните скачанный файл вне браузера.');notice('Единый архив готов');
 }catch(e){atlasStatus('Ошибка: '+e.message);notice('Не удалось создать архив: '+e.message,true);}finally{atlasBusy=false;el('atlasBackupDownload').disabled=false;}
}
async function atlasImportComplete(file){if(!file||atlasBusy)return;if(file.size>ATLAS_BACKUP_LIMIT+5*1024*1024)return notice('ZIP превышает лимит 255 МБ',true);
 atlasBusy=true;atlasStatus('Проверка ZIP и контрольных сумм…');el('atlasBackupUpload').disabled=true;
 try{const items=catalogZipRead(await file.arrayBuffer()),manifest=atlasParseJSON(items,'manifest.json');if(manifest.schema!=='network-atlas-complete-v08')throw Error('Ожидается полный архив NETWORK ATLAS v0.8');
  const p=atlasParseJSON(items,'project.json'),c=atlasParseJSON(items,'city.json'),cat=atlasParseJSON(items,'catalog.json');
  const incomingRoot=validateProject(p),incomingCity=cityValidated(c),incomingCatalog=atlasValidateCatalog(cat);
  const files=catalogFiles(incomingCatalog),blobs=[],seen=new Set();
  for(const entry of files){if(seen.has(entry.blobId))throw Error('Дублированный идентификатор файла');seen.add(entry.blobId);
   const bytes=items.get('files/'+entry.blobId);if(!bytes||bytes.byteLength!==Number(entry.size))throw Error('Отсутствует вложение: '+entry.name);
   blobs.push({id:entry.blobId,blob:new Blob([bytes],{type:entry.mime||'application/octet-stream'})});}
  if(manifest.files!==files.length||items.size!==files.length+4)throw Error('Неполный или избыточный набор файлов в ZIP');
  if(!await atlasConfirm('Восстановить ВЕСЬ архив? Он заменит текущую карту города, все схемы, каталог и вложения. Сначала скачайте резервную копию текущего состояния.'))return;
  // Validate before mutation; write metadata first, and roll it back if any transaction fails.
  const keys=[KEY,CITY_KEY,CATALOG_KEY],old=keys.map(k=>localStorage.getItem(k));atlasRestoring=true;
  try{localStorage.setItem(KEY,JSON.stringify({root:incomingRoot,selected:firstDiagram(incomingRoot)||incomingRoot.id}));
   localStorage.setItem(CITY_KEY,JSON.stringify(incomingCity));localStorage.setItem(CATALOG_KEY,JSON.stringify({root:incomingCatalog,current:'catalog-root'}));
   // One atomic IDB transaction: either all binary files replace the old ones, or none do.
   await catalogReplaceBlobs(blobs);
  }catch(e){keys.forEach((k,i)=>{try{if(old[i]===null)localStorage.removeItem(k);else localStorage.setItem(k,old[i]);}catch(_){}});throw e;}finally{atlasRestoring=false;}
  root=incomingRoot;cityData=incomingCity;catalogRoot=incomingCatalog;catalogCurrent='catalog-root';selected=firstDiagram(root)||root.id;selectedNode=null;selectedEdge=null;
  expanded=new Set([root.id]);cityView={kind:'city',districtId:null,siteId:null};cityMapPage=0;atlasResetHistory();render();catalogRender();cityPage('city');citySwitchMode('builder');atlasStatus('Архив восстановлен: '+files.length+' вложений.');notice('Полный архив успешно восстановлен');await atlasCheckpoint(true);
 }catch(e){atlasStatus('Ошибка восстановления: '+e.message);notice('Не удалось восстановить архив: '+e.message,true);}
 finally{atlasBusy=false;el('atlasBackupUpload').disabled=false;}
}
function atlasResetHistory(){for(const type of ['graph','city']){const hist=atlasHistory[type];hist.past.length=0;hist.future.length=0;hist.last=JSON.stringify(type==='graph'?root:cityData);}atlasUpdateUndoUI();}
function atlasDbOpen(){return new Promise((resolve,reject)=>{if(!window.indexedDB)return reject(Error('IndexedDB недоступен'));const r=indexedDB.open(ATLAS_CHECKPOINT_DB,1);r.onupgradeneeded=()=>{if(!r.result.objectStoreNames.contains('snapshots'))r.result.createObjectStore('snapshots',{keyPath:'id'});};r.onerror=()=>reject(r.error||Error('IndexedDB'));r.onblocked=()=>reject(Error('Хранилище занято'));r.onsuccess=()=>resolve(r.result);});}
async function atlasSnapshotGetAll(){const db=await atlasDbOpen();try{return await new Promise((resolve,reject)=>{const r=db.transaction('snapshots','readonly').objectStore('snapshots').getAll();r.onsuccess=()=>resolve(r.result.sort((a,b)=>b.ts-a.ts));r.onerror=()=>reject(r.error);});}finally{db.close();}}
async function atlasSnapshotPut(obj){const db=await atlasDbOpen();try{await new Promise((resolve,reject)=>{const tx=db.transaction('snapshots','readwrite');tx.objectStore('snapshots').put(obj);tx.oncomplete=resolve;tx.onerror=()=>reject(tx.error);tx.onabort=()=>reject(tx.error);});}finally{db.close();}}
async function atlasSnapshotDelete(ids){if(!ids.length)return;const db=await atlasDbOpen();try{await new Promise((resolve,reject)=>{const tx=db.transaction('snapshots','readwrite');for(const id of ids)tx.objectStore('snapshots').delete(id);tx.oncomplete=resolve;tx.onerror=()=>reject(tx.error);tx.onabort=()=>reject(tx.error);});}finally{db.close();}}
function atlasScheduleSnapshot(){if(!atlasReady||atlasRestoring||atlasSnapshotBusy)return;if(atlasSnapshotTimer)return;const delay=Math.max(6000,ATLAS_CHECKPOINT_MIN_GAP-(Date.now()-atlasLastSnapshot));atlasSnapshotTimer=setTimeout(()=>{atlasSnapshotTimer=0;atlasCheckpoint(false);},delay);}
async function atlasCheckpoint(force=false){if(atlasSnapshotBusy||(!force&&Date.now()-atlasLastSnapshot<ATLAS_CHECKPOINT_MIN_GAP))return false;
 atlasSnapshotBusy=true;try{const project=JSON.stringify({schema:'network-atlas-project-v1',root}),city=JSON.stringify(cityData);if(project.length+city.length>18*1024*1024)throw Error('Слишком много данных для автоматического снимка');const ts=Date.now();await atlasSnapshotPut({id:String(ts)+'-'+uniq(),ts,project,city,filesIncluded:false});atlasLastSnapshot=ts;
  const rows=await atlasSnapshotGetAll();await atlasSnapshotDelete(rows.slice(8).map(x=>x.id));if(!el('atlasBackupModal').hidden)await atlasRenderSnapshots();return true;
 }catch(e){if(!el('atlasBackupModal').hidden)atlasStatus('Автоматический снимок не создан: '+e.message);return false;}finally{atlasSnapshotBusy=false;}
}
async function atlasRestoreSnapshot(id){if(atlasRestoring)return;const rows=await atlasSnapshotGetAll(),item=rows.find(x=>x.id===id);if(!item)return notice('Снимок не найден',true);
 try{const parsed=validateProject(JSON.parse(item.project)),city=cityValidated(JSON.parse(item.city));if(!await atlasConfirm('Восстановить схемы и карту из снимка '+atlasDate(item.ts)+'? Вложения и каталог файлов НЕ затрагиваются.'))return;
  const newProject=JSON.stringify({root:parsed,selected:firstDiagram(parsed)||parsed.id}),newCity=JSON.stringify(city);
  const oldP=localStorage.getItem(KEY),oldC=localStorage.getItem(CITY_KEY);atlasRestoring=true;
  try{localStorage.setItem(KEY,newProject);localStorage.setItem(CITY_KEY,newCity);}catch(e){try{if(oldP===null)localStorage.removeItem(KEY);else localStorage.setItem(KEY,oldP);if(oldC===null)localStorage.removeItem(CITY_KEY);else localStorage.setItem(CITY_KEY,oldC);}catch(_){}throw e;}finally{atlasRestoring=false;}
  root=parsed;cityData=city;selected=firstDiagram(root)||root.id;cityView={kind:'city',districtId:null,siteId:null};atlasResetHistory();render();cityPage('city');atlasStatus('Снимок восстановлен. Файлы каталога не менялись.');notice('Контрольный снимок восстановлен');
 }catch(e){atlasStatus('Не удалось восстановить снимок: '+e.message);}
}
async function atlasRenderSnapshots(){const place=el('atlasSnapshotList');place.replaceChildren();try{const all=await atlasSnapshotGetAll();if(!all.length){place.textContent='Контрольных снимков пока нет.';return;}
  for(const s of all){const row=document.createElement('div');row.className='atlas-backup-item';const label=document.createElement('span');label.textContent=atlasDate(s.ts)+' · схемы + карта (без вложений)';const btn=document.createElement('button');btn.type='button';btn.className='atlas-safe-btn';btn.textContent='Восстановить';btn.onclick=()=>atlasRestoreSnapshot(s.id);row.append(label,btn);place.append(row);}
 }catch(e){place.textContent='IndexedDB недоступен: '+e.message;}}
function atlasShowBackup(){el('atlasBackupModal').hidden=false;atlasStatus('');atlasRenderSnapshots();}
function atlasHideBackup(){el('atlasBackupModal').hidden=true;}
function atlasInit(){atlasReady=true;atlasResetHistory();
 el('atlasUndo').onclick=()=>atlasUndoRedo(false);el('atlasRedo').onclick=()=>atlasUndoRedo(true);
 el('atlasOpenBackup').onclick=atlasShowBackup;el('atlasBackupClose').onclick=atlasHideBackup;
 el('atlasBackupModal').onclick=e=>{if(e.target===el('atlasBackupModal'))atlasHideBackup();};
 el('atlasBackupDownload').onclick=atlasDownloadComplete;el('atlasBackupUpload').onclick=()=>el('atlasBackupFile').click();
 el('atlasBackupFile').onchange=async e=>{const f=e.target.files?.[0];e.target.value='';await atlasImportComplete(f);};
 el('cityLinkFilter').addEventListener('input',cityLinkFilterTargets);el('cityLinkForm').onsubmit=cityLinkCreate;
 el('cityLinkCancel').onclick=cityLinkClose;el('cityLinkModal').onclick=e=>{if(e.target===el('cityLinkModal'))cityLinkClose();};
  el('atlasSnapshotNow').onclick=async()=>{atlasStatus('Создаётся контрольный снимок…');const ok=await atlasCheckpoint(true);atlasStatus(ok?'Снимок схем и карты сохранён в браузере':'Не удалось сохранить снимок; проверьте IndexedDB');};
 document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!el('atlasBackupModal').hidden){atlasHideBackup();e.preventDefault();return;}
  if((e.ctrlKey||e.metaKey)&&!e.altKey&&!e.repeat){const tag=e.target?.tagName;if(['INPUT','TEXTAREA','SELECT'].includes(tag)||e.target?.isContentEditable)return;
   const key=e.key.toLowerCase();if(key==='z'||key==='y'){if(!atlasDomain()&&!directDrawioEdit)return;e.preventDefault();atlasUndoRedo(key==='y'||(key==='z'&&e.shiftKey));}}
 },true);
 for(const id of ['modeCity','modeDiagrams','modeCatalog'])el(id).addEventListener('click',atlasUpdateUndoUI);
 // Recovery checkpoints: initial point and subsequent updates, but do not block application startup.
 setTimeout(()=>atlasCheckpoint(false),8000);
}
// Inter-site infrastructure paths are editable documentation, not network polling.
let cityLinkFrom=null;
function cityLinkClose(){el('cityLinkModal').hidden=true;cityLinkFrom=null;}
function cityOpenLinkDialog(id){if(!citySite(id))return;cityLinkFrom=id;el('cityLinkFilter').value='';el('cityLinkKind').value='fiber';el('cityLinkLabel').value='';cityLinkFilterTargets();el('cityLinkModal').hidden=false;el('cityLinkFilter').focus();}
function cityLinkFilterTargets(){const query=el('cityLinkFilter').value.trim().toLocaleLowerCase('ru'),sel=el('cityLinkTarget');sel.replaceChildren();let count=0;
 for(const s of cityData.sites){if(s.id===cityLinkFrom)continue;const dist=cityDistrict(s.districtId)?.name||'';if(query&&!(s.name+' '+dist+' '+s.address).toLocaleLowerCase('ru').includes(query))continue;
  const option=document.createElement('option');option.value=s.id;option.textContent=s.name+' · '+dist;sel.append(option);if(++count===60)break;}
 if(!count){const option=document.createElement('option');option.value='';option.textContent='Нет подходящих объектов';sel.append(option);sel.disabled=true;}else sel.disabled=false;
}
function cityLinkCreate(event){event.preventDefault();const a=citySite(cityLinkFrom),b=citySite(el('cityLinkTarget').value);if(!a||!b||a.id===b.id)return notice('Выберите другой объект',true);
 if((cityData.links||[]).length>=30000)return notice('Лимит межобъектных связей',true);
 const link={id:'channel-'+uniq().replace(/[^\w-]/g,'').slice(0,75),from:a.id,to:b.id,kind:el('cityLinkKind').value,label:cleanText(el('cityLinkLabel').value,160)};
 cityData.links=cityData.links||[];cityData.links.push(link);citySave();cityLinkClose();cityRender();notice('Межобъектный канал сохранён');
}
function cityRenderSiteLinks(siteId){const list=el('cityLinkList');if(!list)return;list.replaceChildren();const links=(cityData.links||[]).filter(x=>x.from===siteId||x.to===siteId);if(!links.length){const empty=document.createElement('div');empty.className='city-empty';empty.textContent='Связи с другими объектами пока не добавлены.';list.append(empty);return;}
 const kind={fiber:'Оптика',copper:'Медный кабель',wireless:'Радиоканал',logical:'Логический канал'};
 for(const link of links){const other=citySite(link.from===siteId?link.to:link.from);const row=document.createElement('div');row.className='city-link-row';const info=document.createElement('div');const title=document.createElement('div');title.className='city-link-title';title.textContent=(other?.name||'Неизвестный объект')+' · '+(kind[link.kind]||'Канал');const sub=document.createElement('div');sub.className='city-link-sub';sub.textContent=link.label||'Подпись не указана';info.append(title,sub);
 const buttons=document.createElement('div');buttons.className='city-card-actions';const to=document.createElement('button');to.type='button';to.className='city-control small';to.textContent='Открыть';to.onclick=()=>{if(other)cityPage('site',other.districtId,other.id);};const del=document.createElement('button');del.type='button';del.className='city-control small danger';del.textContent='×';del.setAttribute('aria-label','Удалить межобъектный канал');del.onclick=async()=>{if(!await atlasConfirm('Удалить эту документированную связь?'))return;cityData.links=cityData.links.filter(x=>x.id!==link.id);citySave();cityRender();};buttons.append(to,del);row.append(info,buttons);list.append(row);}
}

// v1.1: кнопочный конструктор — навигация по прежним данным, без отдельной несовместимой базы.
const AB_SYSTEM={objects:{label:'Объекты и этажи',glyph:'▤',hint:'Районы · здания · этажи'},diagrams:{label:'Сетевые схемы',glyph:'◇',hint:'Оборудование · соединения · Draw.io'},files:{label:'Документы и файлы',glyph:'▣',hint:'Вложенные кнопки · CDR · PDF'}};
let abState={kind:'root'},abStack=[],abFilter='',abPreviewUrl=null;
const abEl=id=>document.getElementById(id);
const abActive=()=>document.body.classList.contains('atlas-builder-mode');
function abSystemName(id){const v=catalogRoot.atlasTiles?.[id];return typeof v==='string'&&v.trim()?v:AB_SYSTEM[id].label;}
function abSave(){catalogStore();if(abActive())abRender();}
function abExit(){document.body.classList.remove('atlas-builder-mode');document.getElementById('atlasBuilderScreen').hidden=true;document.getElementById('modeBuilder').classList.remove('active');document.getElementById('modeBuilder').setAttribute('aria-pressed','false');}
function abShow(reset=true){if(directDrawioEdit)void directDrawioCommit().catch(()=>{});if(reset){abState={kind:'root'};abStack=[];abFilter='';abEl('atlasBuilderSearch').value='';}
 document.body.classList.add('atlas-builder-mode');abEl('atlasBuilderScreen').hidden=false;
 for(const id of ['modeCity','modeDiagrams','modeCatalog']){abEl(id).classList.remove('active');abEl(id).setAttribute('aria-pressed','false');}
 abEl('modeBuilder').classList.add('active');abEl('modeBuilder').setAttribute('aria-pressed','true');abRender();}
function abGo(next){if(!['root','files'].includes(next.kind))return;abStack.push({...abState});abState=next;abFilter='';abEl('atlasBuilderSearch').value='';abRender();}
function abBack(){if(abStack.length){abState=abStack.pop();abRender();}else abShow();}
function abRoot(){abShow();}
function abHomeName(){return String(catalogRoot.atlasHomeName||'Моя инфраструктура');}
let abThumbURLs=[],abThumbGeneration=0,abPreviewEntry=null;
function abRevokeThumbs(){abThumbGeneration++;for(const url of abThumbURLs)URL.revokeObjectURL(url);abThumbURLs=[];}
function abFileThumb(entry){
 const ext=abStoredFileExtension(entry)||abFileNameExtension(entry.name)||'file';
 const wrap=document.createElement('span');wrap.className='ab-file-thumb '+(['pdf'].includes(ext)?'is-pdf':['cdr'].includes(ext)?'is-cdr':['drawio','xml'].includes(ext)?'is-diagram':'');
 const extLabel=document.createElement('span');extLabel.className='ab-file-ext';extLabel.textContent=ext.slice(0,8).toUpperCase();
 const icon=document.createElement('span');icon.className='ab-file-symbol';icon.textContent=({pdf:'▤',drawio:'◇',xml:'◇',cdr:'◈',svg:'◈',png:'▧',jpg:'▧',jpeg:'▧',webp:'▧',gif:'▧',txt:'≡',md:'≡',json:'{ }'})[ext]||'▣';
 wrap.append(extLabel,icon);
 if(['svg','png','jpg','jpeg','webp','gif','drawio','xml'].includes(ext)){
  const gen=abThumbGeneration;
  catalogGetBlob(entry.blobId).then(async blob=>{
   if(!blob||gen!==abThumbGeneration||!wrap.isConnected)return;
   let imgBlob=blob;
   if((ext==='drawio'||ext==='xml')&&blob.size>2_000_000)return;
   if(ext==='svg'){
    const doc=new DOMParser().parseFromString(await blob.text(),'image/svg+xml');
    sanitizeSvg(doc);
    imgBlob=new Blob([new XMLSerializer().serializeToString(doc)],{type:'image/svg+xml'});
   }else if(ext==='drawio'||ext==='xml'){
    const pages=await decodeDrawioPages(await blob.text());
    if(!pages.length)return;
    imgBlob=new Blob([abDrawioUnifiedSvg(pages[0].xml,pages[0].name)],{type:'image/svg+xml'});
   }
   const url=URL.createObjectURL(imgBlob);
   if(gen!==abThumbGeneration||!wrap.isConnected){URL.revokeObjectURL(url);return;}
   abThumbURLs.push(url);
   const image=document.createElement('img');image.alt='';image.loading='lazy';
   image.onload=()=>{if(icon.isConnected)icon.replaceWith(image);};
   image.onerror=()=>{};image.src=url;
  }).catch(()=>{});
 }
 return wrap;
}
function abTile(label,hint,glyph,go,actions=[],special=false,file=null){
 const card=document.createElement('article');card.className='ab-tile'+(special?' system':'')+(file?' file':'');
 const main=document.createElement('button');main.type='button';main.className='ab-tile-main';
 const icon=file?abFileThumb(file):document.createElement('span');
 if(!file){icon.className='ab-glyph';icon.textContent=glyph;}
 const title=document.createElement('span');title.className='ab-tile-label';title.textContent=label;
 main.append(icon,title);main.onclick=go;main.setAttribute('aria-label','Открыть '+label);card.append(main);
 if(actions.length){const more=document.createElement('button');more.className='ab-more';more.type='button';more.textContent='⋯';more.title='Действия';more.setAttribute('aria-label','Действия с '+label);more.onclick=()=>atlasPopup(more,actions);card.append(more);}
 return card;
}
function abItems(children,action){for(const entry of children||[]){const isFolder=entry.type==='folder';abAdd(abTile(entry.name,isFolder?(entry.children||[]).length+' элементов':catalogBytes(entry.size||0),isFolder?'▣':'▤',()=>isFolder?abGo({kind:'files',folderId:entry.id}):abFileOpen(entry),[
 ...(isFolder?[{label:'+ Вложенная кнопка',action:()=>abNewCatalogFolder(entry.id)},{label:'↑ Загрузить файлы',action:()=>abUpload(entry.id)}]:[]),
 {label:'✎ Переименовать',action:()=>abRenameCatalog(entry)},
 ...(entry.type==='file'&&['drawio','xml'].includes(abStoredFileExtension(entry)||abFileNameExtension(entry.name))?[{label:'✎ Редактировать схему',action:()=>abEditDrawioOriginal(entry)}]:[]),
 {label:'↗ Переместить',action:()=>abMoveCatalog(entry)},
 ...(entry.type==='file'?[{label:'↓ Скачать оригинал',action:()=>catalogDownload(entry)}]:[]),
 {separator:true},{label:'× Удалить',danger:true,action:()=>abDeleteCatalog(entry)}],false,isFolder?null:entry));}}
function abAdd(tile){abEl('atlasBuilderGrid').append(tile);}
function abAction(label,onClick,cls=''){const btn=document.createElement('button');btn.type='button';btn.textContent=label;btn.className='ab-button '+cls;btn.onclick=onClick;abEl('atlasBuilderActions').append(btn);return btn;}
function abCurrentCrumbs(){return [{kind:'root'},...abStack.filter(x=>x.kind!=='root'),...(abState.kind!=='root'?[abState]:[])];}
function abStateName(s){if(s.kind==='district')return cityDistrict(s.id)?.name||'Район';if(s.kind==='site')return citySite(s.siteId)?.name||'Здание';if(s.kind==='floor')return cityFloorFind(citySite(s.siteId),s.floorId)?.name||'Этаж';if(s.kind==='files')return s.folderId===catalogRoot.id?abHomeName():(catalogFind(s.folderId)?.entry.name||'Документы');if(s.kind==='graph')return findNode(s.id)?.entry.name||'Раздел';return ({districts:abSystemName('objects'),diagrams:abSystemName('diagrams'),root:'Главная'})[s.kind]||s.kind;}
function abRender(){if(!abActive())return;const state=abState,g=abEl('atlasBuilderGrid'),acts=abEl('atlasBuilderActions'),crumbs=abEl('atlasBuilderCrumbs');abRevokeThumbs();g.replaceChildren();acts.replaceChildren();crumbs.replaceChildren();
 abEl('atlasBuilderTitle').textContent=abStateName(state);
 if(state.kind!=='root')abAction('← Назад',abBack);
 if(state.kind==='root'){
  abAdd(abTile(abHomeName(),'','▣',()=>abGo({kind:'files',folderId:catalogRoot.id}),[
   {label:'✎ Переименовать',action:async()=>{const value=await atlasPrompt('Название главной кнопки',abHomeName());if(value?.trim()){catalogRoot.atlasHomeName=cleanText(value,120);abSave();}}},
   {label:'+ Вложенная кнопка',action:()=>{abGo({kind:'files',folderId:catalogRoot.id});abNewCatalogFolder(catalogRoot.id);}},
   {label:'↑ Загрузить файл',action:()=>{abGo({kind:'files',folderId:catalogRoot.id});abUpload(catalogRoot.id);}}
  ],true));
 }else if(state.kind==='files'){
  const folder=catalogFind(state.folderId)?.entry;if(!folder||folder.type!=='folder')return abBack();abAction('+ Кнопка',()=>abNewCatalogFolder(folder.id),'primary');abAction('↑ Файлы',()=>abUpload(folder.id));abItems(folder.children);

 }
 if(!g.childElementCount){const box=document.createElement('div');box.className='ab-empty';box.textContent='Пусто';g.append(box);}
 const path=abCurrentCrumbs();path.forEach((step,i)=>{if(i){const sep=document.createElement('span');sep.textContent='›';crumbs.append(sep);}const btn=document.createElement('button');btn.type='button';btn.textContent=abStateName(step);btn.onclick=()=>{abState={...step};abStack=path.slice(0,i).map(x=>({...x}));abEl('atlasBuilderSearch').value='';abRender();};crumbs.append(btn);});
 abApplyFilter();
}
function abApplyFilter(){const q=abEl('atlasBuilderSearch').value.trim().toLocaleLowerCase('ru');for(const t of abEl('atlasBuilderGrid').querySelectorAll('.ab-tile'))t.hidden=!!q&&!t.querySelector('.ab-tile-label').textContent.toLocaleLowerCase('ru').includes(q);}
async function abNewCatalogFolder(parentId){const parent=catalogFind(parentId)?.entry;if(!parent||parent.type!=='folder')return;const name=await atlasPrompt('Новая кнопка внутри «'+parent.name+'»','Новая кнопка');if(!name?.trim())return;try{if(catalogWalk().size>=CATALOG_MAX_ITEMS)return notice('Лимит элементов',true);parent.children.push({id:uniq(),type:'folder',name:cleanText(name,120),children:[]});abSave();}catch(e){notice(e.message,true);}}
async function abRenameCatalog(entry){
 const oldName=entry.name;
 const name=await atlasPrompt('Переименовать кнопку / файл',entry.name);
 if(!name?.trim())return;
 if(entry.type==='file'){
  if(!entry.originalName)entry.originalName=oldName;
  if(!entry.originalExt)entry.originalExt=abFileNameExtension(oldName);
 }
 entry.name=cleanText(name,120);
 abSave();
 if(abPreviewEntry?.id===entry.id)abEl('atlasBuilderPreviewName').textContent=entry.name;
}
async function abMoveCatalog(entry){const found=catalogFind(entry.id);if(!found?.parent)return;const folders=[];function walk(node){if(node.type!=='folder'||node.id===entry.id)return;folders.push({value:node.id,label:catalogPath(node.id).map(x=>x.name).join(' / ')});for(const c of node.children||[])if(c.type==='folder')walk(c);}walk(catalogRoot);const id=await atlasPick('Переместить в раздел',folders);if(!id)return;const dest=catalogFind(id)?.entry;if(!dest||dest.type!=='folder')return;found.parent.children=found.parent.children.filter(x=>x.id!==entry.id);dest.children.push(entry);abSave();}
async function abDeleteCatalog(entry){const found=catalogFind(entry.id);if(!found?.parent)return;const files=catalogFiles(entry);if(!await atlasConfirm('Удалить «'+entry.name+'»'+(files.length?' и '+files.length+' вложений':'')+'?'))return;try{await catalogDeleteBlobs(files.map(x=>x.blobId));found.parent.children=found.parent.children.filter(x=>x.id!==entry.id);if(!catalogFind(abState.folderId))abState={kind:'root'};abSave();}catch(e){notice('Удаление не удалось: '+e.message,true);}}
function abUpload(folderId){catalogUploadFolder=folderId;abEl('catalogFilesInput').click();}
async function abNewDistrict(){const name=await atlasPrompt('Новый район','Новый район');if(!name?.trim())return;const p=CITY_POSITIONS[cityData.districts.length%CITY_POSITIONS.length],id='district-'+uniq();cityData.districts.push({id,name:cleanText(name,120),x:p[0],y:p[1]});citySave();abGo({kind:'district',id});}
async function abRenameDistrict(d){const name=await atlasPrompt('Название района',d.name);if(name?.trim()){d.name=cleanText(name,120);citySave();abRender();}}
async function abDeleteDistrict(d){if(citySites(d.id).length)return notice('Сначала переместите здания из района',true);if(!await atlasConfirm('Удалить район «'+d.name+'»?'))return;cityData.districts=cityData.districts.filter(x=>x.id!==d.id);citySave();abRender();}
async function abNewSite(districtId){const d=cityDistrict(districtId);if(!d)return;const name=await atlasPrompt('Новое здание','Новое здание');if(!name?.trim())return;const id='site-'+uniq();cityData.sites.push({id,districtId,name:cleanText(name,120),kind:'office',status:'unknown',address:'',notes:'',diagramFolderId:null,catalogFolderId:null,floors:[]});citySave();abGo({kind:'site',siteId:id});}
async function abRenameSite(s){const name=await atlasPrompt('Название здания',s.name);if(name?.trim()){s.name=cleanText(name,120);citySave();abRender();}}
async function abDeleteSite(s){if(!await atlasConfirm('Убрать здание «'+s.name+'»? Схемы и файлы останутся.'))return;cityData.sites=cityData.sites.filter(x=>x.id!==s.id);cityData.links=(cityData.links||[]).filter(x=>x.from!==s.id&&x.to!==s.id);citySave();abRender();}
async function abNewFloor(siteId){const s=citySite(siteId);if(!s)return;const number=Math.max(0,...(s.floors||[]).map(x=>x.number))+1;const name=await atlasPrompt('Название этажа','Этаж '+number);if(!name?.trim())return;const id='floor-'+uniq();s.floors=s.floors||[];s.floors.push({id,number,name:cleanText(name,120),diagramId:null,diagramFolderId:null,catalogFolderId:null});citySave();abGo({kind:'floor',siteId,floorId:id});}
async function abRenameFloor(s,f){const name=await atlasPrompt('Название этажа',f.name);if(name?.trim()){f.name=cleanText(name,120);citySave();abRender();}}
async function abRenumberFloor(s,f){const val=await atlasPrompt('Номер этажа',String(f.number));if(val===null)return;if(!/^-?\d{1,3}$/.test(val)||s.floors.some(x=>x!==f&&String(x.number)===val))return notice('Номер должен быть целым и уникальным',true);f.number=Number(val);citySave();abRender();}
async function abDeleteFloor(s,f){if(!await atlasConfirm('Убрать этаж? Документы и схема сохранятся в каталогах.'))return;s.floors=s.floors.filter(x=>x.id!==f.id);citySave();abRender();}
async function abNewDiagramItem(parentId,type){const found=findNode(parentId),folder=found?.entry;if(!folder||folder.type!=='folder')return;const name=await atlasPrompt(type==='folder'?'Имя раздела':'Имя схемы',type==='folder'?'Новый раздел':'Новая схема');if(!name?.trim())return;const entry={id:uniq(),type,name:cleanText(name,120)};if(type==='folder')entry.children=[];else entry.graph={schema:'network-atlas-v1',name:entry.name,width:1600,height:1100,nodes:[],edges:[],zones:[]};folder.children.push(entry);save();abRender();}
async function abRenameDiagram(entry){const name=await atlasPrompt('Новое название',entry.name);if(name?.trim()){entry.name=cleanText(name,120);if(entry.graph)entry.graph.name=entry.name;save();abRender();}}
async function abDeleteDiagram(entry){const found=findNode(entry.id);if(!found?.parent)return;if(!await atlasConfirm('Удалить «'+entry.name+'» и вложенные схемы?'))return;found.parent.children=found.parent.children.filter(x=>x.id!==entry.id);if(selected===entry.id)selected=firstDiagram(root)||root.id;save();abRender();}
// The editable name is a display label, NOT a reliable file type.
const AB_TEXT_FORMATS=new Set(['txt','md','json','csv','log','ini','yaml','yml','conf','cfg','py','sh','bat','js','css','html','htm','xmltext']);
const AB_VIEW_FORMATS=new Set(['drawio','xml','cdr','svg','pdf','png','jpg','jpeg','webp','gif','bmp',...AB_TEXT_FORMATS]);
function abFileNameExtension(name){const leaf=String(name||'').replace(/\\/g,'/').split('/').pop();const i=leaf.lastIndexOf('.');return i>0&&i<leaf.length-1?leaf.slice(i+1).toLowerCase():'';}
function abStoredFileExtension(entry){const ext=String(entry.originalExt||abFileNameExtension(entry.originalName)||'').toLowerCase();return AB_VIEW_FORMATS.has(ext)?ext:'';}
async function abDetectFileFormat(entry,blob){
 const stable=abStoredFileExtension(entry);
 if(stable)return stable;
 const head=new Uint8Array(await blob.slice(0,8192).arrayBuffer());
 const ascii=(i,n)=>Array.from(head.slice(i,i+n),b=>String.fromCharCode(b)).join('');
 if(ascii(0,4)==='%PDF')return 'pdf';
 if(head.length>7&&head[0]===137&&ascii(1,3)==='PNG')return 'png';
 if(head.length>2&&head[0]===255&&head[1]===216)return 'jpeg';
 if(ascii(0,3)==='GIF')return 'gif';
 if(ascii(0,2)==='BM')return 'bmp';
 if(ascii(0,4)==='RIFF'&&ascii(8,4)==='WEBP')return 'webp';
 if(ascii(0,4)==='RIFF'&&ascii(8,3)==='CDR')return 'cdr';
 const text=new TextDecoder('utf-8',{fatal:false}).decode(head).replace(/^\uFEFF/,'').trimStart();
 if(/^(?:<\?xml[^>]*>\s*)?<svg[\s>]/i.test(text))return 'svg';
 if(/<mxfile(?:[\s>])|<mxGraphModel(?:[\s>])/i.test(text))return 'drawio';
 const type=String(entry.mime||blob.type||'').toLowerCase();
 if(type==='application/pdf')return 'pdf';
 if(type.startsWith('image/')){const img=type.slice(6).replace('svg+xml','svg').replace('jpeg','jpg');if(AB_VIEW_FORMATS.has(img))return img;}
 if(/corel|cdr/.test(type))return 'cdr';
 if(type.includes('json'))return 'json';
 if(type.includes('html'))return 'html';
 const named=abFileNameExtension(entry.name);
 if(AB_VIEW_FORMATS.has(named))return named;
 if(type.startsWith('text/'))return 'txt';
 if(/^[\x09\x0A\x0D\x20-\x7E\u0400-\u04FF]/.test(text)&&head.length&& !head.includes(0))return 'txt';
 return '';
}
async function abResolveFileFormat(entry,blob){
 const ext=await abDetectFileFormat(entry,blob);
 if(ext&&!abStoredFileExtension(entry)){
  entry.originalExt=ext;
  // New uploads retain originalName; for legacy renamed files only type can be recovered.
  catalogStore();
 }
 return ext;
}
function abFileDownloadName(entry){const ext=abStoredFileExtension(entry);const title=String(entry.name||'file');return ext&&!title.toLowerCase().endsWith('.'+ext)?title+'.'+ext:title;}
async function abFileOpen(entry){return abFilePreview(entry);}
function abSafeText(value){return String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function abTextDocument(title,content){
 const safe=abSafeText(String(content).slice(0,4_000_000));
 return new Blob(['<!doctype html><meta charset="utf-8"><title>'+abSafeText(title)+'</title><style>body{margin:0;padding:24px;background:#091827;color:#effaff;font:14px/1.7 ui-monospace,monospace}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><pre>'+safe+'</pre>'],{type:'text/html;charset=utf-8'});
}
// Draw.io preview layout: preserve complete UTF-8 labels, wrap and size every card.
function abDrawioSvg(graph){
 const nodes=new Map(),draw=[],padding=32,maxCard=520,font=16,lineHeight=22;
 function lineWidth(t){let width=0;for(const char of t){width+=/[MW@#%]/.test(char)?13:/[il1\s.,:;]/.test(char)?5:/[^\x00-\x7f]/.test(char)?10:8.7;}return width;}
 function splitToken(token,limit){const pieces=[];let current='';for(const ch of token){if(current&&lineWidth(current+ch)>limit){pieces.push(current);current='';}current+=ch;}if(current)pieces.push(current);return pieces;}
 function wrap(text,limit){const result=[];for(const raw of String(text||'').split(/\r?\n/)){
   let line='';for(const token of raw.split(/\s+/).filter(Boolean)){
    const parts=lineWidth(token)>limit?splitToken(token,limit):[token];
    for(const part of parts){const trial=line?line+' '+part:part;if(line&&lineWidth(trial)>limit){result.push(line);line=part;}else line=trial;}
   }result.push(line||' ');
  }return result.length?result:[' '];
 }
 const ordered=[...(graph.nodes||[])].sort((a,b)=>(Number(a.y)||0)-(Number(b.y)||0)||(Number(a.x)||0)-(Number(b.x)||0));
 for(const n of ordered){
  const label=String(n.label||n.name||'Устройство');const lines=wrap(label,maxCard-padding*2);
  const desiredWidth=Math.max(200,Math.min(maxCard,Math.ceil(Math.max(...lines.map(lineWidth))+padding*2)));
  const finalLines=wrap(label,desiredWidth-padding*2);
  const height=Math.max(98,Math.ceil(finalLines.length*lineHeight+38));
  let x=Math.max(22,Number(n.x)||0),y=Math.max(22,Number(n.y)||0);
  // Place overflowing/overlapping imported cells without erasing edges or annotations.
  for(let step=0;step<Math.min(ordered.length*2+60,1500);step++){
   const other=draw.find(p=>x<p.x+p.w+20&&x+desiredWidth+20>p.x&&y<p.y+p.h+20&&y+height+20>p.y);
   if(!other)break;
   const sameRow=Math.abs((Number(n.y)||0)-(Number(other.source.y)||0))<Math.max(55,height*.65);
   if(sameRow)x=other.x+other.w+24;else y=other.y+other.h+24;
  }
  const p={source:n,x,y,w:desiredWidth,h:height,lines:finalLines};draw.push(p);nodes.set(n.id,p);
 }
 const maxW=Math.max(520,Number(graph.width)||0,...draw.map(n=>n.x+n.w+26));
 const maxH=Math.max(300,Number(graph.height)||0,...draw.map(n=>n.y+n.h+26));
 const lines=(graph.edges||[]).map(e=>{const a=nodes.get(e.from),b=nodes.get(e.to);if(!a||!b)return '';
  const x1=a.x+a.w/2,y1=a.y+a.h/2,x2=b.x+b.w/2,y2=b.y+b.h/2;
  return '<line x1="'+x1+'" y1="'+y1+'" x2="'+x2+'" y2="'+y2+'" stroke="#63bcd2" stroke-width="2.5" opacity=".82"/>';
 }).join('');
 const cards=draw.map(n=>{const c=n.source.type==='server'?'#af9bff':n.source.type==='router'?'#ffb969':'#23d8ee';
  const lineStart=n.y+n.h/2-(n.lines.length-1)*lineHeight/2;
  const texts=n.lines.map((line,i)=>'<text x="'+(n.x+n.w/2)+'" y="'+(lineStart+i*lineHeight)+'" text-anchor="middle" dominant-baseline="middle" fill="#f4ffff" font-family="Arial,sans-serif" font-size="'+font+'" font-weight="bold">'+abSafeText(line)+'</text>').join('');
  return '<g><rect x="'+n.x+'" y="'+n.y+'" width="'+n.w+'" height="'+n.h+'" rx="13" fill="#14293e" stroke="'+c+'" stroke-width="2"/><rect x="'+(n.x+3)+'" y="'+(n.y+13)+'" width="5" height="'+Math.max(10,n.h-26)+'" rx="2" fill="'+c+'"/><path d="M '+(n.x+17)+' '+(n.y+7)+' H '+(n.x+n.w-17)+'" stroke="'+c+'" stroke-width="1" opacity=".38"/>'+texts+'</g>';
 }).join('');
 return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+maxW+' '+maxH+'" width="'+maxW+'" height="'+maxH+'"><rect width="100%" height="100%" fill="#0c192b"/>'+lines+cards+'</svg>';
}

/* Draw.io original-geometry offline preview. Source mxGraphModel is never rewritten for viewing.
 * Standard vector primitives/styles are rendered natively; custom stencil/image styles
 * are approximated visually, while the original XML remains byte-for-byte untouched. */
function abDrawioNativeSvg(pageXml){
 const doc=drawioXML(pageXml),model=doc.documentElement.localName==='mxGraphModel'?doc.documentElement:doc.querySelector('mxGraphModel');
 if(!model)throw Error('Нет mxGraphModel');const root=model.querySelector('root');if(!root)throw Error('Пустой слой');
 const cells=[],byId=new Map();
 for(const cell of root.querySelectorAll('mxCell')){
  const wrap=cell.parentElement;const holder=/^(object|UserObject)$/i.test(wrap?.localName||'')?wrap:cell;
  const id=holder.getAttribute('id')||cell.getAttribute('id');if(!id)continue;
  const geo=cell.querySelector('mxGeometry');const style={};for(const part of String(cell.getAttribute('style')||'').split(';')){const i=part.indexOf('=');if(i>0)style[part.slice(0,i)]=part.slice(i+1);else if(part)style[part]=true;}
  const data={id,cell,geo,style,vertex:cell.getAttribute('vertex')==='1',edge:cell.getAttribute('edge')==='1',parent:cell.getAttribute('parent')||'',source:cell.getAttribute('source'),target:cell.getAttribute('target'),label:drawioText(holder.getAttribute('label')??holder.getAttribute('value')??holder.getAttribute('name')??cell.getAttribute('value')??''),x:drawioNum(geo?.getAttribute('x')),y:drawioNum(geo?.getAttribute('y')),w:Math.max(1,drawioNum(geo?.getAttribute('width'),140)),h:Math.max(1,drawioNum(geo?.getAttribute('height'),72))};
  cells.push(data);byId.set(id,data);
 }
 const cache=new Map();function world(c,stack=new Set()){
  if(cache.has(c.id))return cache.get(c.id);
  if(stack.has(c.id))return {x:c.x,y:c.y,w:c.w,h:c.h};stack.add(c.id);
  const parent=byId.get(c.parent),origin=parent?.vertex?world(parent,stack):{x:0,y:0};
  const res={x:origin.x+c.x,y:origin.y+c.y,w:c.w,h:c.h};cache.set(c.id,res);stack.delete(c.id);return res;
 }
 const vertices=cells.filter(c=>c.vertex),edges=cells.filter(c=>c.edge);
 const styleNum=(c,key,def)=>{const v=Number(c.style[key]);return Number.isFinite(v)?v:def;};
 const esc=abSafeText;
 function svgLabel(c,p){
  const label=String(c.label||'');if(!label.trim())return '';
  const font=Math.max(8,Math.min(45,styleNum(c,'fontSize',13))),bold=styleNum(c,'fontStyle',0)&1;
  const maxChars=Math.max(5,Math.floor((p.w-12)/(font*.58)));
  const lines=[];for(const raw of label.replace(/\r/g,'').split(/\n/)){if(raw.length<=maxChars){lines.push(raw);continue;}let row='';for(const word of raw.split(/\s+/)){if(row.length+word.length+1>maxChars&&row){lines.push(row);row='';}if(word.length>maxChars){if(row){lines.push(row);row='';}for(let i=0;i<word.length;i+=maxChars)lines.push(word.slice(i,i+maxChars));}else row+=(row?' ':'')+word;}if(row)lines.push(row);}
  const safeLines=lines.slice(0,Math.max(1,Math.ceil(p.h/(font*1.15))+3));
  const align=c.style.align||'center',anchor=align==='left'?'start':align==='right'?'end':'middle';
  const x=align==='left'?p.x+7:align==='right'?p.x+p.w-7:p.x+p.w/2;
  const lh=font*1.2,blockH=safeLines.length*lh;
  const top=(c.style.verticalAlign==='top')?p.y+font+5:(c.style.verticalAlign==='bottom')?p.y+p.h-blockH+font*.7:p.y+(p.h-blockH)/2+font;
  const t=safeLines.map((line,i)=>`<tspan x="${x}" y="${top+i*lh}">${esc(line)}</tspan>`).join('');
  const color=c.style.fontColor||'#1C2E45';const rotation=styleNum(c,'rotation',0);const transform=rotation?` transform="rotate(${rotation} ${p.x+p.w/2} ${p.y+p.h/2})"`:'';
  return `<text${transform} text-anchor="${anchor}" fill="${esc(color)}" font-family="${esc(c.style.fontFamily||'Arial, sans-serif')}" font-size="${font}" font-weight="${bold?'700':'400'}" xml:space="preserve">${t}</text>`;
 }
 function shape(c){const p=world(c),sty=c.style,fill=sty.fillColor||'#FFFFFF',stroke=sty.strokeColor||'#38506c',sw=Math.max(.1,styleNum(c,'strokeWidth',1)),shape=String(sty.shape||'').toLowerCase(),opacity=Math.max(0,Math.min(1,styleNum(c,'opacity',100)/100));
  const basic=`fill="${esc(fill)}" stroke="${esc(stroke)}" stroke-width="${sw}" opacity="${opacity}"`;
  const rotation=styleNum(c,'rotation',0),tf=rotation?` transform="rotate(${rotation} ${p.x+p.w/2} ${p.y+p.h/2})"`:'';
  let form='';const midX=p.x+p.w/2,midY=p.y+p.h/2;
  if(sty.text||shape==='text'||(fill==='none'&&stroke==='none'))form='';
  else if(shape==='ellipse'||sty.ellipse)form=`<ellipse cx="${midX}" cy="${midY}" rx="${p.w/2}" ry="${p.h/2}" ${basic}/>`;
  else if(shape==='rhombus'||shape==='diamond')form=`<polygon points="${midX},${p.y} ${p.x+p.w},${midY} ${midX},${p.y+p.h} ${p.x},${midY}" ${basic}/>`;
  else if(shape==='triangle')form=`<polygon points="${midX},${p.y} ${p.x+p.w},${p.y+p.h} ${p.x},${p.y+p.h}" ${basic}/>`;
  else if(shape==='hexagon')form=`<polygon points="${p.x+p.w*.25},${p.y} ${p.x+p.w*.75},${p.y} ${p.x+p.w},${midY} ${p.x+p.w*.75},${p.y+p.h} ${p.x+p.w*.25},${p.y+p.h} ${p.x},${midY}" ${basic}/>`;
  else if(shape==='cylinder')form=`<rect x="${p.x}" y="${p.y+p.h*.12}" width="${p.w}" height="${p.h*.76}" ${basic}/><ellipse cx="${midX}" cy="${p.y+p.h*.12}" rx="${p.w/2}" ry="${p.h*.12}" ${basic}/><path d="M${p.x} ${p.y+p.h*.88} A${p.w/2} ${p.h*.12} 0 0 0 ${p.x+p.w} ${p.y+p.h*.88}" fill="none" stroke="${esc(stroke)}" stroke-width="${sw}"/>`;
  else if(sty.line)form=`<line x1="${p.x}" y1="${p.y}" x2="${p.x+p.w}" y2="${p.y+p.h}" stroke="${esc(stroke)}" stroke-width="${sw}"/>`;
  else form=`<rect x="${p.x}" y="${p.y}" width="${p.w}" height="${p.h}" rx="${sty.rounded==='1'?Math.min(18,p.h*.15):0}" ${basic}/>`;
  return `<g${tf}>${form}</g>${svgLabel(c,p)}`;
 }
 function edge(c){let source=byId.get(c.source),target=byId.get(c.target);
  const geo=c.geo;let pts=[];const sp=geo?.querySelector('mxPoint[as="sourcePoint"]'),tp=geo?.querySelector('mxPoint[as="targetPoint"]');
  if(source?.vertex){const a=world(source);pts.push([a.x+a.w/2,a.y+a.h/2]);}else if(sp)pts.push([drawioNum(sp.getAttribute('x')),drawioNum(sp.getAttribute('y'))]);
  for(const pt of geo?.querySelectorAll('Array[as="points"] mxPoint')||[])pts.push([drawioNum(pt.getAttribute('x')),drawioNum(pt.getAttribute('y'))]);
  if(target?.vertex){const a=world(target);pts.push([a.x+a.w/2,a.y+a.h/2]);}else if(tp)pts.push([drawioNum(tp.getAttribute('x')),drawioNum(tp.getAttribute('y'))]);
  if(pts.length<2)return '';
  if(pts.length===2&&/orthogonalEdgeStyle|elbowEdgeStyle/.test(c.style.edgeStyle||'')){
   const a=pts[0],b=pts[1];const mx=(a[0]+b[0])/2;pts=[a,[mx,a[1]],[mx,b[1]],b];
  }
  const stroke=c.style.strokeColor||'#447B9B',sw=Math.max(.2,styleNum(c,'strokeWidth',2)),path='M'+pts.map(p=>p.join(',')).join(' L');
  const dash=c.style.dashed==='1'?' stroke-dasharray="8 5"':'';const end=c.style.endArrow&&c.style.endArrow!=='none'?` marker-end="url(#ab-native-arrow)"`:'';
  const middle=pts[Math.floor((pts.length-1)/2)],next=pts[Math.ceil((pts.length-1)/2)];
  const center={x:(middle[0]+next[0])/2,y:(middle[1]+next[1])/2,w:Math.max(100,Math.min(400,(c.label||'').length*7)),h:Math.max(20,Math.ceil((c.label||'').length/45)*18)};
  const label=c.label?svgLabel({...c,style:{...c.style,fillColor:'none',verticalAlign:'middle',fontSize:c.style.fontSize||'12',fontColor:c.style.fontColor||stroke}}, {x:center.x-center.w/2,y:center.y-center.h/2,w:center.w,h:center.h}):'';
  return `<path d="${path}" fill="none" stroke="${esc(stroke)}" stroke-width="${sw}"${dash}${end}/>${label}`;
 }
 const all=vertices.map(c=>({...world(c)}));
 let left=Math.min(0,...all.map(c=>c.x)),top=Math.min(0,...all.map(c=>c.y));
 let right=Math.max(500,drawioNum(model.getAttribute('pageWidth')),drawioNum(model.getAttribute('atlasCanvasWidth')),...all.map(c=>c.x+c.w));
 let bottom=Math.max(320,drawioNum(model.getAttribute('pageHeight')),drawioNum(model.getAttribute('atlasCanvasHeight')),...all.map(c=>c.y+c.h));
 const margin=40;if(left<0)left-=margin;if(top<0)top-=margin;right+=margin;bottom+=margin;
 const width=Math.max(1,right-left),height=Math.max(1,bottom-top),bg=model.getAttribute('background')||'#FFFFFF';
 // Large backgrounds first, connections second, glyphs/text last. No element coordinates are moved.
 const backgrounds=vertices.filter(c=>c.w*c.h>40000&&/^(background|zone|box|group|line)[-_]/i.test(c.id));
 const backIds=new Set(backgrounds.map(c=>c.id));
 const front=vertices.filter(c=>!backIds.has(c.id));
 const body=backgrounds.map(shape).join('')+edges.map(edge).join('')+front.map(shape).join('');
 return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="${left} ${top} ${width} ${height}"><defs><marker id="ab-native-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0 0 L7 3.5 L0 7 Z" fill="#447B9B"/></marker></defs><rect x="${left}" y="${top}" width="${width}" height="${height}" fill="${esc(bg)}"/>${body}</svg>`;
}

/* v2.2: one renderer for Draw.io read-only preview and inline editor.
 * The immutable page XML is parsed into the exact same Atlas graph as the editor.
 * Opening, page switching and thumbnail generation never serialize/store the source.
 * The original mxCell styles, IDs and page structure remain available for round-trips.
 * Custom diagrams.net stencil families are not a complete mxGraph implementation. */
const AB_ATLAS_SVG_STYLES=`
 .node-frame{fill:transparent!important;stroke:none!important;opacity:0!important}
 .node-icon-box{stroke-width:.7}
 .node-label,.node-subtitle{paint-order:stroke;stroke:#0a1626;stroke-width:3.3px;stroke-linejoin:round}
 .atlas-device-caption{pointer-events:none;user-select:none}
 .atlas-label-leader,.atlas-cable-caption-pointer{pointer-events:none}
 .edge-label-bg{fill:#142941;stroke:#477a94;stroke-width:1.2;opacity:.98}
 .edge-label-text{fill:#f0f8fd;font:700 12px ui-monospace,Consolas,monospace;paint-order:stroke;stroke:#0a1626;stroke-width:2px}
 .edge-hit{stroke:transparent;stroke-width:0;pointer-events:none}
`;
let abAutoSpacing=true; // Device/icon/caption spacing is always automatic in Draw.io preview.
const abAutoReadable=true; // Automatic preview readability, no mode toggle.
const ATLAS_READABLE_MIN_ZOOM=.92; // 12px text => about 11 CSS px; 32px icon => about 29 CSS px.
function abUpdateAutoReadableUI(){const btn=document.getElementById('atlasBuilderPreviewAutoReadable');if(!btn)return;btn.textContent=abAutoReadable?'Адаптивно: ВКЛ':'Адаптивно: ВЫКЛ';btn.setAttribute('aria-pressed',String(abAutoReadable));btn.classList.toggle('active',abAutoReadable);}

let atlasDrawioRenderingCaution='';
function abDrawioUnifiedSvg(pageXml,pageName='Страница Draw.io'){
 const report=[];
 const sourceGraph=parseDrawioPage(pageXml,pageName,report,{preserveGeometry:true}).graph;
 const stats=sourceGraph.atlasSourceStats||{};
 atlasDrawioRenderingCaution=sourceGraph.atlasSourceFidelityMode
  ?((stats.missingEdges||stats.genericShapes||stats.replacedImages)
    ?`ВНИМАНИЕ: упрощённый импорт Draw.io — не показано связей: ${stats.missingEdges||0}, заменено нестандартных фигур: ${stats.genericShapes||0}, изображений: ${stats.replacedImages||0}`
    :'Схема Draw.io: исходные координаты сохранены; нестандартное оформление может отличаться')
  :'';
 const graph=sourceGraph.atlasSourceFidelityMode?clone(sourceGraph):atlasElasticLayoutGraph(sourceGraph);
 // The source geometry wins for foreign diagrams.net files. Any styling that
 // cannot be reproduced with Atlas icons remains an explicit approximation.
 // innerSVG is the *same drawing function* used by the live editor.
 // Do not use the separate native SVG approximation here.
 const previousNode=selectedNode,previousEdge=selectedEdge;
 let body;
 try{selectedNode=null;selectedEdge=null;body=innerSVG(graph,false);}
 finally{selectedNode=previousNode;selectedEdge=previousEdge;}
 const width=Math.max(300,Math.ceil(graph.width||1600)),height=Math.max(300,Math.ceil(graph.height||1330));
 // The page dimensions are metadata only: the viewer has no visible document border.
 // Render the actual equipment and labels as unbounded world coordinates.  The
 // screen-wide background belongs to the camera viewport, not to the page.
 return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}"><style>${AB_ATLAS_SVG_STYLES}</style><g id="atlas-unbounded-content">${body}</g></svg>`;
}
let abDrawioPages=null,abDrawioPageIndex=0;
let abView={zoom:1,x:0,y:0,w:1200,h:800,bounds:{x:0,y:0,w:1200,h:800},mode:'image',fit:true,pan:null};
/* Full-size SVG content is drawn into a small camera viewport, not rasterized as a huge image. */
const AB_VECTOR_PREVIEW_CSS='.ab-preview-vector{position:absolute;inset:0;width:100%;height:100%;display:block;overflow:hidden;user-select:none;touch-action:none;pointer-events:auto}.ab-preview-stage[hidden]{display:none!important}';
const abVectorStyle=document.createElement('style');abVectorStyle.textContent=AB_VECTOR_PREVIEW_CSS;document.head.append(abVectorStyle);
function atlasSpaceControlUpdate(){const b=el('atlasBuilderPreviewSpace');if(!b)return;b.textContent=abAutoSpacing?'↔ +20% ВКЛ':'↔ +20% ВЫКЛ';b.setAttribute('aria-pressed',String(abAutoSpacing));b.classList.toggle('active',abAutoSpacing);}
function abPreviewViewport(){return abEl('atlasBuilderPreviewViewport');}
// Camera units use the actually rendered SVG dimensions (including fractional
// CSS pixels).  Never independently stretch X and Y when fitting a wide diagram.
function abVectorCameraSize(){
 const box=abPreviewViewport();
 const svg=abEl('atlasBuilderPreviewVector');
 const rect=svg?.getBoundingClientRect();
 return {width:Math.max(1,rect?.width||box.clientWidth||1),height:Math.max(1,rect?.height||box.clientHeight||1)};
}
function abRenderPreviewTransform(){
 const box=abPreviewViewport(),stage=abEl('atlasBuilderPreviewStage');if(!stage||!box)return;
 const z=Math.max(0.00001,abView.zoom);
 if(abView.mode==='vector'){
  // The SVG is always rendered as actual vector paths at the *viewport* size.
  // A single 9000px-wide transformed IMG can exceed GPU raster tile limits
  // and lose sharpness or be clipped after zooming on Windows Chromium.
  const vector=abEl('atlasBuilderPreviewVector');
  if(vector){
   const size=abVectorCameraSize();
   vector.setAttribute('preserveAspectRatio','xMidYMid meet');
   vector.setAttribute('viewBox',`${-abView.x/z} ${-abView.y/z} ${size.width/z} ${size.height/z}`);
  }
 }else{
  stage.style.width=abView.w+'px';stage.style.height=abView.h+'px';
  stage.style.transform='translate('+abView.x+'px,'+abView.y+'px) scale('+z+')';
 }
 const percent=z*100;
 abEl('atlasBuilderPreviewZoomLabel').textContent=(percent<10?percent.toFixed(1):Math.round(percent))+'%';
}
function abPreviewFit(){
 const box=abPreviewViewport();if(!box?.clientWidth||!box.clientHeight)return;
 // One *uniform* scale factor preserves the native aspect ratio.  Fit uses
 // actual element bounds rather than the original finite Draw.io page.
 const size=abView.mode==='vector'?abVectorCameraSize():{width:box.clientWidth,height:box.clientHeight};
 const b=abView.bounds||{x:0,y:0,w:abView.w,h:abView.h};
 const w=Math.max(1,b.w),h=Math.max(1,b.h);
 const z=Math.min(2,Math.max(1,size.width-48)/w,Math.max(1,size.height-48)/h);
 abView.zoom=Math.max(.0001,z);
 abView.x=size.width/2-(b.x+w/2)*abView.zoom;
 abView.y=size.height/2-(b.y+h/2)*abView.zoom;
 abView.fit=true;abRenderPreviewTransform();
}
function abPreviewAdaptiveFit(){
 abPreviewFit();
 const fitZoom=abView.zoom;
 if(abAutoReadable&&abView.mode==='vector'&&fitZoom<ATLAS_READABLE_MIN_ZOOM){
  abPreviewSetZoom(ATLAS_READABLE_MIN_ZOOM); // Center stays pinned; no stretching or source edit.
  abView.adaptiveActive=true;
  const tip=abEl('atlasBuilderPreviewTip');if(tip)tip.textContent='Автомасштаб: значки и подписи читаемые · двигайте мышью · «Вместить» — обзор всего ЦОД'+(atlasDrawioRenderingCaution?' · '+atlasDrawioRenderingCaution:'');
 }else{
  abView.adaptiveActive=false;
  const tip=abEl('atlasBuilderPreviewTip');if(tip)tip.textContent='Колесо — масштаб · перетаскивание — перемещение'+(atlasDrawioRenderingCaution?' · '+atlasDrawioRenderingCaution:'');
 }
 abUpdateAutoReadableUI();
}
function abPreviewSetZoom(next,point){
 const box=abPreviewViewport();if(!box)return;
 const old=abView.zoom;const zoom=Math.max(.0001,Math.min(12,next));
 const cx=point?.x??box.clientWidth/2,cy=point?.y??box.clientHeight/2;
 abView.x=cx-(cx-abView.x)*zoom/old;abView.y=cy-(cy-abView.y)*zoom/old;
 abView.zoom=zoom;abView.fit=false;abRenderPreviewTransform();
}
async function abPreviewFullscreen(){
 const modal=abEl('atlasBuilderPreview');if(modal.hidden)return;
 if(document.fullscreenElement===modal){await document.exitFullscreen();return;}
 if(modal.classList.contains('is-fullscreen')){modal.classList.remove('is-fullscreen');abUpdateFullscreenUI();return;}
 try{if(modal.requestFullscreen)await modal.requestFullscreen();else throw Error('fullscreen unavailable');}
 catch(_){modal.classList.add('is-fullscreen');abUpdateFullscreenUI();}
}
function abUpdateFullscreenUI(){const modal=abEl('atlasBuilderPreview');const active=document.fullscreenElement===modal||modal.classList.contains('is-fullscreen');const btn=abEl('atlasBuilderPreviewFullscreen');if(btn){btn.textContent=active?'⤢ Обычный вид':'⛶ Во весь экран';btn.setAttribute('aria-pressed',String(active));}
 requestAnimationFrame(()=>{if(!modal.hidden){if(abView.fit)abPreviewFit();else abRenderPreviewTransform();}});
}
async function abClosePreview(){
 if(abInlineActive&&!(await abInlineLeave(false)))return false;
 abCloseTextEditor();atlasDismissMenu();const modal=abEl('atlasBuilderPreview');modal.hidden=true;modal.classList.remove('is-fullscreen');
 if(document.fullscreenElement===modal)document.exitFullscreen().catch(()=>{});
 const img=abEl('atlasBuilderPreviewImage'),frame=abEl('atlasBuilderPreviewFrame');
 img.hidden=true;img.removeAttribute('src');frame.hidden=true;frame.removeAttribute('src');
 abEl('atlasBuilderPreviewVector')?.remove();
 if(abPreviewUrl)URL.revokeObjectURL(abPreviewUrl);abPreviewUrl=null;abPreviewEntry=null;abDrawioPages=null;abDrawioPageIndex=0;abEl('atlasBuilderPreviewPage').hidden=true;
 abView.pan=null;abUpdateFullscreenUI();
 return true;
}
function abPreviewPresentVector(svgText){
 // Draw.io: do not convert the full diagram into a giant IMG texture.
 const parsed=new DOMParser().parseFromString(svgText,'image/svg+xml');
 if(parsed.querySelector('parsererror')||parsed.documentElement.localName!=='svg')throw Error('Некорректный SVG схемы');
 // Only our own escaped/validated renderer output is accepted for inline SVG.
 if(parsed.querySelector('script,foreignObject,iframe,object,embed,animate,animateTransform,animateMotion,set'))throw Error('Недопустимый SVG');
 for(const el of parsed.querySelectorAll('*'))for(const a of [...el.attributes]){
  if(/^on/i.test(a.name))throw Error('Недопустимый атрибут SVG');
  if(/(?:^|:)href$/i.test(a.name)&&!(a.value.startsWith('#')||/^data:image\/(?:png|jpeg|gif|webp|svg\+xml);base64,[a-z0-9+/=]+$/i.test(a.value)))throw Error('Внешний ресурс SVG');
 }
 const viewport=abPreviewViewport();
 atlasSpaceControlUpdate();
 abEl('atlasBuilderPreviewVector')?.remove();
 const svg=document.importNode(parsed.documentElement,true);
 svg.id='atlasBuilderPreviewVector';svg.classList.add('ab-preview-vector');
 const vb=(svg.getAttribute('viewBox')||'').split(/[\s,]+/).map(Number);
 if(vb.length!==4||vb.some(x=>!Number.isFinite(x))||vb[2]<=0||vb[3]<=0)throw Error('Размер SVG не определён');
 // Preserve the original content coordinates; navigation only changes viewBox.
 svg.removeAttribute('width');svg.removeAttribute('height');
 svg.setAttribute('preserveAspectRatio','xMidYMid meet');
 abEl('atlasBuilderPreviewImage').hidden=true;abEl('atlasBuilderPreviewFrame').hidden=true;
 abEl('atlasBuilderPreviewStage').hidden=true;
 viewport.append(svg);
 if(abPreviewUrl){URL.revokeObjectURL(abPreviewUrl);abPreviewUrl=null;}
 // Measure the rendered geometry, including captions/edges outside the old
 // mxGraphModel dimensions.  This does not change the source file at all.
 let bounds={x:vb[0],y:vb[1],w:vb[2],h:vb[3]};
 try{
  const geometry=svg.querySelector('#atlas-unbounded-content');
  const raw=geometry?.getBBox();
  if(raw&&[raw.x,raw.y,raw.width,raw.height].every(Number.isFinite)&&raw.width>0&&raw.height>0){
   const pad=48;
   bounds={x:raw.x-pad,y:raw.y-pad,w:raw.width+pad*2,h:raw.height+pad*2};
  }
 }catch(_){/* Unusual SVG glyphs: fallback to original metadata bounds. */}
 abView.mode='vector';abView.w=vb[2];abView.h=vb[3];abView.bounds=bounds;
 abEl('atlasBuilderPreviewTip').hidden=false;
 requestAnimationFrame(abPreviewAdaptiveFit);
}
function abPreviewPresent(blob,asImage){
 abEl('atlasBuilderPreviewVector')?.remove();
 abEl('atlasBuilderPreviewStage').hidden=false;
 const img=abEl('atlasBuilderPreviewImage'),frame=abEl('atlasBuilderPreviewFrame');
 img.hidden=!asImage;frame.hidden=asImage;
 abView.mode=asImage?'image':'frame';
 abEl('atlasBuilderPreviewTip').hidden=!asImage;
 abPreviewUrl=URL.createObjectURL(blob);
 if(asImage){img.onload=()=>{if(!img.hidden){abView.w=Math.max(1,img.naturalWidth||1200);abView.h=Math.max(1,img.naturalHeight||800);abView.bounds={x:0,y:0,w:abView.w,h:abView.h};abPreviewFit();}};img.src=abPreviewUrl;}
 else{abView.w=1100;abView.h=1550;abView.bounds={x:0,y:0,w:abView.w,h:abView.h};frame.src=abPreviewUrl;requestAnimationFrame(abPreviewFit);}
}
async function abFilePreview(entry){
 if(directDrawioEdit?.entry.id===entry.id)await directDrawioCommit().catch(()=>{});
 if(!(await abClosePreview()))return;abPreviewEntry=entry;
 abEl('atlasBuilderPreview').hidden=false;
 const status=abEl('atlasBuilderPreviewName');status.textContent=entry.name;abEl('atlasBuilderPreviewEditToggle').hidden=true;
 try{
  const blob=await catalogGetBlob(entry.blobId);if(!blob)throw Error('Файл не найден в локальном хранилище');
  let data=blob,asImage=false;const ext=await abResolveFileFormat(entry,blob);
  if(ext==='cdr'){
   let response;try{response=await fetch('/api/cdr/convert',{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:blob});}
   catch(_){throw Error('Для CDR нужен локальный сервер с LibreOffice');}
   let json;try{json=await response.json();}catch(_){throw Error('Не удалось обработать ответ конвертера CDR');}
   if(!response.ok)throw Error(json.error||'Конвертация CDR недоступна');
   const doc=new DOMParser().parseFromString(json.svg,'image/svg+xml');sanitizeSvg(doc);
   data=new Blob([new XMLSerializer().serializeToString(doc)],{type:'image/svg+xml'});asImage=true;
  }else if(ext==='svg'){
   const doc=new DOMParser().parseFromString(await blob.text(),'image/svg+xml');sanitizeSvg(doc);
   data=new Blob([new XMLSerializer().serializeToString(doc)],{type:'image/svg+xml'});asImage=true;
  }else if(['drawio','xml'].includes(ext)){
   const contents=await blob.text();
   try{const pages=await decodeDrawioPages(contents);if(!pages.length)throw Error('Нет страниц');
    abDrawioPages=pages;abDrawioPageIndex=0;
    const picker=abEl('atlasBuilderPreviewPage');picker.replaceChildren();
    for(let i=0;i<pages.length;i++){const opt=document.createElement('option');opt.value=String(i);opt.textContent=(i+1)+'. '+pages[i].name;picker.append(opt);}
    picker.hidden=pages.length<=1;
    data=abDrawioUnifiedSvg(pages[0].xml,pages[0].name);asImage='vector';
   }catch(err){data=abTextDocument(entry.name,contents);}
  }else if(['txt','md','json','csv','log','ini','yaml','yml','conf','cfg','py','sh','bat','js','css','html'].includes(ext)){
   data=abTextDocument(entry.name,await blob.text());
  }else if(ext==='pdf')data=new Blob([blob],{type:'application/pdf'});
  else if(['png','jpg','jpeg','webp','gif','bmp'].includes(ext)){data=new Blob([blob],{type:({jpg:'image/jpeg',jpeg:'image/jpeg',bmp:'image/bmp',svg:'image/svg+xml'})[ext]||'image/'+ext});asImage=true;}
  else data=abTextDocument(entry.name,'Не удалось распознать формат этого файла. Можно заменить файл или скачать оригинал через меню «⋯ Правка».');
  if(abPreviewEntry!==entry)return;
  abEl('atlasBuilderPreviewEditToggle').hidden=!['drawio','xml'].includes(ext);
 el('atlasBuilderPreviewSpace').hidden=(asImage!=='vector');
  if(asImage==='vector')abPreviewPresentVector(data);
  else abPreviewPresent(data,asImage);
 }catch(e){if(abPreviewEntry===entry){abPreviewPresent(abTextDocument(entry.name,'Просмотр недоступен: '+e.message+'\nОригинал можно скачать кнопкой «↓ Скачать».'),false);}}
}
// All file actions are available from the open viewer, not browser-native dialogs.
async function abPreviewLeaveFullscreen(){
 const modal=abEl('atlasBuilderPreview');
 if(document.fullscreenElement===modal)await document.exitFullscreen().catch(()=>{});
 if(modal.classList.contains('is-fullscreen')){modal.classList.remove('is-fullscreen');abUpdateFullscreenUI();}
}
async function abPreviewRename(){
 if(!abPreviewEntry)return;
 await abPreviewLeaveFullscreen();
 await abRenameCatalog(abPreviewEntry);
}
async function abPreviewActions(){
 const entry=abPreviewEntry;if(!entry)return;
 await abPreviewLeaveFullscreen();
 const blob=await catalogGetBlob(entry.blobId);
 if(!blob)return notice('Не найден исходный файл',true);
 const ext=await abResolveFileFormat(entry,blob);
 const isText=AB_TEXT_FORMATS.has(ext) || (ext==='xml' && !/drawio/i.test(String(entry.mime)));
 const items=[
  {label:'✎ Переименовать',action:abPreviewRename},
  ...(isText?[{label:'✎ Редактировать содержимое',action:()=>abEditTextFile(entry)}]:[]),
  ...(['drawio','xml'].includes(ext)?[{label:'◇ Редактировать схему',action:()=>abEditDrawioOriginal(entry)}]:[]),
  {label:'↑ Заменить исходный файл',action:()=>abEl('atlasBuilderReplaceFile').click()},
  {label:'⧉ Дублировать файл',action:()=>abDuplicateFile(entry)},
  {label:'↗ Переместить в другую кнопку',action:()=>abMoveCatalog(entry)},
  {label:'↓ Скачать оригинал',action:()=>catalogDownload(entry)},
  {separator:true},
  {label:'× Удалить файл',danger:true,action:async()=>{await abDeleteCatalog(entry);if(!catalogFind(entry.id))abClosePreview();}}
 ];
 atlasPopup(abEl('atlasBuilderPreviewMore'),items);
}
async function abPreviewReplace(e){
 const entry=abPreviewEntry,file=e.target.files?.[0];e.target.value='';if(!entry||!file)return;
 if(file.size>CATALOG_FILE_LIMIT)return notice('Файл больше 50 МБ',true);
 await abPreviewLeaveFullscreen();
 if(!await atlasConfirm('Заменить содержимое файла «'+entry.name+'» на «'+file.name+'»? Название плитки сохранится.'))return;
 const before=await catalogGetBlob(entry.blobId);
 if(!before)return notice('Не найден оригинал',true);
 const old={size:entry.size,mime:entry.mime,originalName:entry.originalName,originalExt:entry.originalExt};
 try{
  await catalogPutBlob(entry.blobId,file);
  entry.size=file.size;entry.mime=file.type||'application/octet-stream';entry.originalName=file.name;entry.originalExt=abFileNameExtension(file.name);
  if(!catalogStore())throw Error('Не удалось сохранить метаданные');
  abRender();notice('Файл заменён');await abFilePreview(entry);
 }catch(err){await catalogPutBlob(entry.blobId,before).catch(()=>{});Object.assign(entry,old);catalogStore();notice('Не удалось заменить: '+err.message,true);}
}
async function abDuplicateFile(entry){
 const found=catalogFind(entry.id),parent=found?.parent;if(!parent)return;
 if(catalogWalk().size>=CATALOG_MAX_ITEMS)return notice('Достигнут лимит элементов',true);
 const blob=await catalogGetBlob(entry.blobId);if(!blob)return notice('Нет исходного файла',true);
 const id=uniq(),copy={...entry,id,blobId:id,name:'Копия — '+entry.name,addedAt:new Date().toISOString()};
 try{await catalogPutBlob(id,blob);parent.children.push(copy);if(!catalogStore())throw Error('Ошибка записи каталога');abRender();notice('Копия создана');}
 catch(err){parent.children=parent.children.filter(x=>x.id!==id);await catalogDeleteBlobs([id]).catch(()=>{});notice('Не удалось скопировать: '+err.message,true);}
}
// v1.7: reuse the full diagram engine inside the *same* preview modal.
let abInlineActive=false,abInlinePreviousSelection=null,abInlineRelocated=false;
function abInlineMount(){
 if(abInlineRelocated)return;
 const middle=document.querySelector('.app .middle');
 const palette=el('devicePalette'),properties=el('atlasInspectorDrawer');
 if(!middle||!palette||!properties)throw Error('Нет инструментов редактора');
 el('atlasInlineCanvas').append(middle);
 if(el('atlasPaletteControls'))el('atlasInlinePalette').append(el('atlasPaletteControls'));
 el('atlasInlinePalette').append(palette);
 el('atlasInlineProps').replaceWith(properties);
 abInlineRelocated=true;
}
function abInlineShowUI(active){
 const modal=abEl('atlasBuilderPreview');
 modal.classList.toggle('ab-is-editing',active);
 el('atlasInlineEditor').hidden=!active;
 abPreviewViewport().hidden=active;
 const btn=el('atlasBuilderPreviewEditToggle');
 btn.hidden=false;btn.classList.toggle('is-editing',active);
 btn.textContent=active?'✓ Завершить правку':'✎ Редактировать';
 for(const id of ['atlasBuilderPreviewZoomOut','atlasBuilderPreviewZoomIn','atlasBuilderPreviewFit','atlasBuilderPreviewReadable','atlasBuilderPreviewSpace'])el(id).hidden=active;
 el('atlasBuilderPreviewZoomLabel').hidden=active;
 el('atlasBuilderPreviewTip').hidden=active||!['image','vector'].includes(abView.mode);
 el('atlasBuilderPreviewMore').hidden=active;
 el('atlasBuilderPreviewPage').disabled=active;
 el('atlasBuilderPreviewRename').hidden=active;
}
async function abInlineEnter(entry){
 if(abInlineActive)return;
 const blob=await catalogGetBlob(entry.blobId);if(!blob)throw Error('Оригинал не найден');
 if(!['drawio','xml'].includes(await abResolveFileFormat(entry,blob)))throw Error('Графическое редактирование доступно для Draw.io/XML');
 const source=await blob.text(),pages=await decodeDrawioPages(source);
 if(!pages.length)throw Error('В файле нет страницы Draw.io');
 if(directDrawioEdit){await directDrawioCommit();directDrawioEdit=null;}
 const chosenIndex=Math.max(0,Math.min(pages.length-1,abDrawioPageIndex));
 const graph=parseDrawioPage(pages[chosenIndex].xml,pages[chosenIndex].name,[],{preserveGeometry:true}).graph;
 abInlinePreviousSelection=selected;
 directDrawioEdit={entry,source,pageXml:pages[chosenIndex].xml,pageIndex:chosenIndex,baseline:clone(graph),item:{id:'direct-file-'+entry.blobId,type:'diagram',name:entry.name,graph},snapshots:[JSON.stringify(graph)],historyIndex:0,version:0,persisted:0,
 manualNodes:new Set(),manualZones:new Set(),manualCanvasSize:false,layoutBaseline:null,layoutZones:null};
 selected=directDrawioEdit.item.id;selectedNode=null;selectedEdge=null;selectedZone=null;linkMode=false;linkFrom=null;panMode=false;
 abInlineMount();abInlineActive=true;abInlineShowUI(true);
 render();
 // Capture the visual-only automatic layout. Its coordinates must NOT leak
 // into original Draw.io geometry when the user only edits text or styles.
 directDrawioEdit.layoutBaseline=Object.fromEntries(directDrawioEdit.item.graph.nodes.filter(n=>n.sourceDrawioId).map(n=>[n.sourceDrawioId,{x:n.x,y:n.y}]));
 directDrawioEdit.layoutZones=clone(directDrawioEdit.item.graph.zones||[]);
 requestAnimationFrame(()=>{fitWholeScheme();if(abAutoReadable&&zoom<ATLAS_READABLE_MIN_ZOOM)setZoom(ATLAS_READABLE_MIN_ZOOM);el('atlasInlineSaveState').textContent='Редактируется исходный файл · без копии';});
}
async function abInlineLeave(showPreview=true){
 if(!abInlineActive)return true;
 try{await directDrawioCommit();await directDrawioQueue;}
 catch(err){el('atlasInlineSaveState').textContent='Ошибка сохранения: '+err.message;notice('Не удалось сохранить: '+err.message,true);return false;}
 const entry=directDrawioEdit.entry;
 abInlineActive=false;directDrawioEdit=null;
 selected=abInlinePreviousSelection||root.id;
 abInlineShowUI(false);
 if(showPreview){
  const blob=await catalogGetBlob(entry.blobId);
  if(blob){const pages=await decodeDrawioPages(await blob.text());abDrawioPages=pages;
   if(pages.length){abDrawioPageIndex=Math.min(abDrawioPageIndex,pages.length-1);
    if(abPreviewUrl){URL.revokeObjectURL(abPreviewUrl);abPreviewUrl=null;}
    abPreviewPresentVector(abDrawioUnifiedSvg(pages[abDrawioPageIndex].xml,pages[abDrawioPageIndex].name));
   }
  }
 }
 if(abActive())abRender();return true;
}
async function abInlineEditToggle(){
 const entry=abPreviewEntry;if(!entry)return;
 if(abInlineActive){const ok=await abInlineLeave(true);if(ok)notice('Схема сохранена в исходный Draw.io');return;}
 try{await abInlineEnter(entry);}catch(e){notice('Редактирование недоступно: '+e.message,true);}
}
async function abEditDrawioOriginal(entry){
 if(abInlineActive&&directDrawioEdit?.entry.id===entry.id)return;
 if(abInlineActive&&!(await abInlineLeave(false)))return;
 if(abEl('atlasBuilderPreview').hidden||abPreviewEntry?.id!==entry.id){await abFilePreview(entry);}
 if(abPreviewEntry?.id!==entry.id)return;
 try{await abInlineEnter(entry);}catch(err){notice('Редактирование: '+err.message,true);}
}
function abInlineUndo(redo){
 if(!abInlineActive)return;
 directDrawioUndoRedo(redo);
 el('atlasInlineSaveState').textContent='Изменения сохраняются в исходный файл';
}
async function abInlineSave(){
 if(!abInlineActive)return;
 try{await directDrawioCommit();await directDrawioQueue;el('atlasInlineSaveState').textContent='Сохранено в исходный файл';notice('Схема сохранена');}
 catch(e){el('atlasInlineSaveState').textContent='Ошибка: '+e.message;}
}
function directDrawioUndoRedo(redo=false){const d=directDrawioEdit;if(!d||selected!==d.item.id)return false;
  const target=d.historyIndex+(redo?1:-1);if(target<0||target>=d.snapshots.length)return false;
  d.historyIndex=target;d.item.graph=JSON.parse(d.snapshots[target]);selectedNode=null;selectedEdge=null;
  directDrawioScheduleSave();render();atlasUpdateUndoUI();return true;
}
function directDrawioScheduleSave(){
 const current=directDrawioEdit;if(!current)return;
 current.version++;
 clearTimeout(directDrawioTimer);
 directDrawioTimer=setTimeout(()=>directDrawioCommit(),550);
}
function directDrawioCommit(){
 const current=directDrawioEdit;if(!current)return directDrawioQueue;
 clearTimeout(directDrawioTimer);directDrawioTimer=null;
 if(current.version<=current.persisted)return directDrawioQueue;
 const version=current.version;
 const next=clone(current.item.graph);
 next.atlasEditorLayoutBaseline=current.layoutBaseline;
 next.atlasEditorZonesBaseline=current.layoutZones;
 next.atlasEditorMovedNodes=Array.from(current.manualNodes||[]);
 next.atlasEditorMovedZones=Array.from(current.manualZones||[]);
 next.atlasEditorCanvasChanged=!!current.manualCanvasSize;
 directDrawioQueue=directDrawioQueue.catch(()=>{}).then(async()=>{
  const xml=directDrawioSerialize(current.source,current.baseline,next,current.pageXml,current.pageIndex);
  const blob=new Blob([xml],{type:'application/xml;charset=utf-8'});
  if(blob.size>CATALOG_FILE_LIMIT)throw Error('Схема превышает лимит хранилища 50 МБ');
  await catalogPutBlob(current.entry.blobId,blob);
  current.entry.size=blob.size;current.entry.mime='application/xml';
  if(!catalogStore())throw Error('Не удалось сохранить данные каталога');
  current.persisted=version;
 }).catch(err=>{notice('Ошибка сохранения схемы: '+err.message,true);throw err;});
 return directDrawioQueue;
}
function directDrawioSerialize(source,original,current,pageXml,pageIndex=0){
 const doc=drawioXML(source),outer=doc.documentElement;
 const diagram=outer.localName==='mxfile'?[...outer.children].filter(x=>x.localName==='diagram')[pageIndex]:null;
 let existing=outer.localName==='mxGraphModel'?outer:diagram?.querySelector('mxGraphModel');
 if(!existing&&diagram&&pageXml)existing=doc.importNode(drawioXML(pageXml).documentElement,true);
 if(!existing)throw Error('Отсутствует mxGraphModel');
 // Only update Draw.io page geometry when the user explicitly changed the canvas.
 // Keep the original markup untouched for unrelated device edits.
 if((!current.atlasEditorLayoutBaseline||current.atlasEditorCanvasChanged)&&(Number(current.width)!==Number(original.width)||Number(current.height)!==Number(original.height))){
  existing.setAttribute('page','1');
  existing.setAttribute('pageWidth',String(Math.round(current.width)));
  existing.setAttribute('pageHeight',String(Math.round(current.height)));
  existing.setAttribute('atlasCanvasWidth',String(Math.round(current.width)));
  existing.setAttribute('atlasCanvasHeight',String(Math.round(current.height)));
 }
 const rootModel=existing.querySelector('root');if(!rootModel)throw Error('Нет корневого слоя');
 const serializer=new XMLSerializer();
 const all=new Map();for(const cell of rootModel.querySelectorAll('mxCell')){
  const wrap=cell.parentElement;const holder=/^(object|UserObject)$/i.test(wrap?.localName||'')?wrap:cell;
  const id=holder.getAttribute('id')||cell.getAttribute('id');if(id)all.set(id,{cell,holder});
 }
 // Match source group cells by their stable mxCell identifiers; do not flatten/nuke groups.
 const groupDelta=new Map();
 const originalGroupIds=Array.isArray(original.atlasGroupIds)?original.atlasGroupIds:[];
 for(let i=0;i<originalGroupIds.length;i++){
  const id=originalGroupIds[i],cell=all.get(id)?.cell;
  const before=original.zones?.[i],after=current.zones?.[i];
  if(!cell||!before||!after)continue;
  if(String(after[0])!==String(before[0])){
   const item=all.get(id),target=item.holder!==item.cell?item.holder:item.cell;
   const field=target!==item.cell?(['label','value','name'].find(a=>target.hasAttribute(a))||'label'):'value';
   target.setAttribute(field,String(after[0]));
  }
  const layoutBefore=current.atlasEditorZonesBaseline?.[i]||before;
  const moved=!current.atlasEditorLayoutBaseline||current.atlasEditorMovedZones?.includes(i);
  groupDelta.set(id,{dx:moved?Number(after[1])-Number(layoutBefore[1]):0,dy:moved?Number(after[2])-Number(layoutBefore[2]):0,dw:moved?Number(after[3])-Number(layoutBefore[3]):0,dh:moved?Number(after[4])-Number(layoutBefore[4]):0});
 }
 // Parent group deltas must be removed from a child cell's local movement.
 // Nested-group parent world displacement is measured, never applied twice.
 for(const [id,delta] of groupDelta){const cell=all.get(id)?.cell,geo=cell?.querySelector('mxGeometry');if(!geo)continue;
  const parentShift=groupDelta.get(cell.getAttribute('parent'))||{dx:0,dy:0};
  const moveX=delta.dx,moveY=delta.dy; // Preserve local child geometry when a group is moved.
  if(moveX)geo.setAttribute('x',String(Number(geo.getAttribute('x')||0)+moveX));
  if(moveY)geo.setAttribute('y',String(Number(geo.getAttribute('y')||0)+moveY));
  if(delta.dw)geo.setAttribute('width',String(Number(geo.getAttribute('width')||0)+delta.dw));
  if(delta.dh)geo.setAttribute('height',String(Number(geo.getAttribute('height')||0)+delta.dh));
 }
 if(Number(current.atlasExpandedSpacing)===20&&Number(original.atlasExpandedSpacing)!==20)existing.setAttribute('atlasExpandedSpacing','20');
 if(Number(current.atlasAntiStickCm)===2&&Number(original.atlasAntiStickCm)!==2)existing.setAttribute('atlasAntiStickCm','2');
 const prevNodes=new Map(original.nodes.filter(n=>n.sourceDrawioId).map(n=>[n.sourceDrawioId,n]));
 const prevEdges=new Map(original.edges.filter(e=>e.sourceDrawioId).map(e=>[e.sourceDrawioId,e]));
 const liveNodes=new Map(current.nodes.filter(n=>n.sourceDrawioId).map(n=>[n.sourceDrawioId,n]));
 const liveEdges=new Map(current.edges.filter(e=>e.sourceDrawioId).map(e=>[e.sourceDrawioId,e]));
 // Remove only previously exposed shapes. Nested groups and unrelated graphical elements remain intact.
 for(const [id] of prevEdges)if(!liveEdges.has(id))all.get(id)?.holder.remove();
 for(const [id] of prevNodes)if(!liveNodes.has(id))all.get(id)?.holder.remove();
 function rename(item,value){const {cell,holder}=item;const target=holder!==cell?holder:cell;
  if(holder!==cell){const field=['label','value','name'].find(a=>holder.hasAttribute(a))||'label';holder.setAttribute(field,value);}
  else cell.setAttribute('value',value);
 }
 for(const n of current.nodes){
  const prev=prevNodes.get(n.sourceDrawioId),item=all.get(n.sourceDrawioId);
  if(item&&prev){if(n.label!==prev.label)rename(item,n.label);
   const geo=item.cell.querySelector('mxGeometry');if(geo){
    const pd=groupDelta.get(item.cell.getAttribute('parent'))||{dx:0,dy:0};
    const layoutBefore=current.atlasEditorLayoutBaseline?.[n.sourceDrawioId];
    const moved=!current.atlasEditorLayoutBaseline||current.atlasEditorMovedNodes?.includes(n.sourceDrawioId);
    const mx=moved?(Number(n.x)-Number(layoutBefore?.x??prev.x)):0;
    const my=moved?(Number(n.y)-Number(layoutBefore?.y??prev.y)):0;
    if(mx)geo.setAttribute('x',String(Number(geo.getAttribute('x')||0)+mx));
    if(my)geo.setAttribute('y',String(Number(geo.getAttribute('y')||0)+my));}
  }else if(!item){
   const id='atlas-'+uniq().replace(/[^a-zA-Z0-9-]/g,'');n.sourceDrawioId=id;
   const cell=doc.createElement('mxCell');cell.setAttribute('id',id);cell.setAttribute('value',n.label||'');cell.setAttribute('vertex','1');cell.setAttribute('parent','1');
   cell.setAttribute('style',(n.type==='text'?'text;html=0;whiteSpace=wrap;':'rounded=1;whiteSpace=wrap;html=0;')+'fillColor=#103047;strokeColor=#3ed8ee;fontColor=#FFFFFF;');
   const geo=doc.createElement('mxGeometry');geo.setAttribute('x',String(Math.round(n.x||0)));geo.setAttribute('y',String(Math.round(n.y||0)));geo.setAttribute('width',String(n.type==='text'?200:NX));geo.setAttribute('height',String(n.type==='text'?48:NY));geo.setAttribute('as','geometry');cell.append(geo);rootModel.append(cell);
  }
 }
 const nodeCells=new Map();for(const cell of rootModel.querySelectorAll('mxCell')){const w=cell.parentElement;nodeCells.set((/^(object|UserObject)$/i.test(w?.localName||'')?w.getAttribute('id'):cell.getAttribute('id'))||cell.getAttribute('id'),cell);}
 for(const n of current.nodes){const cell=nodeCells.get(n.sourceDrawioId);if(!cell)continue;
  const prev=prevNodes.get(n.sourceDrawioId);
  // Do not touch metadata of unrelated cells when only a heading was edited.
  if(prev&&['type','ip','mac','vlan','note','level'].every(k=>String(n[k]??'')===String(prev[k]??''))&&
     (n.type!=='text'||['textFontSize','textWrapWidth','textFontColor','textFontBold'].every(k=>String(n[k]??'')===String(prev[k]??''))))continue;
  for(const [attr,value] of [['atlasType',n.type],['atlasIp',n.ip],['atlasMac',n.mac],['atlasVlan',n.vlan],['atlasNote',n.note],['atlasLevel',n.level]]){
   if(value!==undefined&&value!==null&&String(value)!=='')cell.setAttribute(attr,String(value));else cell.removeAttribute(attr);
  }
  if(n.type==='text'){
   for(const [key,val] of [['atlasTextSize',atlasTextFont(n)],['atlasTextWrap',atlasTextWrap(n)],['atlasTextColor',atlasTextColor(n)],['atlasTextBold',atlasTextWeight(n)===700?'1':'0']])cell.setAttribute(key,String(val));
   // Native diagrams.net remains editable; update its original typography proportionally.
   if(prev){
    let st=String(cell.getAttribute('style')||'');
    const setStyle=(key,value)=>{const rx=new RegExp('(^|;)'+key+'=[^;]*');st=rx.test(st)?st.replace(rx,(_,prefix)=>prefix+key+'='+value):st.replace(/;?$/, ';')+key+'='+value;};
    const sizeChanged=atlasTextFont(n)!==atlasTextFont(prev);
    const boldChanged=(n.textFontBold!==false)!==(prev.textFontBold!==false);
    const colorChanged=atlasTextColor(n)!==atlasTextColor(prev);
    if(sizeChanged){const oldNative=Number((prev.sourceDrawioStyle||'').match(/(?:^|;)fontSize=(\d+(?:\.\d+)?)/)?.[1])||14;setStyle('fontSize',Math.max(6,Math.round(oldNative*atlasTextFont(n)/atlasTextFont(prev))));}
    if(colorChanged)setStyle('fontColor',atlasTextColor(n));
    if(boldChanged)setStyle('fontStyle',n.textFontBold!==false?'1':'0');
    if(st!==cell.getAttribute('style'))cell.setAttribute('style',st);
    if(atlasTextWrap(n)!==atlasTextWrap(prev)){
     const geo=cell.querySelector('mxGeometry');if(geo){const oldWidth=Number(geo.getAttribute('width'))||340;geo.setAttribute('width',String(Math.max(1,Math.round(oldWidth*atlasTextWrap(n)/atlasTextWrap(prev)))));}
    }
   }
  }
 }
 const ids=new Map(current.nodes.map(n=>[n.id,n.sourceDrawioId]));
 for(const e of current.edges){
  const prev=prevEdges.get(e.sourceDrawioId),item=all.get(e.sourceDrawioId);
  if(item&&prev){if(e.label!==prev.label)rename(item,e.label||'');}
  else if(!item&&ids.has(e.from)&&ids.has(e.to)){
   const id='atlas-edge-'+uniq().replace(/[^a-zA-Z0-9-]/g,'');e.sourceDrawioId=id;
   const cell=doc.createElement('mxCell');cell.setAttribute('id',id);cell.setAttribute('value',e.label||'');cell.setAttribute('edge','1');cell.setAttribute('parent','1');cell.setAttribute('source',ids.get(e.from));cell.setAttribute('target',ids.get(e.to));
   cell.setAttribute('style','endArrow=none;html=0;rounded=0;strokeColor=#45c2e0;');
   const geo=doc.createElement('mxGeometry');geo.setAttribute('relative','1');geo.setAttribute('as','geometry');cell.append(geo);rootModel.append(cell);
  }
 }
 if((Number(current.atlasExpandedSpacing)===20&&Number(original.atlasExpandedSpacing)!==20)||(Number(current.atlasAntiStickCm)===2&&Number(original.atlasAntiStickCm)!==2)){
  for(const e of current.edges){if(!e.sourceDrawioId)continue;const item=all.get(e.sourceDrawioId);const geo=item?.cell.querySelector('mxGeometry');
   if(!geo)continue;
   // Existing manual bends reference old coordinates. Let diagrams.net attach the
   // same connector to its still-existing source/target cells and reroute.
   for(const points of [...geo.querySelectorAll('Array[as="points"],mxPoint[as="sourcePoint"],mxPoint[as="targetPoint"]')])points.remove();
  }
 }
 for(const e of current.edges){const cell=[...rootModel.querySelectorAll('mxCell')].find(c=>c.getAttribute('id')===e.sourceDrawioId);if(!cell)continue;
  for(const [attr,value] of [['atlasKind',e.kind],['atlasLabelT',e.labelT],['atlasLabelOffset',e.labelOffset]]){
   if(value!==undefined&&value!==null)cell.setAttribute(attr,String(value));else cell.removeAttribute(attr);
  }
 }
 if(diagram){ // A stored compressed diagram becomes normal editable XML, no extra file/copy.
  diagram.textContent='';diagram.append(existing);
  return serializer.serializeToString(doc);
 }
 return serializer.serializeToString(doc);
}

let abTextEditEntry=null;
async function abEditTextFile(entry){
 await abPreviewLeaveFullscreen();
 const blob=await catalogGetBlob(entry.blobId);if(!blob)return notice('Файл не найден',true);
 if(blob.size>4_000_000)return notice('Для текстового редактирования ограничение 4 МБ. Файл можно заменить целиком.',true);
 abTextEditEntry=entry;
 abEl('atlasBuilderEditorTitle').textContent='Содержимое — '+entry.name;
 abEl('atlasBuilderEditorText').value=await blob.text();
 abEl('atlasBuilderEditor').hidden=false;
 abEl('atlasBuilderEditorText').focus();
}
function abCloseTextEditor(){abTextEditEntry=null;abEl('atlasBuilderEditor').hidden=true;abEl('atlasBuilderEditorText').value='';}
async function abSaveTextEdit(e){
 e.preventDefault();const entry=abTextEditEntry;if(!entry)return;
 const old=await catalogGetBlob(entry.blobId);if(!old)return notice('Файл не найден',true);
 const text=abEl('atlasBuilderEditorText').value;
 const updated=new Blob([text],{type:entry.mime&&entry.mime!=='application/octet-stream'?entry.mime:'text/plain;charset=utf-8'});
 if(updated.size>CATALOG_FILE_LIMIT)return notice('Текст слишком большой',true);
 try{
  await catalogPutBlob(entry.blobId,updated);
  const oldSize=entry.size,oldMime=entry.mime;
  entry.size=updated.size;entry.mime=updated.type;
  if(!catalogStore()){entry.size=oldSize;entry.mime=oldMime;throw Error('Не удалось сохранить метаданные');}
  abCloseTextEditor();abRender();notice('Содержимое сохранено');await abFilePreview(entry);
 }catch(err){await catalogPutBlob(entry.blobId,old).catch(()=>{});notice('Сохранение не удалось: '+err.message,true);}
}
function abPreviewPointerDown(e){
 if(e.button!==0&&e.button!==1)return;
 if(abView.mode!=='image'&&e.target.closest('iframe'))return;
 const box=abPreviewViewport();abView.pan={id:e.pointerId,x:e.clientX,y:e.clientY,startX:abView.x,startY:abView.y};
 box.classList.add('is-panning');box.setPointerCapture(e.pointerId);e.preventDefault();
}
function abPreviewPointerMove(e){if(!abView.pan||e.pointerId!==abView.pan.id)return;
 abView.x=abView.pan.startX+e.clientX-abView.pan.x;abView.y=abView.pan.startY+e.clientY-abView.pan.y;
 abView.fit=false;abRenderPreviewTransform();
}
function abPreviewPointerEnd(e){if(!abView.pan||e.pointerId!==abView.pan.id)return;abView.pan=null;abPreviewViewport().classList.remove('is-panning');}
function abPreviewWheel(e){if(abEl('atlasBuilderPreview').hidden)return;e.preventDefault();
 const box=abPreviewViewport().getBoundingClientRect();const factor=Math.exp(-Math.max(-400,Math.min(400,e.deltaY))*.0015);
 abPreviewSetZoom(abView.zoom*factor,{x:e.clientX-box.left,y:e.clientY-box.top});
}

function abInit(){abEl('modeBuilder').onclick=()=>abShow();abEl('atlasBuilderOptions').onclick=()=>atlasPopup(abEl('atlasBuilderOptions'),[{label:'↓ Резервные копии',action:atlasShowBackup}]);
 abEl('atlasBuilderSearch').oninput=abApplyFilter;
 abEl('atlasBuilderPreviewClose').onclick=abClosePreview;
 abEl('atlasBuilderPreviewRename').onclick=abPreviewRename;
 abEl('atlasBuilderPreviewMore').onclick=abPreviewActions;
  abEl('atlasBuilderPreviewEditToggle').onclick=abInlineEditToggle;
 el('atlasBuilderPreviewSpace').onclick=()=>{
  abAutoSpacing=!abAutoSpacing;atlasSpaceControlUpdate();
  const page=abDrawioPages?.[abDrawioPageIndex];if(page&&abView.mode==='vector')abPreviewPresentVector(abDrawioUnifiedSvg(page.xml,page.name));
 };
 abEl('atlasBuilderPreviewPage').onchange=async e=>{if(abInlineActive)return;const n=Number(e.target.value);if(!abDrawioPages?.[n])return;abDrawioPageIndex=n;abPreviewPresentVector(abDrawioUnifiedSvg(abDrawioPages[n].xml,abDrawioPages[n].name));};
  abEl('atlasInlineUndo').onclick=()=>abInlineUndo(false);
  abEl('atlasInlineRedo').onclick=()=>abInlineUndo(true);
  abEl('atlasInlineSave').onclick=abInlineSave;
 abEl('atlasBuilderReplaceFile').onchange=abPreviewReplace;
 abEl('atlasBuilderEditorForm').onsubmit=abSaveTextEdit;
 abEl('atlasBuilderEditorCancel').onclick=abCloseTextEditor;
 abEl('atlasBuilderEditorCancelTop').onclick=abCloseTextEditor;
 abEl('atlasBuilderPreviewZoomOut').onclick=()=>abPreviewSetZoom(abView.zoom/1.25);
 abEl('atlasBuilderPreviewZoomIn').onclick=()=>abPreviewSetZoom(abView.zoom*1.25);
 abEl('atlasBuilderPreviewFit').onclick=()=>{abPreviewFit();const t=abEl('atlasBuilderPreviewTip');if(t)t.textContent='Весь лист · для крупных значков и текста включите «Адаптивно»';};
 // Auto-readable is always enabled; no redundant top-bar button.
 abEl('atlasBuilderPreviewReadable').onclick=()=>abPreviewSetZoom(Math.max(ATLAS_READABLE_MIN_ZOOM,abView.zoom));
 abUpdateAutoReadableUI();
 abEl('atlasBuilderPreviewFullscreen').onclick=abPreviewFullscreen;
 const previewBox=abPreviewViewport();previewBox.addEventListener('wheel',abPreviewWheel,{passive:false});
 previewBox.addEventListener('keydown',e=>{
  if(abView.mode!=='vector')return;
  const move={ArrowLeft:[75,0],ArrowRight:[-75,0],ArrowUp:[0,75],ArrowDown:[0,-75]};
  if(move[e.key]){e.preventDefault();abView.x+=move[e.key][0];abView.y+=move[e.key][1];abView.fit=false;abRenderPreviewTransform();}
  else if(e.key==='Home'){e.preventDefault();abPreviewFit();}
 });
 previewBox.addEventListener('pointerdown',abPreviewPointerDown);
 previewBox.addEventListener('pointermove',abPreviewPointerMove);
 previewBox.addEventListener('pointerup',abPreviewPointerEnd);
 previewBox.addEventListener('pointercancel',abPreviewPointerEnd);
 document.addEventListener('fullscreenchange',abUpdateFullscreenUI);
 window.addEventListener('resize',()=>{if(!abEl('atlasBuilderPreview').hidden){if(abView.adaptiveActive&&abAutoReadable)abPreviewAdaptiveFit();else if(abView.fit)abPreviewFit();}});
 abEl('atlasBuilderPreviewFrame').addEventListener('load',()=>{try{
  // Text pages can relay wheel gestures; embedded PDF viewers handle scrolling natively.
  const win=abEl('atlasBuilderPreviewFrame').contentWindow;
  if(win&&win.document&&win.document.contentType!=='application/pdf')win.addEventListener('wheel',abPreviewWheel,{passive:false});
 }catch(_){/* PDF sandbox viewers can be inaccessible. Zoom buttons remain available. */}});
 abEl('atlasBuilderPreviewDownload').onclick=()=>{if(abPreviewEntry)catalogDownload(abPreviewEntry);};
 document.addEventListener('keydown',e=>{if(el('atlasCanvasSizeDialog').open)return;if(e.key==='Escape'&&!abEl('atlasBuilderPreview').hidden){
  if(!abEl('atlasBuilderEditor').hidden){e.stopPropagation();abCloseTextEditor();return;}
  if(!abEl('atlasUiOverlay').hidden){e.stopPropagation();return;}
  if(!abEl('atlasPopup').hidden){atlasDismissMenu();e.stopPropagation();return;}
   if(abInlineActive){e.stopPropagation();void abInlineLeave(true);return;}
  if(document.fullscreenElement===abEl('atlasBuilderPreview')){e.stopPropagation();return;}
  if(abEl('atlasBuilderPreview').classList.contains('is-fullscreen')){e.stopPropagation();abEl('atlasBuilderPreview').classList.remove('is-fullscreen');abUpdateFullscreenUI();return;}
  e.stopPropagation();abClosePreview();
 }});
 abEl('atlasBuilderPreview').onclick=e=>{if(e.target===abEl('atlasBuilderPreview'))abEl('atlasBuilderPreviewClose').click();};
 // Prior library and city data are loaded by catalogBind and cityBind before this runs.
 abShow(true);
}

atlasInit();
atlasSetupPanels();
abInit();
// Removed, not merely hidden: retired city and old catalogue DOM and their dialogs.
for(const id of ['cityScreen','catalogScreen','cityEditModal','cityLinkModal','catalogOverlay']){
 if(id==='catalogScreen'){
  for(const name of ['catalogFilesInput','catalogImportInput']){
   const input=el(name);if(input)document.body.append(input);
  }
 }
 el(id)?.remove();
}


// ACTIONS-112 SUKUNA PALETTE: native node/line/zone selection reveals existing inspector.
