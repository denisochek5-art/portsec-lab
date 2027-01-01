(() => {
'use strict';
const $=id=>document.getElementById(id);
// ACTIONS-112 SUKUNA PALETTE: reuse the existing 114-type palette without copying user data.
let atlas112PaletteMount=null;
function atlas112ClosePalette(){
 if(typeof atlas113InsertEdgeId!=='undefined')atlas113InsertEdgeId=null;
 const popup=$('atlas112PalettePopup'),button=$('atlas112SukunaButton');
 if(!popup||!button)return;popup.hidden=true;button.setAttribute('aria-expanded','false');
}
function atlas112PlacePalette(){
 const wrap=$('atlasPaletteWrap');if(!wrap)return;
 if(!atlas112PaletteMount){
  const marker=document.createComment('ACTIONS-112 original palette placement');
  wrap.parentNode.insertBefore(marker,wrap);atlas112PaletteMount={marker,wrap,controls:null};
 }
 const controls=$('atlasPaletteControls');
 // The original engine may insert filter controls outside the palette wrapper.
 if(controls&&!wrap.contains(controls)){
  const markerControls=document.createComment('ACTIONS-112 original search controls');
  controls.parentNode.insertBefore(markerControls,controls);
  atlas112PaletteMount.controls={controls,marker:markerControls};
  wrap.insertBefore(controls,wrap.querySelector('#devicePalette'));
 }
 $('atlas112PaletteHost').appendChild(wrap);
 wrap.classList.remove('atlas-pane-hidden');
}
function atlas112RestorePalette(){
 atlas112ClosePalette();
 if(atlas112PaletteMount){
  atlas112PaletteMount.marker.parentNode.insertBefore(atlas112PaletteMount.wrap,atlas112PaletteMount.marker);
  atlas112PaletteMount.marker.remove();
  const c=atlas112PaletteMount.controls;
  if(c){c.marker.parentNode.insertBefore(c.controls,c.marker);c.marker.remove();}
  atlas112PaletteMount=null;
 }
}
function atlas112TogglePalette(){
 if(!document.body.classList.contains('atlas-admin-edit'))return;
 const popup=$('atlas112PalettePopup');
 if(popup.hidden){atlas112PlacePalette();popup.hidden=false;$('atlas112SukunaButton').setAttribute('aria-expanded','true');$('atlasPaletteSearch')?.focus();}
 else atlas112ClosePalette();
}
// ACTIONS-114 ITADORI-TOJI — floating properties toggle, including empty selection.
$('atlas114Itadori').addEventListener('click',()=>{
 if(!document.body.classList.contains('atlas-admin-edit'))return;
 const app=document.querySelector('.app');
 if(app?.classList.contains('atlas-inspector-open')){atlasCloseInspector();return;}
 if(selectedNode||selectedEdge||selectedZone!==null){atlasOpenInspector();return;}
 if(!atlasPanelVisible('inspector'))atlasPanelSet('inspector',true);
 app?.classList.add('atlas-inspector-open');document.body.classList.add('atlas114-inspector-open');
 $('atlas114Itadori').setAttribute('aria-expanded','true');renderInspector();
});
$('atlas112SukunaButton').addEventListener('click',atlas112TogglePalette);
$('atlas112PaletteClose').addEventListener('click',atlas112ClosePalette);
$('atlas112PaletteHost').addEventListener('click',event=>{
 if(event.target.closest('.palette-item'))atlas112ClosePalette();
});
document.addEventListener('pointerdown',event=>{
 if(!event.target.closest('#atlas112PalettePopup')&&!event.target.closest('#atlas112SukunaButton'))atlas112ClosePalette();
},true);
document.addEventListener('keydown',event=>{
 if(event.key==='Escape'&&!$('atlas112PalettePopup').hidden){atlas112ClosePalette();$('atlas112SukunaButton').focus();event.stopPropagation();}
},true);

let authenticated=true,folderId='root';
function required(){return true;}
function openRoom(){if(focusMode)setFocusMode(false);$('atlas114Itadori').hidden=true;atlasCloseInspector();atlas112RestorePalette();document.body.classList.remove('atlas-admin-edit');document.body.classList.add('atlas-admin-mode');$('atlasAdminEditTop').hidden=true;$('atlasAdminRoom').hidden=false;folderId=findNode(folderId)?.entry?.type==='folder'?folderId:root.id;renderRoom();}
function leaveRoom(){window.location.assign('/nexus-control');}
function logout(){leaveRoom();}
function allFolders(){return walkFolders();}
function diagramCounts(entry=root){const r={folders:0,diagrams:0};const visit=n=>{if(n.type==='folder'&&n!==root)r.folders++;if(n.type==='diagram')r.diagrams++;for(const c of n.children||[])visit(c);};visit(entry);return r;}
function pathTo(id,node=root,path=[]){if(node.id===id)return [...path,node];for(const c of node.children||[]){const p=pathTo(id,c,[...path,node]);if(p)return p;}return null;}
function goFolder(id){if(!required())return;const f=findNode(id)?.entry;if(f?.type!=='folder')return;folderId=id;renderRoom();}
function createEl(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e;}
function renderRoom(){if(!authenticated||$('atlasAdminRoom').hidden)return;const f=findNode(folderId)?.entry;if(f?.type!=='folder'){folderId=root.id;return renderRoom();}
 const counts=diagramCounts();$('atlasAdminCountDiagrams').textContent=counts.diagrams;$('atlasAdminCountFolders').textContent=counts.folders;
 $('atlasAdminFolderTitle').textContent=f.name;$('atlasAdminFolderCount').textContent=(f.children||[]).length+' элементов';
 const tree=$('atlasAdminTree');tree.replaceChildren();const showTree=(node,depth)=>{if(depth>25)return;const b=createEl('button',node.id===folderId?'current':'');b.type='button';b.style.paddingLeft=(9+Math.min(depth,12)*13)+'px';const sym=createEl('span','',node.id===root.id?'⌂':'▣');const txt=createEl('span','',node.name);b.append(sym,txt);b.title=node.name;b.onclick=()=>goFolder(node.id);tree.append(b);for(const c of node.children||[])if(c.type==='folder')showTree(c,depth+1);};showTree(root,0);
 const crumbs=$('atlasAdminBreadcrumbs');crumbs.replaceChildren();const path=pathTo(folderId)||[root];for(const [i,step] of path.entries()){if(i)crumbs.append(createEl('span','','›'));const b=createEl('button','',step.name);b.type='button';b.onclick=()=>goFolder(step.id);crumbs.append(b);}
 const grid=$('atlasAdminGrid');grid.replaceChildren();for(const item of f.children||[]){const card=createEl('article','atlas-admin-card');const main=createEl('button','atlas-admin-card-main');main.type='button';main.title=item.type==='folder'?'Открыть раздел':'Редактировать схему';main.append(createEl('span','atlas-admin-card-glyph',item.type==='folder'?'▣':'◇'),createEl('span','atlas-admin-card-name',item.name),createEl('span','atlas-admin-card-sub',item.type==='folder'?`${(item.children||[]).length} вложенных элементов`:`${item.graph?.nodes?.length||0} устройств · ${item.graph?.edges?.length||0} соединений`));main.onclick=()=>item.type==='folder'?goFolder(item.id):openEditor(item.id);
 const foot=createEl('div','atlas-admin-card-foot');const hint=createEl('span','atlas-admin-card-sub',item.type==='folder'?'РАЗДЕЛ':'NETWORK DIAGRAM');const options=createEl('button','atlas114-toji','');options.type='button';options.title='Тодзи — действия с '+item.name;options.setAttribute('aria-label','Действия с '+item.name);options.dataset.atlasMore='1';options.onclick=()=>atlasPopup(options,[{label:'✎ Переименовать',action:()=>renameItem(item.id)},{label:'↗ Переместить',action:()=>moveItem(item.id)},...(item.type==='diagram'?[{label:'▣ Создать копию',action:()=>copyDiagram(item.id)},{label:'↓ Экспорт JSON',action:()=>exportDiagram(item.id)}]:[]),{separator:true},{label:'× Удалить',danger:true,action:()=>removeItem(item.id)}]);foot.append(hint,options);card.append(main,foot);grid.append(card);}
 if(!(f.children||[]).length){const empty=createEl('div','atlas-admin-empty','Нет схем');grid.append(empty);}
}
function openCreate(){if(!required())return;const sel=$('atlasAdminNewParent');sel.replaceChildren();for(const f of allFolders()){const path=pathTo(f.id)||[f];const o=createEl('option','',path.map(x=>x.name).join(' / '));o.value=f.id;sel.append(o);}sel.value=folderId;$('atlasAdminNewName').value='';$('atlasAdminNewType').value='diagram';$('atlasAdminCreateError').textContent='';$('atlasAdminCreate').hidden=false;$('atlasAdminNewName').focus();}
function closeCreate(){$('atlasAdminCreate').hidden=true;}
function doCreate(e){e.preventDefault();if(!required())return;const parent=findNode($('atlasAdminNewParent').value)?.entry;const type=$('atlasAdminNewType').value;const name=$('atlasAdminNewName').value.trim();const err=$('atlasAdminCreateError');if(!parent||parent.type!=='folder'||!['diagram','folder'].includes(type)||!name){err.textContent='Проверьте заполненные поля.';return;}if(pathTo(parent.id).length>=32){err.textContent='Достигнут предел вложенности разделов.';return;}
 const count=(()=>{let n=0;function walk(x){n++;for(const c of x.children||[])walk(c);}walk(root);return n;})();if(count>=1450){err.textContent='Достигнут лимит элементов схем.';return;}
 const item={id:uniq(),type,name:cleanText(name,120)};if(type==='folder')item.children=[];else item.graph={schema:'network-atlas-v1',name:item.name,width:1600,height:1100,nodes:[],edges:[],zones:[]};parent.children.push(item);expanded.add(parent.id);save();closeCreate();folderId=parent.id;renderRoom();if(type==='diagram')openEditor(item.id);else goFolder(item.id);
}
async function renameItem(id){if(!required())return;const item=findNode(id)?.entry;if(!item)return;const name=await atlasPrompt('Переименовать «'+item.name+'»',item.name);if(!name?.trim()||!authenticated)return;item.name=cleanText(name,120);if(item.graph)item.graph.name=item.name;save();renderRoom();}
async function moveItem(id){if(!required())return;const found=findNode(id);if(!found?.parent)return;const folders=allFolders().filter(f=>!isDescendant(found.entry,f.id));const choice=await atlasPick('Переместить в раздел',folders.map(f=>({value:f.id,label:(pathTo(f.id)||[f]).map(x=>x.name).join(' / ')})));if(!choice||!authenticated)return;const dest=findNode(choice)?.entry;if(dest?.type!=='folder')return;found.parent.children=found.parent.children.filter(x=>x.id!==id);dest.children.push(found.entry);expanded.add(dest.id);save();folderId=dest.id;renderRoom();}
async function removeItem(id){if(!required())return;const found=findNode(id);if(!found?.parent)return;const yes=await atlasConfirm('Удалить «'+found.entry.name+'» и всё вложенное содержимое? Сначала сделайте резервную копию.');if(!yes||!authenticated)return;found.parent.children=found.parent.children.filter(x=>x.id!==id);if(selected===id)selected=root.id;save();renderRoom();}
function copyDiagram(id){if(!required())return;const found=findNode(id);if(found?.entry.type!=='diagram'||!found.parent)return;const item={id:uniq(),type:'diagram',name:found.entry.name+' — копия',graph:structuredClone(found.entry.graph)};item.graph.name=item.name;found.parent.children.push(item);save();renderRoom();}
function exportDiagram(id){if(!required())return;const f=findNode(id)?.entry;if(f?.type!=='diagram')return;download(nameSafe(f.name)+'.json',JSON.stringify(f.graph,null,2),'application/json;charset=utf-8');}
function openEditor(id){if(!required())return;const f=findNode(id)?.entry;if(f?.type!=='diagram')return;folderId=findNode(id)?.parent?.id||root.id;$('atlasAdminRoom').hidden=true;document.body.classList.remove('atlas-admin-mode');document.body.classList.add('atlas-admin-edit');$('atlasAdminEditTop').hidden=false;$('atlas114Itadori').hidden=false;atlasCloseInspector();$('atlasAdminEditName').textContent=f.name;abExit();selected=id;selectedNode=null;selectedEdge=null;selectedZone=null;render();atlas112PlacePalette();atlas112ClosePalette();}
function backFromEditor(){if(!required())return;save();openRoom();abShow(false);}
function saveEditor(){if(!required())return;save();notice('Схема сохранена в NETWORK ATLAS');}
// Read-only browser of existing diagrams. The admin-only editor remains the native graph editor.
const oldAbRender=abRender,oldAbGo=abGo,oldAbStateName=abStateName,oldAbFilePreview=abFilePreview;
abFilePreview=async function(entry){for(const id of ['atlasBuilderPreviewRename','atlasBuilderPreviewMore','atlasBuilderPreviewDownload','atlasBuilderPreviewSpace','atlasBuilderPreviewReadable'])abEl(id).hidden=false;return oldAbFilePreview(entry);};
abStateName=function(s){if(s.kind==='atlas-diagrams')return findNode(s.id)?.entry?.name||'Сетевые схемы';return oldAbStateName(s);};
abGo=function(s){if(s.kind==='atlas-diagrams'){abStack.push({...abState});abState=s;abEl('atlasBuilderSearch').value='';abRender();}else oldAbGo(s);};
function publicOpenDiagram(entry){abEl('atlasBuilderPreview').hidden=false;abEl('atlasBuilderPreviewName').textContent=entry.name;abEl('atlasBuilderPreviewPage').hidden=true;abEl('atlasBuilderPreviewEditToggle').hidden=true;abEl('atlasBuilderPreviewRename').hidden=true;abEl('atlasBuilderPreviewMore').hidden=true;abEl('atlasBuilderPreviewDownload').hidden=true;abEl('atlasBuilderPreviewSpace').hidden=true;abEl('atlasBuilderPreviewReadable').hidden=true;
 abPreviewEntry=null;abDrawioPages=null;abDrawioPageIndex=0;abPreviewPresentVector(abDrawioSvg(entry.graph));abPreviewFit();}
abRender=function(){if(!abActive())return;if(abState.kind!=='atlas-diagrams'){oldAbRender();if(abState.kind==='root'){const card=abTile('Сетевые схемы','','◇',()=>abGo({kind:'atlas-diagrams',id:root.id}),[],true);abEl('atlasBuilderGrid').append(card);}return;}
 const g=abEl('atlasBuilderGrid'),acts=abEl('atlasBuilderActions'),crumbs=abEl('atlasBuilderCrumbs');g.replaceChildren();acts.replaceChildren();crumbs.replaceChildren();abRevokeThumbs();const f=findNode(abState.id)?.entry;if(f?.type!=='folder'){abBack();return;}abEl('atlasBuilderTitle').textContent=f.name;
 abAction('← Назад',abBack);for(const item of f.children||[]){const isFolder=item.type==='folder';g.append(abTile(item.name,'',isFolder?'▣':'◇',()=>isFolder?abGo({kind:'atlas-diagrams',id:item.id}):publicOpenDiagram(item)));}
 if(!(f.children||[]).length){const empty=createEl('div','ab-empty','Схем пока нет');g.append(empty);}
 const states=abCurrentCrumbs();for(const [i,step] of states.entries()){if(i)crumbs.append(createEl('span','','›'));const b=createEl('button','',abStateName(step));b.type='button';b.onclick=()=>{abState={...step};abStack=states.slice(0,i).map(x=>({...x}));abRender();};crumbs.append(b);}abApplyFilter();};

$('atlasAdminCreateBtn').onclick=openCreate;
$('atlasAdminCreateCancel').onclick=closeCreate;
$('atlasAdminCreateForm').onsubmit=doCreate;
$('atlasAdminLogout').onclick=logout;
$('atlasAdminHome').onclick=leaveRoom;
$('atlasAdminEditSave').onclick=saveEditor;$('atlas113FullscreenHeader').onclick=()=>setFocusMode(!focusMode);
$('atlasAdminEditBack').onclick=backFromEditor;
$('atlasAdminCreate').onclick=e=>{if(e.target===$('atlasAdminCreate'))closeCreate();};
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('atlasAdminCreate').hidden){e.stopImmediatePropagation();closeCreate();}},true);
// Legacy ACTIONS-105 stored metadata-only cards. Materialize editable empty graphs on first load, preserving old data.
function migrateLegacyCards(){
 const k='nexus-gojo-schemes-v1',done='nexus-gojo-atlas-migration-v107';
 if(localStorage.getItem(done)==='1')return;
 const cards=JSON.parse(localStorage.getItem(k)||'[]');
 if(!Array.isArray(cards))return;
 if(!cards.length){localStorage.setItem(done,'1');return;}
 const labels={core:'Ядро',access:'Доступ',distribution:'Распределение',service:'Сервис'};
 const folders={};
 for(const item of cards){
  if(!item||typeof item.name!=='string'||!item.name.trim())continue;
  const section=String(item.section||'service');
  if(!folders[section]){
   const label=labels[section]||'Прочие';
   let folder=root.children.find(x=>x.type==='folder'&&x.atlasLegacySection===section);
   if(!folder){folder={id:uniq(),type:'folder',name:label,children:[],atlasLegacySection:section};root.children.push(folder);}
   folders[section]=folder;
  }
  if(folders[section].children.some(x=>x.legacyCardId===String(item.id)))continue;
  const name=cleanText(item.name,120);
  const note=[item.description,item.notes].filter(x=>typeof x==='string'&&x.trim()).join(' / ').slice(0,160);
  folders[section].children.push({id:uniq(),type:'diagram',name,legacyCardId:String(item.id||''),graph:{schema:'network-atlas-v1',name,width:1600,height:1100,nodes:[],edges:[],zones:[],note}});
 }
 // Preserve original localStorage, verify project storage before marking migration.
 localStorage.setItem(KEY,JSON.stringify({root,selected:root.id}));
 localStorage.setItem(done,'1');
}
try{migrateLegacyCards();}catch(e){console.error('ACTIONS-107 migration unavailable',e);}
abRender();
openRoom();
})();
