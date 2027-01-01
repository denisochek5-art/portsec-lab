'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const endpoint = '/nexus-control/gojo/python/api';
  const csrf = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
  const ns = 'http://www.w3.org/2000/svg';
  const typeMap = new Map();
  let types = [], diagrams = [], current = null, graph = null, version = 0;
  let selected = null, mode = 'select', startLink = null;
  let view = null, drag = null, pan = null, history = [], hIndex = -1;
  let dirty = false, saving = false, locked = false, saveTimer = 0;
  const NODE_W = 176, NODE_H = 90;
  const lineKinds = {copper:'#8ab0cb',fiber:'#52c7ff',trunk:'#cda8ff',backup:'#edbb6d',logical:'#ab9bff',down:'#fc8296'};

  function setStatus(message, error=false) {
    $('status').textContent = message;
    $('status').parentElement.classList.toggle('error', error);
    $('connection').textContent = error ? 'Нужна проверка' : 'SQLite · NEXUS';
  }
  async function api(path, method='GET', body) {
    const opts = {method, credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json'}};
    if(body !== undefined){opts.headers['Content-Type']='application/json';opts.headers['X-CSRF-Token']=csrf;opts.body=JSON.stringify(body);}
    let res;
    try{res = await fetch(endpoint + path,opts);}catch(e){throw Error('Нет связи с сервером: '+e.message);}
    const data = await res.json().catch(() => ({}));
    if(!res.ok){const err=new Error(data.error||('HTTP '+res.status));err.status=res.status;throw err;}
    return data;
  }
  const clone = x => JSON.parse(JSON.stringify(x));
  const uid = () => (window.crypto && crypto.randomUUID ? crypto.randomUUID() : 'node-'+Date.now().toString(16)+'-'+Math.random().toString(16).slice(2));
  const clamp = (x,a,b) => Math.max(a,Math.min(b,x));
  const safeText = (v,limit=800) => String(v == null ? '' : v).slice(0,limit);
  const newGraph = name => ({schema:'network-atlas-v1',name,width:1600,height:1100,nodes:[],edges:[],zones:[]});
  function sx(tag, attrs={}, text) {
    const element = document.createElementNS(ns,tag);
    for(const [key,value] of Object.entries(attrs))element.setAttribute(key,String(value));
    if(text !== undefined)element.textContent = String(text);
    return element;
  }
  function span(className,text){const el=document.createElement('span');el.className=className;el.textContent=text;return el;}
  function baseline(){history=[JSON.stringify(graph)];hIndex=0;updateHistory();}
  function record(){
    const snap=JSON.stringify(graph);
    if(history[hIndex]===snap)return;
    history=history.slice(0,hIndex+1);history.push(snap);
    if(history.length>40)history.shift();
    hIndex=history.length-1;updateHistory();markDirty();
  }
  function updateHistory(){ $('undo').disabled=hIndex<=0; $('redo').disabled=hIndex>=history.length-1; }
  function restoreHistory(delta){
    if(!graph||locked)return;
    const target=hIndex+delta;
    if(target<0||target>=history.length)return;
    hIndex=target;graph=JSON.parse(history[hIndex]);selected=null;fitView();draw();renderProps();updateHistory();markDirty();
  }
  function markDirty(){
    if(!graph||locked)return;
    dirty=true;setStatus('Есть изменения — сохраняю…');
    clearTimeout(saveTimer);saveTimer=setTimeout(() => save(false),950);
  }
  async function save(manual=true){
    clearTimeout(saveTimer);
    if(!current || !graph || locked)return false;
    if(saving)return !manual;
    if(!dirty){if(manual)setStatus('Изменений нет');return true;}
    saving=true;dirty=false;
    const snapshot=clone(graph);
    try{
      const response=await api('/diagram/'+current+'/save','POST',{version,graph:snapshot});
      version=response.version;setStatus('Сохранено в SQLite · версия '+version);
      if(dirty)saveTimer=setTimeout(() => save(false),400);
      try{await list(false);}catch(_){/* Saved revision remains authoritative. */}
      return true;
    }catch(e){
      dirty=true;if(e.status===409)locked=true;
      setStatus('Ошибка сохранения: '+e.message+(locked?' (редактирование остановлено)':''),true);
      return false;
    }finally{saving=false;}
  }
  async function flush(){
    clearTimeout(saveTimer);
    while(saving)await new Promise(resolve=>setTimeout(resolve,40));
    return !dirty || await save(true);
  }
  async function list(render=true){
    const response=await api('/diagrams');
    diagrams=response.diagrams;
    if(render)renderList();else renderList();
  }
  function renderList(){
    const container=$('diagramList');container.replaceChildren();
    for(const item of diagrams){
      const b=document.createElement('button');b.type='button';b.className='diagram-item'+(item.id===current?' active':'');
      const title=document.createElement('strong');title.textContent=item.name;
      b.append(title,span('', 'Версия '+item.version+' · '+new Date(item.updated*1000).toLocaleDateString('ru-RU')));
      b.onclick=()=>openDiagram(item.id);container.append(b);
    }
    if(!diagrams.length)container.append(span('muted','Схем ещё нет. Нажми «Создать».'));
  }
  async function openDiagram(id){
    if(current===id)return;
    if(!await flush())return;
    try{
      const response=await api('/diagram/'+id);
      current=id;graph=response.graph;version=response.diagram.version;selected=null;dirty=false;locked=false;startLink=null;mode='select';
      $('placeholder').hidden=true;$('currentName').textContent=response.diagram.name;
      fitView();baseline();draw();renderProps();renderList();setStatus('Открыта схема · версия '+version);
    }catch(e){setStatus('Не удалось открыть: '+e.message,true);}
  }
  async function create(){
    if(!await flush())return;
    const name=prompt('Название новой схемы','Новая сетевая схема');
    if(name===null||!name.trim())return;
    try{
      const data=await api('/diagrams','POST',{name:name.trim().slice(0,160),graph:newGraph(name.trim().slice(0,160))});
      current=null;await list();await openDiagram(data.id);
    }catch(e){setStatus('Создание не удалось: '+e.message,true);}
  }
  function fitView(){
    if(!graph)return;
    const w=Math.max(300,graph.width||1600),h=Math.max(300,graph.height||1100);
    view={x:0,y:0,w,h};updateView();
  }
  function updateView(){
    if(!view)return;
    $('scene').setAttribute('viewBox',[view.x,view.y,view.w,view.h].join(' '));
  }
  function worldPoint(e){
    const svg=$('scene');
    try{
      const p=svg.createSVGPoint();p.x=e.clientX;p.y=e.clientY;
      const matrix=svg.getScreenCTM();
      if(matrix){const v=p.matrixTransform(matrix.inverse());if(Number.isFinite(v.x)&&Number.isFinite(v.y))return {x:v.x,y:v.y};}
    }catch(_){/* use geometry fallback */}
    const r=svg.getBoundingClientRect();
    return {x:view.x+(e.clientX-r.left)*view.w/Math.max(1,r.width),y:view.y+(e.clientY-r.top)*view.h/Math.max(1,r.height)};
  }
  function changed(){record();draw();renderProps();}
  function freeSpot(){
    const stepX=NODE_W+26,stepY=NODE_H+26;
    const cx=clamp(view.x+view.w/2-NODE_W/2,0,Math.max(0,graph.width-NODE_W));
    const cy=clamp(view.y+view.h/2-NODE_H/2,0,Math.max(0,graph.height-NODE_H));
    const occupied=(x,y)=>graph.nodes.some(n=>Math.abs(Number(n.x)-x)<stepX && Math.abs(Number(n.y)-y)<stepY);
    if(!occupied(cx,cy))return {x:Math.round(cx),y:Math.round(cy)};
    for(let radius=1;radius<45;radius++){
      for(let dx=-radius;dx<=radius;dx++)for(let dy=-radius;dy<=radius;dy++){
        if(Math.max(Math.abs(dx),Math.abs(dy))!==radius)continue;
        const x=Math.round(cx+dx*stepX),y=Math.round(cy+dy*stepY);
        if(x<0||y<0||x+NODE_W>graph.width||y+NODE_H>graph.height)continue;
        if(!occupied(x,y))return {x,y};
      }
    }
    // Existing canvas is crowded: grow height deterministically, never create infinite coordinates.
    const y=Math.max(0,graph.height+20);
    graph.height=Math.min(200000,graph.height+NODE_H+70);
    return {x:Math.round(cx),y:Math.min(y,graph.height-NODE_H)};
  }
  function addNode(type){
    if(!graph||locked)return;
    if(graph.nodes.length>=2500)return setStatus('Лимит 2500 устройств',true);
    const info=typeMap.get(type);
    if(!info)return;
    // Deterministic coordinates, independent of SVG transforms / browser window dimensions.
    const spot=freeSpot();
    const idx=graph.nodes.length+1;
    const n={id:uid(),type,label:info.code+'-'+String(idx).padStart(2,'0'),ip:'',mac:'',vlan:'',note:'',x:spot.x,y:spot.y};
    graph.nodes.push(n);selected={kind:'node',id:n.id};changed();setStatus('Устройство добавлено');
  }
  function addZone(){
    if(!graph||locked)return;
    const name=prompt('Название области','Новый сегмент');if(name===null||!name.trim())return;
    const z=[name.trim().slice(0,160),Math.max(0,view.x+60),Math.max(0,view.y+80),500,260];
    graph.zones.push(z);selected={kind:'zone',id:graph.zones.length-1};changed();
  }
  function chooseNode(id){
    if(!graph||locked)return;
    if(mode==='link'){
      if(!startLink){startLink=id;setStatus('Выбери второе устройство');return;}
      if(startLink!==id){graph.edges.push({id:uid(),from:startLink,to:id,label:'',kind:'copper'});mode='select';startLink=null;toggleLink();changed();setStatus('Связь создана');}
      return;
    }
    selected={kind:'node',id};for(const item of $('scene').querySelectorAll('.node'))item.classList.toggle('selected',item.getAttribute('data-id')===id);renderProps();
  }
  function toggleLink(){
    $('linkMode').classList.toggle('is-link',mode==='link');
    $('linkMode').textContent=mode==='link'?'Отменить связь':'Связать';
  }
  function draw(){
    const svg=$('scene');svg.replaceChildren();
    if(!graph){$('count').textContent='';return;}
    const zones=sx('g');
    (graph.zones||[]).forEach((z,i)=>{
      if(!Array.isArray(z)||z.length<5)return;
      const r=sx('rect',{class:'zone'+(selected&&selected.kind==='zone'&&selected.id===i?' selected-zone':''),x:z[1],y:z[2],width:Math.max(1,z[3]),height:Math.max(1,z[4]),rx:8});
      r.addEventListener('click',()=>{selected={kind:'zone',id:i};draw();renderProps();});zones.append(r);
      zones.append(sx('text',{x:Number(z[1])+12,y:Number(z[2])+22,fill:'#9abbd0','font-size':17},safeText(z[0],75)));
    });svg.append(zones);
    const byId=new Map(graph.nodes.map(n=>[n.id,n]));const edges=sx('g');
    for(const e of graph.edges){
      const a=byId.get(e.from),b=byId.get(e.to);if(!a||!b)continue;
      const x1=Number(a.x)+NODE_W/2,y1=Number(a.y)+NODE_H/2,x2=Number(b.x)+NODE_W/2,y2=Number(b.y)+NODE_H/2;
      const path=sx('line',{x1,y1,x2,y2,stroke:lineKinds[e.kind]||lineKinds.copper,class:'edge'+(selected&&selected.kind==='edge'&&selected.id===e.id?' selected':'')});
      path.addEventListener('click',event=>{event.stopPropagation();selected={kind:'edge',id:e.id};draw();renderProps();});edges.append(path);
      if(e.label)edges.append(sx('text',{x:(x1+x2)/2+6,y:(y1+y2)/2-12,class:'edge-label'},safeText(e.label,90)));
    }svg.append(edges);
    const nodes=sx('g');
    for(const n of graph.nodes){
      const info=typeMap.get(n.type)||typeMap.get('generic');const active=selected&&selected.kind==='node'&&selected.id===n.id;
      const g=sx('g',{class:'node'+(n.type==='text'?' text-node':'')+(active?' selected':''),transform:'translate('+Number(n.x)+' '+Number(n.y)+')','data-id':n.id});
      const base=sx('rect',{width:NODE_W,height:NODE_H,rx:9,stroke:info.color});g.append(base);
      g.append(sx('rect',{x:9,y:9,width:47,height:26,rx:4,fill:'#203d55',stroke:'none'}));
      g.append(sx('text',{x:32,y:27,'text-anchor':'middle',fill:info.color,class:'node-code'},safeText(info.code,8)));
      g.append(sx('text',{x:12,y:52,class:'node-label'},safeText(n.label,20)));
      g.append(sx('text',{x:12,y:73,class:'node-sub'},safeText(n.ip||info.name,26)));
      g.addEventListener('pointerdown',evt=>{
        if(evt.button!==0)return;evt.stopPropagation();
        const wasLink=mode==='link';chooseNode(n.id);
        if(wasLink||locked)return;
        const p=worldPoint(evt);
        drag={id:n.id,startX:Number(n.x),startY:Number(n.y),dx:p.x-Number(n.x),dy:p.y-Number(n.y),element:g,moved:false};
        g.setPointerCapture(evt.pointerId);evt.preventDefault();
      });
      nodes.append(g);
    }svg.append(nodes);
    $('count').textContent=graph.nodes.length+' устройств · '+graph.edges.length+' связей';
  }
  function renderProps(){
    const form=$('props');const picked=selected&&graph ? selected.kind==='node'?graph.nodes.find(n=>n.id===selected.id):selected.kind==='edge'?graph.edges.find(e=>e.id===selected.id):selected.kind==='zone'?graph.zones[selected.id]:null : null;
    form.hidden=!picked;$('propsEmpty').hidden=!!picked;$('deleteSelected').disabled=!picked||locked;
    if(!picked)return;
    const node=selected.kind==='node',edge=selected.kind==='edge',zone=selected.kind==='zone';
    $('propName').value=zone?picked[0]:picked.label||'';
    $('rowType').hidden=!node;$('rowIP').hidden=!node;$('rowMAC').hidden=!node;$('rowVLAN').hidden=!node;$('rowNote').hidden=!node;$('rowLinkType').hidden=!edge;
    if(node){$('propType').value=picked.type;$('propIP').value=picked.ip||'';$('propMAC').value=picked.mac||'';$('propVLAN').value=picked.vlan||'';$('propNote').value=picked.note||'';}
    if(edge){$('propLinkKind').value=picked.kind||'copper';}
  }
  function applyProps(e){
    e.preventDefault();if(!selected||!graph||locked)return;
    if(selected.kind==='node'){
      const n=graph.nodes.find(n=>n.id===selected.id);if(!n)return;
      n.label=$('propName').value.trim().slice(0,800);n.type=$('propType').value;
      n.ip=$('propIP').value.trim();n.mac=$('propMAC').value.trim();n.vlan=$('propVLAN').value.trim();n.note=$('propNote').value.trim();
    }else if(selected.kind==='edge'){
      const edge=graph.edges.find(e=>e.id===selected.id);if(!edge)return;
      edge.label=$('propName').value.trim().slice(0,240);edge.kind=$('propLinkKind').value;
    }else if(selected.kind==='zone')graph.zones[selected.id][0]=$('propName').value.trim().slice(0,800);
    changed();
  }
  function deleteSelected(){
    if(!graph||!selected||locked||!confirm('Удалить выбранный элемент?'))return;
    if(selected.kind==='node'){
      graph.nodes=graph.nodes.filter(n=>n.id!==selected.id);
      graph.edges=graph.edges.filter(e=>e.from!==selected.id&&e.to!==selected.id);
    }else if(selected.kind==='edge')graph.edges=graph.edges.filter(e=>e.id!==selected.id);
    else if(selected.kind==='zone')graph.zones.splice(selected.id,1);
    selected=null;changed();
  }
  function pictogram(info){
    const picture=sx('svg',{viewBox:'0 0 48 48',width:30,height:30,fill:'none',stroke:info.color,'stroke-width':2.5,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true'});
    // Shapes are shipped in the release catalog, never taken from user graph data.
    const parsed=new DOMParser().parseFromString('<svg xmlns="http://www.w3.org/2000/svg">'+String(info.shape||'')+'</svg>','image/svg+xml');
    if(!parsed.querySelector('parsererror'))for(const child of parsed.documentElement.children){
      if(['rect','path','circle','ellipse','line','polyline','polygon','g'].includes(child.localName))picture.append(document.importNode(child,true));
    }
    return picture;
  }
  function palette(){
    const panel=$('devicePalette');panel.replaceChildren();
    const query=$('deviceSearch').value.trim().toLocaleLowerCase('ru-RU');
    for(const info of types){
      if(info.id==='text')continue;
      if(query && !(info.name+' '+info.code+' '+info.family).toLocaleLowerCase('ru-RU').includes(query))continue;
      const button=document.createElement('button');button.type='button';
      const glyph=document.createElement('span');glyph.className='glyph';glyph.append(pictogram(info));
      const label=document.createElement('span');label.append(span('name',info.name),span('family',info.family));
      button.append(glyph,label);button.title='Добавить: '+info.name;button.onclick=()=>addNode(info.id);panel.append(button);
    }
  }
  function zoom(factor){
    if(!view||!graph)return;
    const scale=clamp(factor,0.18,5);
    const x=view.x+view.w/2,y=view.y+view.h/2;
    const w=clamp(view.w/scale,120,Math.max(graph.width*5,5000)),h=clamp(view.h/scale,100,Math.max(graph.height*5,5000));
    view={x:x-w/2,y:y-h/2,w,h};updateView();
  }
  function canvasInteraction(){
    const svg=$('scene');
    svg.addEventListener('click',e=>{if(e.target===svg){selected=null;for(const el of svg.querySelectorAll('.selected'))el.classList.remove('selected');renderProps();}});
    svg.addEventListener('pointerdown',e=>{
      if(!graph)return;
      if(e.target===svg || e.button===1 || e.shiftKey){
        const p=worldPoint(e);pan={x:p.x,y:p.y,start:clone(view)};svg.setPointerCapture(e.pointerId);e.preventDefault();
      }
    });
    svg.addEventListener('pointermove',e=>{
      if(drag){
        const p=worldPoint(e),n=graph.nodes.find(n=>n.id===drag.id);if(!n)return;
        n.x=Math.round(clamp(p.x-drag.dx,0,Math.max(0,graph.width-NODE_W)));
        n.y=Math.round(clamp(p.y-drag.dy,0,Math.max(0,graph.height-NODE_H)));
        drag.element.setAttribute('transform','translate('+n.x+' '+n.y+')');
        if(n.x!==drag.startX||n.y!==drag.startY)drag.moved=true;
      }else if(pan){
        const p=worldPoint(e);
        view.x+=pan.x-p.x;view.y+=pan.y-p.y;updateView();
      }
    });
    const end=()=>{
      if(drag){const moved=drag.moved;drag=null;if(moved)changed();}
      pan=null;
    };
    svg.addEventListener('pointerup',end);svg.addEventListener('pointercancel',end);
    svg.addEventListener('wheel',e=>{if(!graph)return;e.preventDefault();zoom(e.deltaY>0?0.87:1.15);},{passive:false});
  }
  async function importProject(project){
    if(!await flush())return;
    if(!confirm('Импортировать схемы в SQLite? Старые данные останутся без изменений.'))return;
    try{
      const result=await api('/import','POST',{project});
      setStatus(result.already_imported?'Этот проект уже импортирован':'Импортировано схем: '+result.imported);
      await list();
    }catch(e){setStatus('Импорт отклонён: '+e.message,true);}
  }
  async function legacy(){
    const raw=localStorage.getItem('network-atlas-proto-01');
    if(!raw)return setStatus('В этом браузере нет старого проекта NETWORK ATLAS',true);
    let project;try{project=JSON.parse(raw);}catch(_){return setStatus('Повреждён старый JSON',true);}
    await importProject(project);
  }
  async function importFile(file){
    if(!file)return;
    if(file.size>16*1024*1024)return setStatus('Файл больше 16 МБ',true);
    let project;try{project=JSON.parse(await file.text());}catch(_){return setStatus('Некорректный JSON',true);}
    await importProject(project);
  }
  function bind(){
    $('newDiagram').onclick=create;$('save').onclick=()=>save(true);
    $('deviceSearch').addEventListener('input',palette);
    $('linkMode').onclick=()=>{mode=mode==='link'?'select':'link';startLink=null;toggleLink();setStatus(mode==='link'?'Нажми на два устройства':'Режим связи выключен');};
    $('addText').onclick=()=>addNode('text');$('addZone').onclick=addZone;
    $('deleteSelected').onclick=deleteSelected;$('props').onsubmit=applyProps;
    $('undo').onclick=()=>restoreHistory(-1);$('redo').onclick=()=>restoreHistory(+1);
    $('zoomIn').onclick=()=>zoom(1.25);$('zoomOut').onclick=()=>zoom(0.8);$('fit').onclick=fitView;
    $('importLegacy').onclick=legacy;$('importFile').onclick=()=>$('importInput').click();
    $('importInput').onchange=e=>{importFile(e.target.files[0]);e.target.value='';};
    window.addEventListener('beforeunload',e=>{if(dirty||saving){e.preventDefault();e.returnValue='';}});
    document.addEventListener('keydown',e=>{
      const tag=e.target.tagName;
      if(['INPUT','TEXTAREA','SELECT'].includes(tag))return;
      if(e.key==='Escape'&&mode==='link'){mode='select';startLink=null;toggleLink();}
      if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='z'){e.preventDefault();restoreHistory(e.shiftKey?1:-1);}
      if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='y'){e.preventDefault();restoreHistory(1);}
      if(e.key==='Delete'&&selected){e.preventDefault();deleteSelected();}
    });
    canvasInteraction();
  }
  async function init(){
    bind();
    try{
      const response=await api('/types');types=response.types;
      for(const t of types)typeMap.set(t.id,t);
      $('propType').replaceChildren();
      for(const t of types){const option=document.createElement('option');option.value=t.id;option.textContent=t.name;$('propType').append(option);}
      palette();await list();setStatus('Сервер доступен · 114 типов устройств');
    }catch(e){setStatus('Ошибка подключения: '+e.message,true);}
    updateHistory();
  }
  init();
})();
