(function(){
 'use strict';
 const KEY='nexus-gojo-schemes-v1';
 const list=document.getElementById('gojo-scheme-list');
 const modal=document.getElementById('gojo-modal');
 const form=document.getElementById('gojo-form');
 const create=document.getElementById('gojo-create-main');
 const cancel=document.getElementById('gojo-cancel');
 function load(){try{const data=JSON.parse(localStorage.getItem(KEY)||'[]');return Array.isArray(data)?data:[]}catch(e){return []}}
 function save(data){localStorage.setItem(KEY,JSON.stringify(data))}
 function esc(s){return String(s||'').replace(/[&<>"]/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[m]))}
 function render(){
  const data=load();
  if(!data.length){list.replaceChildren();return;}
  list.innerHTML='<div class="cards">'+data.map(function(item){
   return '<article class="card"><div><strong>'+esc(item.name)+'</strong><div class="meta">'+esc(item.sectionLabel||item.section)+' · '+esc(item.createdAt)+'</div></div><div class="card-actions"><button type="button" class="ghost" data-act="view" data-id="'+esc(item.id)+'">Открыть</button><button type="button" class="ghost" data-act="delete" data-id="'+esc(item.id)+'">Удалить</button></div></article>';
  }).join('')+'</div>';
 }
 function openModal(){modal.classList.add('show');modal.setAttribute('aria-hidden','false');form.elements.name.focus()}
 function closeModal(){modal.classList.remove('show');modal.setAttribute('aria-hidden','true');form.reset()}
 create.addEventListener('click',openModal);
 cancel.addEventListener('click',closeModal);
 modal.addEventListener('click',function(e){if(e.target===modal)closeModal()});
 document.addEventListener('keydown',function(e){if(e.key==='Escape'&&modal.classList.contains('show'))closeModal()});
 form.addEventListener('submit',function(e){
  e.preventDefault();const fd=new FormData(form);
  const section=String(fd.get('section')||'');
  const labels={core:'Ядро',access:'Доступ',distribution:'Распределение',service:'Сервис'};
  const data=load();
  data.unshift({id:Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,9),name:String(fd.get('name')||'').trim(),section:section,sectionLabel:labels[section]||section,description:String(fd.get('description')||'').trim(),notes:String(fd.get('notes')||'').trim(),createdAt:new Date().toLocaleString('ru-RU')});
  save(data);closeModal();render();
 });
 list.addEventListener('click',function(e){
  const btn=e.target.closest('button[data-act]');if(!btn)return;
  const id=btn.getAttribute('data-id');const data=load();const item=data.find(x=>String(x.id)===id);if(!item)return;
  if(btn.getAttribute('data-act')==='delete'){
   if(confirm('Удалить «'+item.name+'»?')){save(data.filter(x=>String(x.id)!==id));render()}return;
  }
  alert('Схема: '+item.name+'\nРаздел: '+(item.sectionLabel||item.section)+'\n\nОписание: '+(item.description||'—')+'\n\nЗаметки: '+(item.notes||'—'));
 });
 render();
})();
