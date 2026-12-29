/* SSH credentials are submitted once; only sanitized job status is retained. */
(function(){'use strict';const root=document.querySelector('[data-helper-install]');if(!root)return;const csrf=document.querySelector('meta[name=csrf-token]')?.content,notice=root.querySelector('[data-install-notice]'),controllers=root.querySelector('[data-install-controllers]'),planForm=root.querySelector('[data-install-plan]'),credentials=root.querySelector('[data-install-credentials]'),keys=root.querySelector('[data-install-keys]'),jobs=root.querySelector('[data-install-jobs]'),packages=root.querySelector('[data-install-packages]');let plan=null,busy=false,timer,activeID='';
 const make=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;};const names={skipped:'Пропущен',ready:'Готов к установке',connecting:'Подключение SSH',copying:'Копирование RPM',installing:'Установка пакета',registering:'Регистрация',verifying:'Проверка связи',complete:'Готово',failed:'Ошибка',partial:'Часть узлов установлена',running:'Установка выполняется',interrupted:'Установка прервана'};
 async function api(body){const response=await fetch('/api/v1/helper-install'+(body?'':'?'+new URLSearchParams({page:historyPage,pageSize:historySize})),{method:body?'POST':'GET',headers:body?{'Content-Type':'application/json','X-CSRF-Token':csrf}:{},body:body?JSON.stringify(body):undefined,credentials:'same-origin'});const result=await response.json();if(!response.ok)throw Error(result.error||'Ошибка запроса');return result;}
 const say=(text,error=false)=>{notice.textContent=text;notice.classList.toggle('error',error);notice.setAttribute('role',error?'alert':'status');};
 function selectPlan(value) {
   if(value.status==='ready'&&Date.now()-Date.parse(value.created)>15*60*1000) {
     say('План истёк. Нажмите «Проверить SSH», чтобы создать новый план.',true);
     notice.scrollIntoView({block:'center'});
     return;
   }
   if(plan?.id!==value.id) {
     const username=fields.user.value,authMethod=fields.authMethod.value;
     credentials.reset();
     fields.user.value=username;
     fields.authMethod.value=authMethod;
   }
   plan=value;
   fields.replace.closest('details').hidden = Boolean(value.target);
   if (value.target) fields.replace.checked = false;
   submitInstall.textContent = value.target ? 'Обновить до ' + value.target : 'Установить и привязать';
   activeID=value.id;
   opened.set(value.id,true);
   keys.replaceChildren(make('h3','Проверьте ключи SSH'));
   for(const node of value.nodes) {
     const row=make('article',undefined,'helper-install-key');
     row.append(make('strong',node.node),make('code',node.fingerprint||node.error));
     keys.append(row);
   }
   if(!value.nodes.some(n=>n.phase==='ready'&&n.fingerprint)) {
     credentials.hidden=true;
     say('Ни один сервер не доступен по SSH. Проверьте адреса, порт и соединение.',true);
     return;
   }
   credentials.hidden=false;
   updateAuthFields();
   say(value.target ? 'Сверьте отпечатки SSH и подтвердите последовательное обновление до ' + value.target : 'План открыт. Сверьте отпечатки, укажите учётные данные и нажмите «Установить и привязать».');
   fields.user.focus({preventScroll:true});
   keys.scrollIntoView({block:'start'});
 }
 const opened=new Map(),logPages=new Map();let historyPage=1,historySize=10,historyPages=1,refreshID=0;
 const pager=make('nav',undefined,'helper-history-pager');pager.setAttribute('aria-label','Страницы журнала установки');
 const previous=make('button','Назад'),next=make('button','Далее'),pageInfo=make('span'),size=make('select');previous.type=next.type='button';size.setAttribute('aria-label','Заданий на странице');for(const n of[5,10,20,50]){const o=make('option',String(n));o.value=String(n);size.append(o);}size.value=String(historySize);pager.append(previous,pageInfo,next,make('span','На странице:'),size);jobs.after(pager);
 previous.addEventListener('click',()=>{if(historyPage>1){historyPage--;refresh();}});next.addEventListener('click',()=>{if(historyPage<historyPages){historyPage++;refresh();}});size.addEventListener('change',()=>{historySize=Number(size.value);historyPage=1;refresh();});
 function render(list){const focused=document.activeElement,restoreKey=focused?.dataset.logKey,restoreAction=focused?.dataset.logAction;jobs.replaceChildren();if(!list.length)jobs.append(make('p','Заданий пока нет','muted'));
 for(const job of list){const expired=job.status==='ready'&&Date.now()-Date.parse(job.created)>15*60*1000;const card=make('details',undefined,'helper-install-job');card.open=opened.has(job.id)?opened.get(job.id):job.id===activeID||['running','partial','failed'].includes(job.status);card.addEventListener('toggle',()=>opened.set(job.id,card.open));const summary=make('summary',(job.target?'Обновление до '+job.target+' · ':'')+new Date(job.created).toLocaleString('ru-RU')+' · '+(expired?'План истёк':names[job.status]||job.status));card.append(summary);
 for(const node of job.nodes){const line=make('section');line.append(make('h4',node.node+' · '+(names[node.phase]||node.phase)));if(node.error)line.append(make('p',node.error,'error'));const rows=node.logs||[],key=job.id+':'+node.node,log=make('pre',undefined,'helper-install-log'),controls=make('nav',undefined,'helper-log-pager');log.setAttribute('aria-label','Журнал установки '+node.node);controls.setAttribute('aria-label','Строки журнала '+node.node);
 let state=logPages.get(key);if(!state){state={page:1,size:50,follow:job.status==='running'};logPages.set(key,state);}const back=make('button','Предыдущие строки'),forward=make('button','Следующие строки'),last=make('button','К последним строкам'),label=make('span'),count=make('select');back.type=forward.type=last.type='button';count.setAttribute('aria-label','Строк на странице · '+node.node);for(const n of[25,50,100]){const o=make('option',String(n));o.value=String(n);count.append(o);}count.value=String(state.size);
 function draw(){const pages=Math.max(1,Math.ceil(rows.length/state.size));if(state.follow)state.page=pages;state.page=Math.max(1,Math.min(pages,state.page));const start=(state.page-1)*state.size;log.textContent=rows.slice(start,start+state.size).join('\n')||'Записей пока нет';label.textContent='Строки '+(rows.length?start+1:0)+'–'+Math.min(start+state.size,rows.length)+' из '+rows.length+' · '+state.page+' / '+pages;back.disabled=state.page===1;forward.disabled=state.page===pages;last.disabled=state.page===pages;controls.hidden=rows.length<=25;}
 back.addEventListener('click',()=>{state.follow=false;state.page--;draw();});forward.addEventListener('click',()=>{state.follow=false;state.page++;draw();});last.addEventListener('click',()=>{state.follow=true;draw();});count.addEventListener('change',()=>{const first=(state.page-1)*state.size;state.size=Number(count.value);state.page=Math.floor(first/state.size)+1;state.follow=false;draw();});
 for(const [control,action]of[[back,'previous'],[forward,'next'],[last,'last'],[count,'size']]){control.dataset.logKey=key;control.dataset.logAction=action;}controls.append(back,label,forward,last,count);draw();line.append(log,controls);card.append(line);}
 if(job.status==='ready'&&!expired){const proceed=make('button','Продолжить установку');proceed.type='button';proceed.addEventListener('click',()=>{if(!busy)selectPlan(job);});card.append(proceed);}jobs.append(card);}
 if(restoreKey){const control=[...jobs.querySelectorAll('[data-log-key]')].find(e=>e.dataset.logKey===restoreKey&&e.dataset.logAction===restoreAction);if(control&&!control.disabled)control.focus({preventScroll:true});}}
 async function refresh(){const id=++refreshID;clearTimeout(timer);try{const result=await api();if(id!==refreshID)return;packages.textContent='Версия '+result.version+'. Пакеты: '+Object.entries(result.packages).filter(([,ready])=>ready).map(([arch])=>arch).join(', ');historyPage=result.page||historyPage;historyPages=result.pages||1;const total=result.total??result.jobs?.length??0;pageInfo.textContent='Страница '+historyPage+' из '+historyPages+' · Заданий: '+total;previous.disabled=historyPage<=1;next.disabled=historyPage>=historyPages;pager.hidden=total<=5;render(result.jobs||[]);if(result.running??result.jobs?.some(j=>j.status==='running'))timer=setTimeout(refresh,2000);}catch(e){if(id===refreshID)say(e.message,true);}}
 const params = new URLSearchParams(location.search);
 const updateOnly = params.get('mode') === 'update';
 let stationOU='';
 if(!updateOnly){
 const panel=make('details'),label=make('label','DN подразделения'),ou=make('input'),find=make('button','Найти рабочие станции'),reset=make('button','Вернуться к контроллерам');
 find.type=reset.type='button';
 label.append(ou);
 panel.append(make('summary','Установка на рабочие станции из OU'),label,find,reset);
 controllers.before(panel);
 find.onclick=async()=>{
 const dn=ou.value.trim();
 if(!dn||busy)return;
 try{
 const data=await api({action:'stations',ou:dn});
 stationOU=dn;
 planForm.elements.newNode.value='';
 controllers.replaceChildren();
 for(const name of data.names||[]){
 const item=make('label',undefined,'helper-install-controller'),box=make('input');
 box.type='checkbox';box.value=name;item.append(box,make('strong',name));controllers.append(item);
 }
 say('Разрешено рабочих станций · '+(data.names?.length||0)+' · '+dn+'. Выберите до 16 узлов и проверьте SSH.');
 planForm.dispatchEvent(new Event('change'));
 }catch(e){say(e.message,true)}
 };
 reset.onclick=()=>{stationOU='';controllers.replaceChildren();loadNodes().catch(e=>say(e.message,true))};
 }
 planForm.addEventListener('submit', async event => {
   event.preventDefault();
   if (busy) return;
   if (updateOnly) {
     plan = null;
     credentials.hidden = true;
     credentials.reset();
     keys.replaceChildren();
   }
   const newNode = updateOnly ? '' : planForm.elements.newNode.value.trim().toLowerCase();
   const nodes = newNode ? [newNode] : Array.from(controllers.querySelectorAll('input:checked'), input => input.value);
   if (!nodes.length || nodes.length > 16) {
     say('Выберите от 1 до 16 серверов.', true);
     return;
   }
   const button = planForm.querySelector('button[type=submit]');
   busy = true;
   button.disabled = true;
   say('Получение ключей SSH выбранных серверов…');
   try {
     const input = {action: 'probe', nodes, port: Number(planForm.elements.port.value) || 22};
     if (updateOnly) input.updateOnly = true;
     if (newNode) input.newNode = newNode;else if(stationOU)input.ou=stationOU;
     const result = await api(input);
     historyPage = 1;
     await refresh();
     if (updateOnly && result.status !== 'ready') {
       say('Проверьте журнал SSH. Для обновления нужны ключи всех выбранных узлов.', true);
       return;
     }
     selectPlan(result);
   } catch (error) {
     say(error.message, true);
   } finally {
     busy = false;
     button.disabled = false;
     updateAuthFields();
   }
 });
 const fields=credentials.elements;
 const submitInstall=credentials.querySelector('button[type=submit]');
 const keyHTTPSNotice=credentials.querySelector('#helper-key-https');
 function updateAuthFields() {
   const useKey=fields.authMethod.value==='key';
   const keyBlocked=useKey&&location.protocol!=='https:';
   const useSu=fields.user.value.trim()!=='root';
   for(const [field, visible, enabled] of [
     [fields.password,!useKey,!useKey],
     [fields.privateKey,useKey,useKey&&!keyBlocked],
     [fields.passphrase,useKey,useKey&&!keyBlocked],
     [fields.rootPassword,useSu,useSu],
   ]) {
     field.closest('label').hidden=!visible;
     field.disabled=!enabled;
     if(!enabled)field.value='';
   }
   fields.password.required=!useKey;
   fields.privateKey.required=useKey&&!keyBlocked;
   fields.rootPassword.required=useSu;
   keyHTTPSNotice.hidden=!keyBlocked;
   submitInstall.disabled=busy||keyBlocked;
 }
 fields.authMethod.addEventListener('change',updateAuthFields);
 fields.user.addEventListener('input',updateAuthFields);
 credentials.addEventListener('submit',async e=>{
   e.preventDefault();
   if(busy||!plan||submitInstall.disabled||!credentials.reportValidity())return;
   busy=true;
   submitInstall.disabled=true;
   const input={action:'start',id:plan.id,user:fields.user.value.trim(),rootPassword:fields.rootPassword.value,replace:fields.replace.checked,confirm:fields.confirm.checked};
   try {
     if(fields.authMethod.value==='key') {
       const file=fields.privateKey.files[0];
       if(location.protocol!=='https:')throw Error('Откройте панель по HTTPS для загрузки ключа.');
       if(!file||file.size>32*1024)throw Error('Выберите файл закрытого SSH-ключа размером до 32 КиБ.');
       input.privateKey=await file.text();
       if(!input.privateKey.trim())throw Error('Выберите файл закрытого SSH-ключа.');
       input.passphrase=fields.passphrase.value;
     } else {
       input.password=fields.password.value;
     }
     await api(input);
     credentials.reset();
     updateAuthFields();
     credentials.hidden=true;
     keys.replaceChildren();
     plan=null;
     say('Установка начата. Журнал обновляется автоматически.');
     await refresh();
   } catch(e) {
     say(e.message,true);
   } finally {
     for(const name of ['password','rootPassword','privateKey','passphrase']) {
       delete input[name];
       fields[name].value='';
     }
     busy=false;
     updateAuthFields();
   }
 });
 root.querySelector('[data-install-upload]').addEventListener('submit',async e=>{e.preventDefault();const form=e.currentTarget;if(!form.reportValidity())return;const button=form.querySelector('button');button.disabled=true;try{const response=await fetch('/api/v1/helper-install/package',{method:'POST',headers:{'X-CSRF-Token':csrf},body:new FormData(form),credentials:'same-origin'});const result=await response.json();if(!response.ok)throw Error(result.error||'Не удалось загрузить пакет');say('Пакет добавлен: '+result.name);form.reset();await refresh();}catch(e){say(e.message,true);}finally{button.disabled=false;}});
 root.querySelector('[data-install-select-all]').addEventListener('click',()=>{const boxes=[...controllers.querySelectorAll('input')],all=boxes.every(e=>e.checked);boxes.forEach(e=>e.checked=!all);});
 async function loadNodes() {
   const selected = new Set(params.getAll('node').map(name => name.toLowerCase()));
   let nodes;
   if (updateOnly) {
     root.querySelector('h2').textContent = 'Обновление зарегистрированных helper';
     root.querySelector('p.muted').textContent = 'Проверьте SSH и подтвердите отпечатки всех узлов. Привязка сохранится. Перед обновлением каждого узла мастер подготовит RPM для отката.';
     planForm.querySelector('h3').textContent = 'Узлы из центра обновлений';
     planForm.elements.newNode.closest('details').hidden = true;
     nodes = Array.from(selected, dns => ({dns}));
     if (!nodes.length) throw Error('Выберите узлы в центре обновлений.');
   } else {
     const response = await fetch('/api/v1/sites/controllers',{credentials:'same-origin'});
     nodes = await response.json();
     if (!response.ok) throw Error(nodes.error || 'Не удалось прочитать контроллеры');
     planForm.elements.newNode.value = params.get('newNode') || '';
     if (params.get('newNode')) planForm.elements.newNode.closest('details').open = true;
   }
   controllers.replaceChildren();
   for (const dc of nodes) {
     const label = make('label',undefined,'helper-install-controller');
     const input = make('input');
     input.type = 'checkbox';
     input.value = dc.dns;
     input.checked = selected.has(dc.dns.toLowerCase());
     label.append(input,make('strong',dc.dns));
     if (!updateOnly) label.append(make('span',(dc.rodc?'RODC':'RWDC')+' · '+dc.site,'muted'));
     controllers.append(label);
   }
   await refresh();
 }
 loadNodes().catch(error => say(error.message,true));
 window.addEventListener('pagehide',()=>clearTimeout(timer));
})();
