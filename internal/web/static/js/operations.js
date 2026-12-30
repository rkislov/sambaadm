(() => {
  'use strict';
  const root = document.querySelector('[data-operations]');
  if (!root) return;
  const section = root.dataset.operations;
  root.querySelector('nav a[href="/operations/'+section+'"]')?.setAttribute('aria-current','page');
  const $ = id => root.querySelector('#'+id);
  const el = (tag,text='') => {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  };
  const date = t => t && !t.startsWith('0001') ? new Date(t).toLocaleString('ru-RU') : '—';
  const pct = n => n == null ? '—' : Math.round(n)+'%';
  const status = (msg,bad=false) => {
    $('notice').textContent = msg;
    $('notice').classList.toggle('error',bad);
  };
  let busy = false;
  async function request(body) {
    const response = await fetch('/api/v1/operations/'+section,body ? {
      method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':document.querySelector('meta[name=csrf-token]').content},
      body:JSON.stringify(body)
    } : {});
    if (!response.headers.get('Content-Type')?.includes('application/json')) throw Error('Проверьте сессию и доступ к серверу');
    const data = await response.json();
    if (!response.ok) throw Error(data.error || 'Запрос не выполнен');
    return data;
  }
  async function run(fn) {
    if (busy) return;
    busy = true;
    root.setAttribute('aria-busy','true');
    status('Выполняется запрос…');
    try {status(await fn() || '');}
    catch (e) {status(e.message,true); $('notice').scrollIntoView({block:'center'});}
    finally {busy=false;root.removeAttribute('aria-busy');}
  }
  function table(columns,rows) {
    const panel=el('div'), t=el('table');
    panel.className='console-table-panel';
    const head=t.createTHead().insertRow();
    columns.forEach(x=>head.append(el('th',x)));
    const body=t.createTBody();
    for (const row of rows) {
      const tr=body.insertRow();
      row.forEach(x=>tr.insertCell().append(x ?? '—'));
    }
    panel.append(t);
    if (!rows.length) panel.append(el('p','Нет записей'));
    return panel;
  }
  function csv(rows) {
    const quote = value => {
      const s=String(value ?? '');
      return '"'+(/^[\s]*[=+@-]|^[\t\r\n]/.test(s)?"'":'')+s.replaceAll('"','""')+'"';
    };
    const blob=new Blob(['\uFEFF',rows.map(row=>row.map(quote).join(';')).join('\r\n')],{type:'text/csv;charset=utf-8'});
    const link=el('a');
    link.href=URL.createObjectURL(blob);
    link.download=section+'.csv';
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  }
  function check(parent,key,label,checked) {
    const item=el('label'), box=el('input');
    box.type='checkbox';box.value=key;box.checked=checked;
    item.append(box,' '+label);
    parent.append(item);
  }
  const checked=id=>Array.from($(id).querySelectorAll('input:checked'),x=>x.value);
  const options=(id,list)=>$(id).replaceChildren(...list.map(s=>new Option(s,s)));
  const units=items=>(items || []).map(x=>(x.unit || x.id)+' · '+x.state).join('\n') || 'Нет данных';
  function details(title,text) {
    const d=el('details');
    d.append(el('summary',title),el('pre',text));
    return d;
  }
  function chart(data) {
    const c=$('chart'),ctx=c.getContext('2d'), end=Date.parse(data.At);
    const span=Number($('period').value)*86400000;
    const points=(data.Trends?.[$('dc').value] || []).filter(p=>p.time>=end-span);
    c.hidden=!points.length;
    $('legend').textContent=points.length ? 'CPU · зелёный, память · синий, диск · оранжевый. Замеров: '+points.length : 'Пока нет замеров за этот период';
    if (!points.length) return;
    ctx.clearRect(0,0,c.width,c.height);
    ctx.font='14px sans-serif';ctx.fillStyle='#66758a';ctx.strokeStyle='#cfd8df';ctx.lineWidth=1;
    for (const y of [0,50,100]) {
      ctx.fillText(y+'%',2,21+1.9*(100-y));
      ctx.beginPath();ctx.moveTo(50,16+1.9*(100-y));ctx.lineTo(1070,16+1.9*(100-y));ctx.stroke();
    }
    for (let i=0;i<5;i++)ctx.fillText(new Date(end-span+span*i/4).toLocaleString('ru-RU',{day:'numeric',month:'numeric',hour:'2-digit',minute:'2-digit'}),50+i*228,232);
    for(const [field,color] of [['cpu','#008375'],['memory','#2961c8'],['disk','#c36519']]){
      ctx.strokeStyle=color;ctx.fillStyle=color;ctx.lineWidth=2;ctx.beginPath();
      let previous=0;
      for(const p of points){
        if(p[field]==null){previous=0;continue;}
        const x=1070-1020*(end-p.time)/span,y=206-1.9*p[field];
        if(p.time-previous>600000)ctx.moveTo(x,y);else ctx.lineTo(x,y);
        ctx.fillRect(x-1,y-1,3,3);
        previous=p.time;
      }
      ctx.stroke();
    }
  }
  function health(data) {
    const nodes=data.Nodes || [],box=$('snapshot');
    const state=ok=>{
      const tag=el('span',ok?'Да':'Нет');
      tag.className=ok?'ops-ok':'ops-bad';
      return tag;
    };
    const hashes=new Set(nodes.map(n=>n.SYSVOL).filter(Boolean));
    const repl={healthy:'В норме',degraded:'Ошибка',unknown:'Нет данных',unverified:'Не проверено','no-partners':'Нет партнёров'};
    box.replaceChildren(el('p','Мониторинг '+(data.Settings.Enabled?'включён':'выключен')+' · Последняя полная копия '+date(data.Backup)));
    (data.Warnings || []).forEach(w=>box.append(el('p',w)));
    if (hashes.size>1) box.append(el('strong','Версии политик SYSVOL различаются'));
    box.append(table(['Контроллер','Репликация','GPT.INI','DNS','Kerberos','LDAP','LDAPS','Сертификат до','Сдвиг','Helper'],nodes.map(n=>[
      n.Node,repl[n.Replication],n.SYSVOL.slice(0,10)||'—',state(n.DNS),state(n.Kerberos),state(n.LDAP),state(n.LDAPS),date(n.Certificate),n.Drift==null?'—':n.Drift+' мс',n.Helper||'Недоступен'
    ])),el('p','DNS проверяется A-запросом к DC, Kerberos и LDAP — по TCP, LDAPS — с проверкой доверия. GPT.INI отражает версии политик, без сравнения остальных файлов. Сдвиг времени относительно панели приблизительный.'));
    box.append(table(['Узел','CPU','RAM','Диск','Службы'],nodes.map(n=>[n.Node,pct(n.Sample.cpu),pct(n.Sample.memory),pct(n.Sample.disk),details('Состояние systemd',units(n.Units))])));
    box.append(table(['Роль FSMO','Владелец'],(data.Roles || []).map(r=>[r.role,r.owner])));
    const selected=$('dc').value;
    options('dc',nodes.map(n=>n.Node));
    if(nodes.some(n=>n.Node===selected))$('dc').value=selected;
    $('dc').onchange=$('period').onchange=()=>chart(data);
    chart(data);
    return date(data.At)==='—'?'Выполните первую проверку':'Последняя проверка · '+date(data.At);
  }
  function alerts(data) {
    const form=$('settings'),cfg=data.Settings;
    form.elements.Enabled.checked=cfg.Enabled;
    form.elements.Days.value=cfg.Days;
    form.elements.Email.value=cfg.Email;
    $('channels').replaceChildren();
    for(const [id,name] of Object.entries({email:'Email',telegram:'Telegram',webhook:'Webhook',zabbix:'Zabbix',syslog:'Syslog',cef:'SIEM · CEF через Syslog', 'cef-tls':'SIEM · CEF через Syslog TLS','json-tls':'SIEM · JSON через Syslog TLS'}))check($('channels'),id,name,cfg.Channels?.includes(id));
    const rows=(data.Events || []).slice().reverse().map(e=>[date(e.At),e.Message,Object.entries(e.Delivery || {}).map(row=>row.join(' · ')).join(', ') || 'Локально']);
    $('events').replaceChildren(table(['Дата','Событие','Сводка'],rows));
    form.onsubmit=e=>{
      e.preventDefault();
      const Settings={Enabled:form.elements.Enabled.checked,Days:Number(form.elements.Days.value),Email:form.elements.Email.value,Channels:checked('channels')};
      if(Settings.Enabled&&Settings.Channels.length&&!confirm('Включить отправку событий по выбранным каналам?'))return;
      run(async()=>{alerts(await request({Action:'save',Settings,Confirm:true}));return 'Настройки сохранены';});
    };
  }
  function changes(entries) {
    const columns=['Время','Автор','Объект','Поле','Было','Стало'];
    let target='';
    function render() {
      const q=$('query').value.toLowerCase(),rows=[],file=[columns];
      for (const item of entries) {
        if(target&&item.Target!==target)continue;
        const fields=[...(item.Changes || [])];
        if(item.Partial)fields.push({Field:'Часть значений не сохранена',Before:'',After:''});
        for (const c of fields) {
          const values=[date(item.Time),item.Actor,item.Target,c.Field,c.Before,c.After];
          if (!values.join(' ').toLowerCase().includes(q))continue;
          file.push(values);
          const object=el('button',item.Target);
          object.onclick=()=>{target=item.Target;$('query').value='';render();};
          const undo=el('button','Вернуть изменения');
          undo.onclick=()=>{
            const fields=item.Changes.map(f=>f.Field+' → '+(f.Before||'очистить')).join('\n');
            if(confirm('Вернуть весь профиль из этой операции для '+item.Target+'?\n'+fields))run(async()=>{
              await request({Action:'restore',ID:item.ID,Confirm:true});
              changes(await request());return 'Изменения профиля восстановлены';
            });
          };
          values[2]=object;values.push(item.Restore?undo:'—');rows.push(values);
        }
      }
      $('history').replaceChildren(el('p',(target?target+' · ':'')+'Изменений полей: '+rows.length),table([...columns,'Действия'],rows));
      $('csv').onclick=()=>csv(file);
    }
    $('query').oninput=render;
    $('clear').onclick=()=>{target='';$('query').value='';render();};
    render();
  }
  function linux(data) {
    const opts=data.Options;
    for(const n of data.Nodes)check($('nodes'),n,n,false);
    options('unit',opts.service);options('verb',opts.action);
    const invalidate=()=>{$('apply').hidden=true;$('preview').replaceChildren();};
    $('select').onclick=()=>{
      const all=$('nodes').querySelectorAll('input'),on=checked('nodes').length!==all.length;
      all.forEach(box=>box.checked=on);invalidate();
    };
    $('nodes').onchange=$('task').oninput=invalidate;
    $('action').onchange=()=>{
      const action=$('action').value;
      options('target',opts[action] || []);
      $('targetLabel').hidden=!opts[action];$('verbLabel').hidden=action!=='service';
      $('valueLabel').hidden=!!opts[action];$('value').value='';
      $('hint').textContent=({profile:'Открытые параметры без секретов, /etc/sambaadm-managed/profile.conf, права 0644',station:'Только рабочие станции. Перезагрузка и выключение прерывают сеансы.',time:'По одному источнику на строку, например server ntp.example.org iburst. Служба будет перезапущена.',ssh:'Один открытый ключ ssh-ed25519. Пустое поле удалит управляемый ключ.',ca:'Доверенный корневой сертификат PEM. Сверьте его отпечаток до применения.',banner:'Текст приветствия для /etc/sambaadm-managed/issue'})[action]||'';
    };
    $('action').onchange();
    $('inventory').onclick=()=>run(async()=>{
      const result=await request({Action:'inventory',Nodes:checked('nodes')});
      function report(){
        const pkg=$('package').value.trim(),unit=$('unit').value;
        const header=['Узел','ОС','CPU','RAM, ГиБ','Свободно / всего на корневом разделе, ГиБ','Пакет '+pkg,'Служба '+unit,'Групповые политики','Серийный номер','Сеансы','Локальные администраторы','Температура','Нагрузка','Занято RAM','SMART'];
        const rows=result.Rows.map(({Node,Result:r,Error:err})=>[
          Node,err||r.OS,r.CPU,r.RAM?(r.RAM/2**30).toFixed(1):'—',r.Disk?(r.FreeDisk/2**30).toFixed(1)+' / '+(r.Disk/2**30).toFixed(1):'—',r.Packages?.length&&pkg?(r.Packages.find(p=>p.startsWith(pkg+' '))||'Отсутствует'):'Нет данных',
          r.Units?.find(u=>u.unit===unit)?.state||'Нет данных',r.Policy,r.Serial,r.Sessions,r.Admins?.join(', '),r.Thermal?.join(', '),r.Load,r.Memory,r.SMART?.join(', ')
        ]);
        $('csv').disabled=false;$('csv').onclick=()=>csv([header,...rows]);
        header.push('Соответствие пакета и службы');
        for (const row of rows) {
          const result = row[5]==='Отсутствует' || ['failed','inactive','absent'].includes(row[6]) ? 'Отклонение'
            : row[5]!=='Нет данных' && row[6]==='active' ? 'Да' : 'Недостаточно данных';
          row.push(result);
        }
        $('report').replaceChildren(table(header,rows));
        for (const row of result.Rows)if(!row.Error)$('report').append(details(row.Node+' · службы и пакеты',units(row.Result.Units)+'\n'+(row.Result.Packages || []).join('\n')));
      }
      $('package').oninput=$('unit').onchange=report;
      report();return 'Инвентаризация завершена';
    });
    function results(out) {
      $('preview').replaceChildren(...out.Rows.map(row=>el('pre',row.Node+'\n'+(row.Error||row.Result.Summary))));
    }
    const task=()=>({Action:$('action').value,Target:$('target').value,Value:$('action').value==='service'?$('verb').value:$('value').value});
    $('task').onsubmit=e=>{
      e.preventDefault();invalidate();
      run(async()=>{
        const body={Action:'plan',Task:task(),Nodes:checked('nodes')};
        const plan=await request(body);
        if(JSON.stringify(body.Task)!==JSON.stringify(task())||String(body.Nodes)!==String(checked('nodes')))return 'Параметры изменились, повторите просмотр';
        results(plan);
        $('apply').hidden=!plan.ID;
        $('apply').onclick=()=>{
          if(!confirm('Применить изменения на узлах '+body.Nodes.join(', ')+'?'))return;
          run(async()=>{
            invalidate();
            const out=await request({Action:'apply',Confirm:true,ID:plan.ID});
            results(out);return 'Операция завершена. Ошибок: '+out.Rows.filter(r=>r.Error).length;
          });
        };
        return plan.ID?'Проверьте план перед применением':'План не создан. Проверьте результаты на узлах';
      });
    };
    return data.Nodes.length?'':'Подключите helper хотя бы на одном узле';
  }
  if(section==='health')$('scan').onclick=()=>run(async()=>health(await request({Action:'scan'})));
  run(async()=>({health,alerts,changes,linux})[section](await request()));
})();
