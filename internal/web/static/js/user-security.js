(() => {
  'use strict';
  const root = document.querySelector('[data-user-security]');
  if (!root) return;
  root.querySelector('nav a[href="/users/security-dashboard"]')?.setAttribute('aria-current','page');
  const get = name => root.querySelector('[data-' + name + ']');
  const settings = get('security-settings');
  const notice = get('security-notice');
  const category = get('security-category');
  const search = get('security-search');
  const previous = get('security-prev');
  const next = get('security-next');
  const canUnlock = root.dataset.unlock === 'true';
  const labels = {
    total:'Все пользователи',locked:'Заблокированы',expired:'Пароль истёк',expiring:'Скоро истекает',
    mustChange:'Требуется смена',never:'Бессрочный пароль',inactive:'Давно не входили',
    noLogin:'Нет отметок входа',disabled:'Отключены',unknown:'Неполные данные'
  };
  if (root.dataset.admin === 'true') {
    labels.admins = 'Администраторы домена';
    labels.laps = 'Без актуального LAPS';
  }
  const passwords = {expired:'Истёк',expiring:'Истекает',mustChange:'Требуется смена',valid:'Действует',never:'Бессрочный',unknown:'Нет данных'};
  const laps = {expired:'Истёк',pending:'Ожидает смены',missing:'Нет срока',unknown:'Некорректная дата'};
  const cards = new Map();
  let report, page = 0, busy = false;
  const size = 50;
  function make(tag,text) {
    const element = document.createElement(tag);
    element.textContent = text;
    return element;
  }
  const date = value => value ? new Date(value).toLocaleString('ru-RU') : '—';
  for (const [key,label] of Object.entries(labels)) {
    const card = make('button','');
    card.dataset.category = key;
    card.append(make('span',label),make('strong','—'));
    card.addEventListener('click',() => {
      category.value = key;
      search.value = '';
      resetPage();
    });
    cards.set(key,card);
    get('cards').append(card);
    category.add(new Option(label,key));
  }
  function selected() {
    if (!report) return [];
    const key = category.value;
    const q = search.value.trim().toLowerCase();
    if (key === 'laps') return (report.computers || []).filter(r => (r.name+' '+r.dns).toLowerCase().includes(q));
    return report.rows.filter(r => r.categories.includes(key) && (r.login+' '+r.name).toLowerCase().includes(q));
  }
  function values(row) {
    if (category.value === 'laps') return [row.name,row.dns,laps[row.state],date(row.expired)];
    const state = row.enabled == null ? 'Нет данных' : row.enabled ? 'Включён' : 'Отключён';
    const lock = row.lockout === 'locked' ? 'Да · '+date(row.lockedAt) : row.lockout === 'clear' ? 'Нет' : 'Нет данных';
    const days = row.password === 'expiring' ? ' · '+row.daysLeft+' дн.' : '';
    return [row.login,row.name,state,passwords[row.password]+days,date(row.expiresAt),date(row.lastLogon),row.badPasswords ?? '—',date(row.badPasswordAt),lock];
  }
  function headers() {
    return category.value === 'laps' ? ['Компьютер','DNS','LAPS','Последний срок'] :
      ['Логин','Имя','Состояние','Пароль','Действует до','Последний вход','Ошибок','Последняя ошибка','Блокировка'];
  }
  function link(label,url) {
    const a = make('a',label);
    a.href = url;
    return a;
  }
  function render() {
    for (const [key,card] of cards) {
      const unavailable = !report || report.warnings?.[key];
      card.querySelector('strong').textContent = unavailable ? '—' : report.counts?.[key] ?? 0;
      card.disabled = !!unavailable;
      card.setAttribute('aria-pressed',String(key === category.value));
      category.querySelector('option[value="'+key+'"]').disabled = !!unavailable;
    }
    const list = selected();
    page = Math.max(0,Math.min(page,Math.ceil(list.length/size)-1));
    const offset = page*size;
    const body = get('security-rows');
    body.replaceChildren();
    get('columns').replaceChildren(...headers().concat('Действия').map(h => make('th',h)));
    for (const row of list.slice(offset,offset+size)) {
      const tr = make('tr','');
      const cells = values(row).map(v => make('td',v));
      const actions = make('td','');
      const computer = category.value === 'laps';
      const name = encodeURIComponent(computer ? row.name : row.login);
      cells[0].replaceChildren(link(row.login || row.name,(computer ? '/computers' : '/users')+'?q='+name+'&object='+name));
      if (computer) actions.append(link('Управление LAPS','/computers/laps?computer='+name));
      else if (canUnlock) {
        if (root.dataset.admin === 'true') actions.append(link('Сводка','/control/person?login='+name));
        actions.append(link('Диагностика','/users/lockouts?login='+name));
        if (row.lockout === 'locked' && row.revision) {
          const button = make('button','Разблокировать');
          button.disabled = busy;
          button.onclick = () => unlock(row);
          actions.append(' ',button);
        }
      } else actions.append(link('Карточка',cells[0].firstChild.href));
      tr.append(...cells,actions);
      body.append(tr);
    }
    if (!list.length && report) {
      const tr = make('tr','');
      const td = make('td','Нет совпадений');
      td.colSpan = headers().length+1;
      tr.append(td);
      body.append(tr);
    }
    get('security-range').textContent = list.length ? (offset+1)+'–'+Math.min(offset+size,list.length)+' из '+list.length : '0';
    previous.disabled = busy || !page;
    next.disabled = busy || offset+size >= list.length;
    for (const button of root.querySelectorAll('[data-export]')) button.disabled = busy || !list.length;
    settings.querySelector('button').disabled = busy;
  }
  function resetPage() { page = 0; render(); }
  function download(format) {
    const list = selected();
    const csv = value => '"'+String(value).replace(/^[\s]*[=+@-]/,"'$&").replaceAll('"','""')+'"';
    const text = format === 'csv' ? '\uFEFF'+[headers(),...list.map(values)].map(line => line.map(csv).join(';')).join('\r\n') :
      list.map(({revision,...row}) => JSON.stringify(row)).join('\n')+'\n';
    const url = URL.createObjectURL(new Blob([text],{type: format==='csv'?'text/csv;charset=utf-8':'application/x-ndjson'}));
    const a = link('',url);
    a.download = 'sambaadm-'+category.value+'.'+format;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  }
  async function request(url,body) {
    const response = await fetch('/api/v1'+url,body ? {
      method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':document.querySelector('meta[name=csrf-token]').content},
      body:JSON.stringify(body)
    } : {});
    const result = await response.json();
    if (!response.ok) throw Error(result.error || 'Ошибка запроса');
    return result;
  }
  async function refresh(success) {
    busy = true;
    render();
    notice.classList.remove('error');
    notice.textContent = 'Чтение каталога…';
    try {
      const params = new URLSearchParams(new FormData(settings));
      params.set('scope','domain');
      report = await request('/user-security?'+params);
      if (report.warnings?.[category.value]) category.value = 'total';
      cards.get('expiring').firstChild.textContent = 'Истекает за '+report.days+' дн.';
      cards.get('inactive').firstChild.textContent = 'Без входа более '+report.inactiveDays+' дн.';
      get('security-controller').textContent = 'DC: '+report.controller+' · Проверено: '+date(report.observedAt);
      notice.textContent = [success,...Object.values(report.warnings || {})].filter(Boolean).join(' · ');
    } catch (error) {
      report = null;
      get('security-controller').textContent = '';
      notice.textContent = error.message;
      notice.classList.add('error');
    } finally { busy = false; render(); }
  }
  async function unlock(row) {
    if (busy || !confirm('Снять блокировку '+row.login+'?')) return;
    busy = true;
    render();
    try {
      await request('/users/'+encodeURIComponent(row.login)+'/unlock',{revision:row.revision,confirm:true});
      await refresh('Блокировка '+row.login+' снята и проверена контроллером.');
    } catch (error) {
      await refresh();
      notice.classList.add('error');
      notice.textContent = error.message;
    }
  }
  settings.onsubmit = event => { event.preventDefault(); if (!busy) {page = 0; refresh();} };
  category.onchange = resetPage;
  search.oninput = resetPage;
  previous.onclick = () => { page--; render(); };
  next.onclick = () => { page++; render(); };
  for (const button of root.querySelectorAll('[data-export]')) button.onclick = () => download(button.dataset.export);
  refresh();
})();
