(function () {
  'use strict';
  const root = document.querySelector('[data-user-security]');
  if (!root) return;
  const settings = root.querySelector('[data-security-settings]');
  const notice = root.querySelector('[data-security-notice]');
  const category = root.querySelector('[data-security-category]');
  const search = root.querySelector('[data-security-search]');
  const rows = root.querySelector('[data-security-rows]');
  const previous = root.querySelector('[data-security-prev]');
  const next = root.querySelector('[data-security-next]');
  const range = root.querySelector('[data-security-range]');
  const canUnlock = root.dataset.unlock === 'true';
  const csrf = document.querySelector('meta[name=csrf-token]')?.content;
  const names = {expired:'Истёк', expiring:'Истекает', mustChange:'Требуется смена', valid:'Действует', never:'Бессрочный', unknown:'Нет данных'};
  let report, page = 0, busy = false;
  const size = 50;
  const make = (tag, text) => {const e=document.createElement(tag);e.textContent=text;return e;};
  const date = value => value ? new Date(value).toLocaleString('ru-RU') : '—';
  function matches(row) {
    const active = row.enabled !== false;
    const match = category.value === 'all' || category.value === 'locked' && row.lockout === 'locked' ||
      category.value === 'unknown' && active && (row.password === 'unknown' || row.lockout === 'unknown' || row.enabled == null) ||
      active && row.password === category.value;
    return match && (row.login+' '+row.name).toLowerCase().includes(search.value.trim().toLowerCase());
  }
  async function request(url, body) {
    const response = await fetch('/api/v1'+url, {method:body?'POST':'GET', credentials:'same-origin',
      headers:body?{'Content-Type':'application/json','X-CSRF-Token':csrf}:{}, body:body?JSON.stringify(body):undefined});
    const result = await response.json();
    if (!response.ok) throw Error(result.error || 'Ошибка запроса');
    return result;
  }
  function render() {
    if (!report) return;
    const selected = report.rows.filter(matches);
    page = Math.min(page, Math.max(0, Math.ceil(selected.length/size)-1));
    rows.replaceChildren();
    for (const row of selected.slice(page*size,(page+1)*size)) {
      const tr = make('tr','');
      const password = (names[row.password] || row.password) + (row.password==='expiring' && row.daysLeft!=null?' · '+row.daysLeft+' дн.':'');
      for (const value of [row.login+(row.enabled===false?' (отключён)':''), row.name, password, date(row.expiresAt),
        row.badPasswords ?? '—', date(row.badPasswordAt), row.lockout==='locked'?'Заблокирован · '+date(row.lockedAt):row.lockout==='clear'?'Нет':'Нет данных']) {
        tr.append(make('td',value));
      }
      if (canUnlock) {
        const td = make('td','');
        const diagnostics = make('a', 'Диагностика');
        diagnostics.href = '/users/lockouts?login=' + encodeURIComponent(row.login);
        td.append(diagnostics, document.createTextNode(" "));
        if (row.lockout === 'locked' && row.revision) {
          const button = make('button','Разблокировать');
          button.type='button';button.disabled=busy;
          button.addEventListener('click',()=>unlock(row));
          td.append(button);
        }
        tr.append(td);
      }
      rows.append(tr);
    }
    if (!selected.length) {
      const tr=make('tr',''),td=make('td','Нет совпадений');td.colSpan=canUnlock?8:7;tr.append(td);rows.append(tr);
    }
    range.textContent=selected.length?((page*size+1)+'–'+Math.min((page+1)*size,selected.length)+' из '+selected.length):'0';
    previous.disabled=busy||page===0;next.disabled=busy||(page+1)*size>=selected.length;
    for (const card of root.querySelectorAll('[data-category]')) {
      card.querySelector('strong').textContent=report[card.dataset.category];
      card.setAttribute('aria-pressed',String(card.dataset.category===category.value));
    }
  }
  async function refresh(success) {
    busy=true;settings.querySelector('button').disabled=true;render();
    notice.classList.remove('error');notice.textContent='Чтение каталога…';
    try {
      report=await request('/user-security?days='+encodeURIComponent(settings.elements.days.value));
      root.querySelector('[data-security-controller]').textContent='DC: '+report.controller+' · Проверено: '+date(report.observedAt)+' · Всего пользователей: '+report.total;
      notice.textContent=success || 'Данные обновлены';
    } catch (error) {
      report=null;rows.replaceChildren();range.textContent='';previous.disabled=next.disabled=true;root.querySelector('[data-security-controller]').textContent='';
      for(const card of root.querySelectorAll('[data-category]')) card.querySelector('strong').textContent='—';
      notice.textContent=error.message;notice.classList.add('error');
    } finally {
      busy=false;settings.querySelector('button').disabled=false;render();
    }
  }
  async function unlock(row) {
    if (busy||!window.confirm('Снять блокировку учётной записи '+row.login+'?')) return;
    busy=true;settings.querySelector('button').disabled=true;render();
    try {
      await request('/users/'+encodeURIComponent(row.login)+'/unlock',{revision:row.revision,confirm:true});
      await refresh('Блокировка '+row.login+' снята и проверена контроллером.');
    } catch (error) {
      await refresh();
      notice.classList.add('error');notice.textContent=error.message;
    } finally {
      busy=false;settings.querySelector('button').disabled=false;render();
    }
  }
  settings.addEventListener('submit',event=>{event.preventDefault();if(!busy&&settings.reportValidity()){page=0;refresh();}});
  for(const card of root.querySelectorAll('[data-category]')) card.addEventListener('click',()=>{category.value=card.dataset.category;page=0;render();});
  category.addEventListener('change',()=>{page=0;render();});
  search.addEventListener('input',()=>{page=0;render();});
  previous.addEventListener('click',()=>{page--;render();});
  next.addEventListener('click',()=>{page++;render();});
  refresh();
})();
