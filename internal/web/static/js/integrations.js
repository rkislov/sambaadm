(() => {
  const byId = id => document.getElementById(id);
  const access = byId('metrics-access');
  const issue = byId('issue-key');
  const revoke = byId('revoke-key');
  const check = byId('check-button');
  const input = byId('check-key');
  const secret = byId('new-key');

  function show(id, text, state = '') {
    const element = byId(id);
    element.textContent = text;
    element.dataset.state = state;
  }

  function clearSecret() {
    if (secret) {
      secret.value = '';
      byId('issued-key').hidden = true;
      show('key-result', '');
    }
    if (input) input.value = '';
  }
  window.addEventListener('pagehide', clearSecret);

  function resetResults() {
    if (!check) return;
    show('prom-status', 'Не проверено');
    show('json-status', 'Не проверено');
  }

  async function change(action) {
    if (action !== 'generate' && !window.confirm(
      (action === 'rotate' ? 'Заменить' : 'Отозвать') +
      ' токен панели? Системы, использующие текущий токен, сразу потеряют доступ.')) return;
    if (issue) issue.disabled = true;
    revoke.disabled = true;
    if (check) check.disabled = true;
    show('key-result', 'Сохранение…');
    try {
      const response = await fetch('/settings/integrations/token', {
        method: 'POST', mode: 'same-origin', redirect: 'error', cache: 'no-store',
        headers: {'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]').content},
        body: new URLSearchParams({action, id: access.dataset.id, slot: access.dataset.slot, days: byId('key-days')?.value || '90'})
      });
      const result = await response.json();
      if (!response.ok) {
        show('key-result', result.error || 'Обновите страницу и повторите попытку.', 'error');
        return;
      }
      clearSecret();
      resetResults();
      access.dataset.id = result.id;
      revoke.hidden = !result.id;
      if (issue) issue.textContent = result.id ? 'Заменить токен' : 'Сгенерировать токен';
      byId('key-history')?.remove();
      show('key-state', result.id ? 'Срок действия · ' + result.expires : 'Токен панели отозван.');
      if (result.token) {
        secret.value = result.token;
        byId('issued-key').hidden = false;
        input.value = result.token;
      }
    } catch {
      show('key-result', 'Не удалось подтвердить изменение. Обновите страницу и проверьте состояние токена.', 'error');
    } finally {
      if (issue) issue.disabled = false;
      revoke.disabled = false;
      if (check) check.disabled = false;
    }
  }

  issue?.addEventListener('click', () => change(access.dataset.id ? 'rotate' : 'generate'));
  revoke?.addEventListener('click', () => change('revoke'));
  byId('hide-key')?.addEventListener('click', clearSecret);
  byId('copy-key')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(secret.value);
      show('key-result', 'Токен скопирован.', 'ok');
    } catch {
      secret.select();
      show('key-result', 'Скопируйте выделенный токен вручную.');
    }
  });

  for (const button of document.querySelectorAll('[data-import]')) {
    button.addEventListener('click',async () => {
      const kind=button.dataset.import;
      const origin=document.querySelector('[name=origin]').value;
      if (!confirm('Создать объекты мониторинга в '+kind+' для '+origin+'?')) return;
      button.disabled=true;
      try {
        const res=await fetch('/settings/integrations/import',{method:'POST',mode:'same-origin',redirect:'error',
          headers:{'X-CSRF-Token':document.querySelector('meta[name=csrf-token]').content},
          body:new URLSearchParams({origin,kind,confirm:'yes'})});
        const data=await res.json();
        show('import-result',data.error||data.message,res.ok?'ok':'error');
      } catch {show('import-result','Ответ не получен. Перед повтором проверьте внешний сервис.','error');}
      finally {button.disabled=false;}
    });
  }
  if (!check) return;
  const path = '/metrics/domain';
  byId('check-origin').textContent = location.origin + path;
  input.addEventListener('input', resetResults);

  async function probe(json, token) {
    const id = json ? 'json-status' : 'prom-status';
    show(id, 'Проверка…');
    try {
      const response = await fetch(path + (json ? '?format=json' : ''), {
        mode: 'same-origin', redirect: 'error', credentials: 'omit', cache: 'no-store',
        headers: {Authorization: 'Bearer ' + token}, signal: AbortSignal.timeout(10000)
      });
      if (!response.ok) {
        const reason = {401: 'Токен не принят', 403: 'Доступ запрещён', 404: 'Метрики выключены или путь недоступен', 503: 'Нет доступного снимка'};
        show(id, 'HTTP ' + response.status + ' · ' + (reason[response.status] || 'Ошибка запроса'), 'error');
        return;
      }
      const body = await response.text();
      let timestamp;
      if (json) {
        const report = JSON.parse(body);
        if (Array.isArray(report.Nodes)) timestamp = Date.parse(report.At);
      } else {
        const sample = /^sambaadm_snapshot_timestamp_seconds\{[^\n]*\} (\d+)$/m.exec(body);
        if (sample) timestamp = Number(sample[1]) * 1000;
      }
      if (!Number.isFinite(timestamp)) {
        show(id, 'Не удалось распознать формат метрик', 'error');
        return;
      }
      const stale = Date.now() - timestamp > 15 * 60 * 1000;
      show(id, (stale ? 'Снимок устарел' : 'Доступно') + ' · ' +
        new Date(timestamp).toLocaleString(), stale ? 'stale' : 'ok');
    } catch (error) {
      show(id, error instanceof SyntaxError ? 'Некорректный ответ JSON' : 'Нет ответа. Проверьте подключение и HTTPS.', 'error');
    }
  }

  check.addEventListener('click', async () => {
    const token = input.value.trim();
    if (!token) {
      input.focus();
      input.setCustomValidity('Введите токен для проверки.');
      input.reportValidity();
      input.setCustomValidity('');
      return;
    }
    input.disabled = check.disabled = true;
    if (issue) issue.disabled = revoke.disabled = true;
    const slot = access.dataset.slot;
    await Promise.all([false,true].map(json => {
      if (!slot || slot === (json ? 'zabbix' : 'prometheus')) return probe(json, token);
      show(json ? 'json-status' : 'prom-status', 'Вне области токена');
    }));
    if (issue) issue.disabled = revoke.disabled = false;
    input.disabled = check.disabled = false;
  });
})();
