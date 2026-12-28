(function () {
  'use strict';
  const root = document.querySelector('[data-samba-audit]');
  if (!root) return;
  const csrf = document.querySelector('meta[name=csrf-token]')?.content;
  const preview = root.querySelector('[data-audit-preview]');
  const config = root.querySelector('[data-audit-config]');
  const configNotice = root.querySelector('[data-config-notice]');
  const configRows = root.querySelector('[data-config-rows]');
  const filter = root.querySelector('[data-audit-filter]');
  const notice = root.querySelector('[data-audit-notice]');
  const origins = root.querySelector('[data-source-rows]');
  const events = root.querySelector('[data-event-rows]');
  const labels = {
    ready: 'Готов к настройке', configured: 'Настроен', applied: 'Применено',
    available: 'Доступен', partial: 'Неполный журнал', unavailable: 'Недоступен',
  };
  const make = (name, value) => {
    const element = document.createElement(name);
    if (value !== undefined) element.textContent = value;
    return element;
  };
  const show = (element, value, error = false) => {
    element.textContent = value;
    element.classList.toggle('error', error);
  };
  async function api(url, body) {
    const response = await fetch(url, {
      method: body ? 'POST' : 'GET',
      headers: body ? {'Content-Type': 'application/json', 'X-CSRF-Token': csrf} : {},
      body: body ? JSON.stringify(body) : undefined,
      credentials: 'same-origin',
    });
    const data = await response.json();
    if (!response.ok) throw Error(data.error || 'Ошибка запроса');
    return data;
  }
  function cells(row, values) {
    for (const value of values) row.append(make('td', value ?? ''));
  }
  function renderPlans(rows) {
    configRows.replaceChildren();
    config.querySelector('[data-config-confirm]').checked = false;
    for (const item of rows) {
      const row = make('tr');
      const selection = make('td');
      if (item.plan && ['ready', 'configured'].includes(item.status)) {
        const input = make('input');
        input.type = 'checkbox';
        input.checked = item.status === 'ready';
        input.dataset.node = item.node;
        input.dataset.revision = item.plan.revision;
        input.setAttribute('aria-label', 'Настроить ' + item.node);
        selection.append(input);
      }
      row.append(selection);
      cells(row, [item.node, labels[item.status] || item.status]);
      const details = make('td');
      if (item.plan) {
        details.append(make('div', item.plan.file));
        if (item.plan.backup) details.append(make('div', 'Резервная копия: ' + item.plan.backup));
        const expanded = make('details');
        expanded.append(make('summary', 'Параметры Samba'), make('div', 'Текущие: ' + item.plan.logging + ' · ' + item.plan.current),
          make('div', 'После настройки: ' + item.plan.backend + ' · ' + item.plan.proposed));
        details.append(expanded);
      } else {
        details.textContent = item.error || '';
      }
      row.append(details);
      configRows.append(row);
    }
    config.hidden = false;
    config.querySelector('button[type=submit]').disabled = !configRows.querySelector('input');
  }
  preview.addEventListener('click', async () => {
    preview.disabled = true;
    config.hidden = true;
    show(configNotice, 'Чтение конфигураций контроллеров…');
    try {
      renderPlans(await api('/api/v1/audit/samba/config'));
      show(configNotice, 'Проверьте планы и выберите контроллеры.');
    } catch (error) {
      show(configNotice, error.message, true);
    } finally {
      preview.disabled = false;
    }
  });
  config.addEventListener('submit', async event => {
    event.preventDefault();
    const revisions = Object.fromEntries([...configRows.querySelectorAll('input:checked')].map(input => [input.dataset.node, input.dataset.revision]));
    if (!Object.keys(revisions).length) {
      show(configNotice, 'Выберите хотя бы один контроллер.', true);
      return;
    }
    const button = config.querySelector('button[type=submit]');
    button.disabled = preview.disabled = true;
    show(configNotice, 'Настройка выбранных контроллеров…');
    try {
      renderPlans(await api('/api/v1/audit/samba/config', {confirm: true, revisions}));
      show(configNotice, 'Результаты настройки получены. Для повторной попытки обновите планы.');
    } catch (error) {
      show(configNotice, error.message, true);
    } finally {
      preview.disabled = false;
    }
  });
  function query(all = false) {
    const params = new URLSearchParams();
    if (!all) {
      for (const [key, value] of new FormData(filter)) {
        if (value) params.set(key, ['after', 'before'].includes(key) ? new Date(value).toISOString() : value);
      }
    }
    return params;
  }
  filter.addEventListener('submit', async event => {
    event.preventDefault();
    const button = filter.querySelector('button[type=submit]');
    button.disabled = true;
    origins.replaceChildren();
    events.replaceChildren();
    show(notice, 'Чтение журналов контроллеров…');
    try {
      const response = await api('/api/v1/audit/samba/events?' + query());
      for (const item of response.sources) {
        const row = make('tr');
        cells(row, [item.node, labels[item.status] || item.status, item.matched, item.malformed, item.error]);
        origins.append(row);
      }
      for (const item of response.events) {
        const row = make('tr');
        cells(row, [new Date(item.time).toLocaleString(), item.controller, item.type,
          [item.domain, item.account].filter(Boolean).join('\\'), [item.client, item.workstation].filter(Boolean).join(' · '),
          item.service, item.operation, item.status, item.target]);
        events.append(row);
      }
      show(notice, 'Найдено: ' + response.matched + '. Показано: ' + response.events.length + '.', response.sources.some(source => source.status !== 'available'));
    } catch (error) {
      show(notice, error.message, true);
    } finally {
      button.disabled = false;
    }
  });
  for (const button of root.querySelectorAll('[data-export]')) {
    button.addEventListener('click', () => {
      try {
        const params = query(button.hasAttribute('data-export-all'));
        params.set('format', button.dataset.export);
        const link = make('a');
        link.href = '/api/v1/audit/samba/events?' + params;
        link.download = 'samba-audit.' + button.dataset.export;
        link.click();
      } catch (error) {
        show(notice, error.message, true);
      }
    });
  }
  const account = new URLSearchParams(location.search).get('account');
  if (account && account.length <= 256) {
    filter.elements.account.value = account;
    filter.scrollIntoView();
    filter.requestSubmit();
  }
  (async () => {
    try {
      const controllers = await api('/api/v1/sites/controllers');
      for (const node of controllers) {
        if (!node.dns) continue;
        const option = make('option', node.dns);
        option.value = node.dns;
        filter.elements.node.append(option);
      }
    } catch (error) {
      show(notice, error.message, true);
    }
  })();
})();
