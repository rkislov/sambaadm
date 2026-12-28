(() => {
  'use strict';
  const root = document.querySelector('[data-control]');
  if (!root) return;
  const page = root.dataset.control,
    tools = root.querySelector('#control-tools'),
    body = root.querySelector('#control-body'),
    notice = root.querySelector('#control-message');
  root.querySelector('a[href="/control/' + page + '"]').setAttribute('aria-current', 'page');
  const el = (tag, text = '') => {
    const n = document.createElement(tag);
    n.textContent = text ?? '—';
    return n;
  };
  const date = (t) => (t && !t.startsWith('0001') ? new Date(t).toLocaleString('ru-RU') : '—');
  const link = (text, url) => Object.assign(el('a', text), { href: url });
  const group = (...children) => {
    const n = el('div');
    n.className = 'user-security-tools';
    n.append(...children);
    return n;
  };
  const card = (title, ...children) => {
    const c = el('section');
    c.className = 'setup-card';
    c.append(el('h2', title), ...children);
    return c;
  };
  const cards = (items) => {
    const c = el('div');
    c.className = 'ctrl-cards';
    for (const [key, value] of Object.entries(items)) {
      const d = el('div', key);
      d.append(el('strong', value));
      c.append(d);
    }
    return c;
  };
  const details = (title, data) => {
    const d = el('details');
    d.append(
      el('summary', title),
      data instanceof Node
        ? data
        : el('pre', typeof data === 'string' ? data : JSON.stringify(data, null, 2)),
    );
    return d;
  };
  function table(headers, rows) {
    if (!rows?.length) return el('p', 'Нет записей');
    const box = el('div'),
      t = el('table');
    box.className = 'ctrl-table';
    box.append(t);
    const add = (parent, row, tag) => {
      const tr = el('tr');
      for (const v of row) {
        const cell = el(tag);
        cell.append(v instanceof Node ? v : String(v ?? '—'));
        tr.append(cell);
      }
      parent.append(tr);
    };
    add(t.createTHead(), headers, 'th');
    const b = t.createTBody();
    rows.forEach((row) => add(b, row, 'td'));
    return box;
  }
  const field = (title, type = 'text', value = '') => {
    const label = el('label', title),
      x = el(Array.isArray(type) ? 'select' : type === 'textarea' ? 'textarea' : 'input');
    if (Array.isArray(type))
      type.forEach((v) => x.add(Array.isArray(v) ? new Option(v[1], v[0]) : new Option(v, v)));
    else if (type !== 'textarea') x.type = type;
    label.append(x);
    if (value !== '') x.value = value;
    return Object.assign(x, { box: label });
  };
  const msg = (t, bad = false) => {
    notice.textContent = t;
    notice.classList.toggle('bad', bad);
  };
  let busy = false;
  async function run(fn) {
    if (busy) return;
    busy = true;
    root.setAttribute('aria-busy', 'true');
    msg('Выполняется…');
    try {
      await fn();
      if (notice.textContent === 'Выполняется…') msg('');
    } catch (e) {
      msg(e.message, true);
      notice.scrollIntoView({ block: 'center' });
    } finally {
      busy = false;
      root.setAttribute('aria-busy', 'false');
    }
  }
  const button = (title, fn, primary = false) => {
    const b = el('button', title);
    b.type = 'button';
    if (primary) b.className = 'btn-primary';
    b.onclick = () => run(fn);
    return b;
  };
  async function api(input, query = '', section = page) {
    const res = await fetch(
      '/api/v1/control/' + section + query,
      input
        ? {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-CSRF-Token': document.querySelector('meta[name=csrf-token]').content,
            },
            body: JSON.stringify(input),
          }
        : {},
    );
    if (!res.headers.get('Content-Type')?.includes('application/json'))
      throw Error('Проверьте сессию и права доступа');
    const data = await res.json();
    if (!res.ok) throw Error(data.error || 'Ошибка запроса');
    return data;
  }
  function download(content, ext) {
    const a = link('', URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' })));
    a.download = 'sambaadm-' + page + '.' + ext;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  function exportsFor(data, rows) {
    const csv = (v) => {
      let t = typeof v === 'object' ? JSON.stringify(v) : String(v ?? '');
      if (/^\s*[=+@-]/.test(t)) t = "'" + t;
      return '"' + t.replaceAll('"', '""') + '"';
    };
    return group(
      button('JSON', () => download(JSON.stringify(data, null, 2), 'json')),
      button('CSV', () => download('\uFEFF' + rows.map((row) => row.map(csv).join(';')).join('\r\n'), 'csv')),
      button('Печать / PDF', () => window.print()),
    );
  }
  function nodesPicker(names) {
    const box = el('div');
    box.className = 'ctrl-nodes';
    const inputs = names.map((name) => {
      const l = el('label'),
        x = el('input');
      x.type = 'checkbox';
      x.value = name;
      l.append(x, ' ' + name);
      box.append(l);
      return x;
    });
    return {
      box,
      values: () => inputs.filter((x) => x.checked).map((x) => x.value),
      select: (values) => inputs.forEach((x) => (x.checked = values.includes(x.value))),
    };
  }
  async function incidents() {
    const rows = await api(),
      state = field('Статус', [
        ['active', 'Активные'],
        ['open', 'Открыт'],
        ['working', 'В работе'],
        ['closed', 'Закрыт'],
        ['all', 'Все'],
      ]),
      q = field('Поиск', 'search');
    tools.replaceChildren(
      state.box,
      q.box,
      button('Обновить', incidents),
      link('Мониторинг DC', '/operations/health'),
      link('Синхронизация SYSVOL', '/gpo/sysvol-sync'),
    );
    const show = () => {
      const list = rows.filter(
        ({ Data: d }) =>
          (state.value === 'all' ||
            (state.value === 'active' ? d.Status !== 'closed' : state.value === d.Status)) &&
          JSON.stringify(d).toLowerCase().includes(q.value.toLowerCase()),
      );
      body.replaceChildren(
        cards({
          Всего: rows.length,
          'В работе': rows.filter((r) => r.Data.Status === 'working').length,
          'Высокий приоритет': rows.filter((r) => r.Data.Status !== 'closed' && r.Data.Priority === 'high')
            .length,
          Показано: list.length,
        }),
      );
      for (const { ID, Revision, Data: d } of list) {
        const priority = field(
            'Приоритет',
            [
              ['high', 'Высокий'],
              ['normal', 'Обычный'],
              ['low', 'Низкий'],
            ],
            d.Priority,
          ),
          owner = field('Ответственный', 'text', d.Owner),
          status = field(
            'Статус',
            [
              ['open', 'Открыт'],
              ['working', 'В работе'],
              ['closed', 'Закрыт'],
            ],
            d.Status,
          ),
          comment = field('Комментарий');
        const save = button('Сохранить', async () => {
          await api({
            Action: 'edit',
            ID,
            Revision,
            Owner: owner.value,
            Priority: priority.value,
            Status: status.value,
            Comment: comment.value,
          });
          await incidents();
          msg('Инцидент обновлён');
        });
        body.append(
          card(
            d.Message,
            el('p', d.Kind + ' · ' + date(d.Opened) + ' · срабатываний ' + d.Count),
            group(status.box, priority.box, owner.box, comment.box, save),
            details(
              'История',
              table(
                ['Время', 'Автор', 'Изменение'],
                d.Notes.map((n) => [date(n.At), n.Actor, n.Text]),
              ),
            ),
          ),
        );
      }
    };
    state.onchange = q.oninput = show;
    show();
  }
  async function score() {
    const view = (a) => {
      if (!a) {
        body.replaceChildren(el('p', 'Запустите первую проверку.'));
        return;
      }
      const headers = ['Проверка', 'Вес', 'Результат', 'Объекты', 'Рекомендации'];
      const rows = a.Findings.map((f) => [
        f.Name,
        f.Weight,
        (f.Objects?.length ? 'Риск' : f.Unknown ? 'Нет данных' : 'Пройдено') +
          (f.Unknown && f.Objects?.length ? ' · частично' : ''),
        (f.Objects || []).join(', '),
        f.Advice,
      ]);
      body.replaceChildren(
        cards({
          Оценка: a.Checked ? a.Score + ' / 100' : '—',
          'Проверено по весу': a.Checked + ' / ' + a.Possible,
          Компьютеры: a.Computers,
          'Актуальный срок LAPS': a.Findings.find((f) => f.Name.includes('LAPS'))?.Unknown ? '—' : a.Covered,
        }),
        card(
          'Проверка от ' + date(a.At),
          el(
            'p',
            'Из суммы проверенных весов вычитается вес каждого выявленного риска. Результат приведён к шкале 0–100. Проверки без данных исключены.',
          ),
          exportsFor(a, [headers, ...rows]),
          table(headers, rows),
        ),
      );
    };
    tools.replaceChildren(
      button('Проверить домен', async () => view(await api({ Action: 'check' })), true),
      link('Изменения групп', '/operations/changes'),
    );
    view((await api())[0]?.Data);
  }
  async function person() {
    const login = field('Логин', 'search', new URLSearchParams(location.search).get('login') || '');
    async function load() {
      body.replaceChildren();
      const query = '?login=' + encodeURIComponent(login.value),
        p = await api(null, query);
      history.replaceState(null, '', query);
      const u = p.User,
        panels = el('div'),
        tabs = group();
      const views = {
        Профиль: () =>
          table(
            ['Свойство', 'Значение'],
            Object.entries({
              Логин: u.samAccountName,
              Отдел: u.department,
              Должность: u.title,
              Руководитель: u.attributes?.manager?.[0],
              Почта: u.mail,
              Телефон: u.telephone,
              DN: u.dn,
            }),
          ),
        Безопасность: () =>
          group(
            link('Диагностика входа', '/users/lockouts' + query),
            details('Состояние', p.Security),
            details('Политика паролей и PSO', p.PSO),
          ),
        Группы: () =>
          table(
            ['Группа', 'Членство', 'DN'],
            p.Groups?.map((g) => [g.name, g.primary ? 'Основная' : g.nested ? 'Вложенное' : 'Прямое', g.dn]),
          ),
        'Входы по DC': () =>
          table(
            ['Контроллер', 'Журнал', 'События'],
            p.Sources?.map((s) => [s.Node, s.Status, details(String(s.Attempts?.length || 0), s.Attempts)]),
          ),
        Устройства: () =>
          table(
            ['Рабочие станции и адреса в журнале за 30 дней'],
            p.Devices?.map((d) => [d]),
          ),
        SMB: () =>
          card(
            'Совпадения в правилах ресурсов',
            el('p', 'Фактический доступ зависит от ACL, запретов и контекста входа.'),
            table(
              ['Ресурс', 'Правило', 'Участник'],
              p.SMB?.map((m) => [m.Share, m.Rule, m.Principal]),
            ),
          ),
        GPO: () =>
          card(
            'Модель применения политик',
            el('p', 'Применение на клиенте не проверялось.'),
            ...(p.GPO?.sections || []).map((s) => details(s.scope + ' · ' + s.container, s.links)),
            details('Ограничения', p.GPO?.limitations),
          ),
        Изменения: () => events(p.Timeline?.filter((t) => t.Detail.startsWith('['))),
        Хронология: () => events(p.Timeline),
      };
      function events(list) {
        return table(
          ['Время', 'Источник', 'Действие', 'Детали'],
          list?.map((t) => [date(t.At), t.Source, t.Action, t.Detail]),
        );
      }
      function select(name) {
        for (const b of tabs.children) b.setAttribute('aria-pressed', String(b.textContent === name));
        panels.replaceChildren(views[name]());
      }
      for (const name of Object.keys(views)) tabs.append(button(name, () => select(name)));
      body.replaceChildren(
        card(
          u.displayName || u.samAccountName,
          el('p', p.Missing?.length ? 'Недоступны данные · ' + p.Missing.join(', ') : ''),
          tabs,
          panels,
        ),
      );
      select('Профиль');
    }
    login.onkeydown = (e) => {
      if (e.key === 'Enter') run(load);
    };
    tools.replaceChildren(login.box, button('Открыть', load, true));
    if (login.value) await load();
  }
  async function people() {
    const templates = await api(),
      kind = field('Операция', [
        ['join', 'Приём'],
        ['transfer', 'Перевод / профиль'],
        ['offboard', 'Увольнение'],
      ]),
      file = field('Файл CSV или XLSX', 'file'),
      label = field('Название шаблона'),
      days = field('Без входа, дней', 'number', '90');
    const fields = {
      Department: field('Отдел'),
      Title: field('Должность'),
      OU: field('Новый OU (DN)'),
      CopyFrom: field('Копировать группы у'),
    };
    const defaults = () => Object.fromEntries(Object.entries(fields).map(([k, x]) => [k, x.value]));
    const result = el('div');
    function show(b) {
      const rows =
        b.Rows?.map((r) => [
          r.Login,
          r.Error || r.Plan?.error || r.Plan?.state,
          details('Шаги и изменения', r.Plan),
        ]) || b.Bulk?.items?.map((r) => [r.login, r.state, r.message]);
      result.replaceChildren(
        card(
          b.ID ? 'Предварительный просмотр' : 'Результат',
          table(['Логин', 'Статус', 'Подробности'], rows),
        ),
      );
      if (b.ID)
        result.append(
          button(
            'Подтвердить план',
            async () => {
              if (confirm('Выполнить показанные операции? Изменения выполняются последовательно.'))
                show(await api({ Action: 'apply', ID: b.ID, Confirm: true }));
            },
            true,
          ),
        );
      result.scrollIntoView();
    }
    const preview = button(
      'Проверить файл',
      async () => {
        result.replaceChildren();
        const f = file.files[0];
        if (!f || f.size > 3000000) throw Error('Выберите файл до 3 МБ');
        const bytes = new Uint8Array(await f.arrayBuffer());
        let binary = '';
        for (let i = 0; i < bytes.length; i += 16384)
          binary += String.fromCharCode(...bytes.subarray(i, i + 16384));
        show(
          await api({
            Action: 'preview',
            Kind: kind.value,
            Template: defaults(),
            File: btoa(binary),
            Format: f.name.split('.').pop().toLowerCase(),
          }),
        );
      },
      true,
    );
    const preset = field('Шаблон', [['', 'Пустой'], ...templates.map((t) => [t.ID, t.Data.Label])]);
    preset.onchange = () => {
      const t = templates.find((t) => t.ID === preset.value);
      for (const [k, x] of Object.entries(fields)) x.value = t?.Data.Defaults[k] || '';
    };
    const save = button('Сохранить шаблон', async () => {
      await api({ Action: 'template', Label: label.value, Template: defaults() });
      await people();
    });
    const remove = button('Удалить шаблон', async () => {
      const t = templates.find((t) => t.ID === preset.value);
      if (t && confirm('Удалить ' + t.Data.Label + '?')) {
        await api({ Action: 'remove', ID: t.ID, Revision: t.Revision });
        await people();
      }
    });
    const form = card(
      'Параметры импорта',
      el(
        'p',
        'До 100 строк UTF-8 или один лист XLSX. Заполненные ячейки заменяют значения шаблона. При увольнении снимаются прямые группы, кроме основной.',
      ),
      el(
        'p',
        'При приёме учётные записи остаются отключёнными. Перед включением задайте пользователю новый пароль.',
      ),
      group(preset.box, remove),
      group(...Object.values(fields).map((x) => x.box)),
      group(label.box, save),
      group(
        kind.box,
        file.box,
        preview,
        button('Образец CSV', () =>
          download('login;displayName;department;title;mail;ou;copyFrom\r\nexample;Пример;ИТ;;;;\r\n', 'csv'),
        ),
      ),
    );
    form.oninput = () => result.replaceChildren();
    body.replaceChildren(
      form,
      card(
        'Отключение неактивных записей',
        el(
          'p',
          'Проверьте входы на всех DC. Данные каталога могут отставать. Администраторы и записи с неполными данными исключены.',
        ),
        group(
          days.box,
          button('Подобрать пользователей', async () =>
            show(await api({ Action: 'inactive', Days: +days.value })),
          ),
        ),
      ),
      result,
    );
  }
  const kinds = {
    domain: 'Проверка DC',
    score: 'Оценка безопасности',
    sysvol: 'Сравнение файлов SYSVOL',
    lockouts: 'Сводка блокировок',
    updates: 'Проверка версий',
    inventory: 'Инвентаризация Linux',
    objects: 'Копия объектов',
    backup: 'Полная копия домена',
    verify: 'Проверка подтверждения восстановления',
    report: 'Месячный отчёт по почте',
  };
  async function automation() {
    const data = await api(),
      kind = field(
        'Задача',
        data.Kinds.map((k) => [k, kinds[k]]),
      ),
      label = field('Название'),
      cron = field('Cron · UTC', 'text', '0 4 * * *'),
      timeout = field('Таймаут, с', 'number', '300'),
      retries = field('Повторы', 'number', '0'),
      notify = field('Уведомления', 'checkbox'),
      nodes = nodesPicker(data.Nodes);
    function change() {
      nodes.box.hidden = !['backup', 'verify', 'inventory'].includes(kind.value);
      retries.disabled = ['backup', 'objects', 'report'].includes(kind.value);
      if (retries.disabled) retries.value = 0;
      if (kind.value === 'report') cron.value = '0 6 1 * *';
    }
    kind.onchange = change;
    change();
    tools.replaceChildren(
      button('Обновить', automation),
      link('Настроить уведомления', '/operations/alerts'),
    );
    const create = button(
      'Создать расписание',
      async () => {
        if (!confirm('Включить задачу «' + kinds[kind.value] + '» по расписанию ' + cron.value + ' UTC?'))
          return;
        await api({
          Action: 'create',
          Schedule: {
            Kind: kind.value,
            Cron: cron.value,
            Label: label.value,
            Timeout: +timeout.value,
            Retries: +retries.value,
            Nodes: nodes.values(),
            Notify: notify.checked,
          },
          Confirm: true,
        });
        await automation();
      },
      true,
    );
    const tasks = data.Tasks.map(({ ID, Revision, Data: j }) => {
      const action = (a, t) =>
        button(t, async () => {
          if (confirm(t + ' задачу «' + (j.Label || kinds[j.Kind]) + '»?')) {
            await api({ Action: a, ID, Revision, Confirm: true });
            await automation();
          }
        });
      return [
        j.Label || kinds[j.Kind],
        kinds[j.Kind],
        j.Cron,
        (j.Nodes || []).join(', '),
        Date.parse(j.Lease) > Date.now() ? 'Выполняется' : j.Enabled ? date(j.Next) : 'Пауза',
        group(
          action('run', 'Включить и запустить'),
          action('toggle', j.Enabled ? 'Приостановить' : 'Включить'),
          action('delete', 'Удалить'),
        ),
      ];
    });
    body.replaceChildren(
      card(
        'Расписание',
        table(['Название', 'Действие', 'UTC', 'Узлы', 'Следующий запуск', 'Управление'], tasks),
      ),
      card(
        'Новая задача',
        el(
          'p',
          'Полная копия требует остановленной Samba на выбранном DC. Подготовка начинается за 30 минут. Планировщик не останавливает службу. Выделите окно обслуживания.',
        ),
        group(kind.box, label.box, cron.box, timeout.box, retries.box, notify.box),
        nodes.box,
        create,
      ),
      card(
        'Последние запуски',
        table(
          ['Начало', 'Задача', 'Статус', 'Попытки', 'Результат'],
          data.Jobs.map(({ Data: j }) => [
            date(j.Started),
            j.Label || kinds[j.Task],
            j.Status,
            j.Attempts,
            j.Result,
          ]),
        ),
      ),
    );
  }
  async function timeline() {
    const kind = field('Раздел', [
      ['sample', 'Нагрузка DC'],
      ['score', 'Оценка'],
      ['event', 'События'],
      ['job', 'Задания'],
      ['note', 'Комментарии'],
      ['configuration', 'Конфигурация'],
      ['change', 'Изменения каталога'],
      ['delivery', 'Уведомления'],
      ['batch', 'Кадровые операции'],
    ]);
    const from = field('С', 'datetime-local'),
      until = field('По', 'datetime-local'),
      q = field('Поиск', 'search'),
      metric = field('График', ['CPU', 'Memory', 'Disk', 'Drift', 'Score']),
      node = field('Узел', [['', 'Все']]);
    async function load() {
      const p = new URLSearchParams({ kind: kind.value });
      if (from.value) p.set('from', new Date(from.value).toISOString());
      if (until.value) p.set('until', new Date(until.value).toISOString());
      const data = await api(null, '?' + p);
      node.length = 1;
      for (const name of new Set(data.Rows.map((r) => r.Data.Node).filter(Boolean)))
        node.add(new Option(name, name));
      metric.value = kind.value === 'score' ? 'Score' : 'CPU';
      function draw() {
        const rows = data.Rows.filter(
          (r) =>
            (!node.value || r.Data.Node === node.value) &&
            JSON.stringify(r.Data).toLowerCase().includes(q.value.toLowerCase()),
        );
        body.replaceChildren(
          el(
            'p',
            data.Driver +
              ' · хранение ' +
              data.Days +
              ' дн. · ' +
              rows.length +
              ' записей' +
              (data.Truncated ? ' · показаны только 10 000 последних, сузьте период' : ''),
          ),
        );
        const series = new Map();
        for (const r of rows) {
          const v = r.Data[metric.value],
            k = r.Data.Node || 'Домен';
          if (typeof v !== 'number') continue;
          if (!series.has(k)) series.set(k, []);
          series.get(k).push([Date.parse(r.At), v]);
        }
        for (const [name, points] of series) {
          const chart = el('canvas');
          chart.width = 1080;
          chart.height = 220;
          const c = chart.getContext('2d'),
            t0 = points.at(-1)[0],
            t1 = points[0][0],
            ys = points.map((p) => p[1]),
            min = Math.min(0, ...ys),
            max = Math.max(1, ...ys);
          c.strokeStyle = '#13776d';
          c.lineWidth = 3;
          c.beginPath();
          c.fillStyle = '#096657';
          for (const [at, v] of points) {
            const x = 8 + ((at - t0) * 1064) / (t1 - t0 || 1),
              y = 210 - ((v - min) * 198) / (max - min);
            c.lineTo(x, y);
            c.fillRect(x - 2, y - 2, 4, 4);
          }
          c.stroke();
          body.append(
            card(
              name +
                ' · ' +
                metric.value +
                ' · ' +
                Math.min(...ys).toFixed(1) +
                ' … ' +
                Math.max(...ys).toFixed(1),
              chart,
              el('p', new Date(t0).toLocaleString() + ' — ' + new Date(t1).toLocaleString()),
            ),
          );
        }
        body.append(
          exportsFor(rows, [['Время', 'Запись'], ...rows.map((r) => [r.At, r.Data])]),
          table(
            ['Время', 'Объект', 'Запись'],
            rows
              .slice(0, 500)
              .map((r) => [
                date(r.At),
                r.Data.Node || r.Data.Kind || r.Data.Label,
                details(r.Data.Message || r.Data.Result || 'Подробнее', r.Data),
              ]),
          ),
        );
        if (rows.length > 500)
          body.append(el('p', 'В таблице первые 500 строк. В файл попадёт вся выбранная выборка.'));
      }
      q.oninput = metric.onchange = node.onchange = draw;
      draw();
    }
    tools.replaceChildren(
      kind.box,
      from.box,
      until.box,
      button('Показать', load, true),
      q.box,
      node.box,
      metric.box,
      button('Архивировать старые записи', async () => {
        if (confirm('Перенести записи за пределами срока хранения в архив на сервере?'))
          msg(await api({ Action: 'archive', Confirm: true }));
      }),
    );
    await load();
  }
  async function systems() {
    const data = await api(),
      nodes = nodesPicker(data.Nodes),
      label = field('Название группы'),
      wave = field('Узлов в группе запуска', 'number', '1'),
      result = el('div'),
      target = field('Объект', data.Options.package),
      value = field('Значение', 'textarea'),
      action = field('Действие', [
        ['package', 'Установить пакет'],
        ['service', 'Служба'],
        ['repository', 'Репозиторий ALT'],
        ['time', 'Время'],
        ['banner', 'Баннер'],
        ['ca', 'Сертификат УЦ'],
        ['ssh', 'Открытый ключ SSH'],
      ]);
    const preset = field('Группа', [
      ['', 'Выберите группу'],
      ...data.Groups.map((g) => [g.ID, g.Data.Label]),
    ]);
    preset.onchange = () => nodes.select(data.Groups.find((g) => g.ID === preset.value)?.Data.Nodes || []);
    const save = button('Создать группу', async () => {
      await api({ Action: 'group', Nodes: nodes.values(), Label: label.value });
      await systems();
    });
    const remove = button('Удалить группу', async () => {
      const t = data.Groups.find((t) => t.ID === preset.value);
      if (t && confirm('Удалить ' + t.Data.Label + '?')) {
        await api({ Action: 'remove', ID: t.ID, Revision: t.Revision });
        await systems();
      }
    });
    const op = field('Операция', data.Options.action),
      repo = field('Ветка', ['p10', 'p11', 'off']);
    function refresh() {
      const k = action.value;
      target.box.hidden = !data.Options[k];
      target.length = 0;
      for (const name of data.Options[k] || []) target.add(new Option(name, name));
      op.box.hidden = k !== 'service';
      repo.box.hidden = k !== 'repository';
      value.box.hidden = ['package', 'service', 'repository'].includes(k);
      value.value = '';
    }
    action.onchange = refresh;
    refresh();
    const pending = card(
      'Отложенные операции',
      table(
        ['Запуск', 'Действие', 'Узлы', 'Управление'],
        (data.Pending || []).map(({ At, ID, Revision, Data: p }) => [
          date(At),
          p.Task.Action + ' ' + p.Task.Target + ' ' + p.Task.Value,
          p.Nodes.join(', '),
          button('Отменить', async () => {
            if (confirm('Отменить запуск?')) {
              await api({ Action: 'cancel', ID, Revision, Confirm: true });
              await systems();
            }
          }),
        ]),
      ),
    );
    async function load(Action, ID) {
      result.replaceChildren();
      const k = action.value;
      const r = await api({
        Action,
        ID,
        Nodes: nodes.values(),
        Wave: +wave.value,
        Task: {
          Action: k,
          Target: target.value,
          Value: k === 'service' ? op.value : k === 'repository' ? repo.value : value.value,
        },
        Confirm: Action === 'apply',
      });
      for (const x of r.Rows) {
        const v = x.Result,
          c = card(x.Node + ' · ' + (x.Version || ''), el('pre', x.Error || v.Summary));
        if (Action === 'inventory' && !x.Error)
          c.append(
            el('p', [v.OS, v.Samba, v.CPU, 'RAM ' + Math.round(v.RAM / 1073741824) + ' ГБ'].join(' · ')),
            details('Диски, SMART и RAID', [v.Disks, v.SMART, v.RAID]),
            details('Сеть и маршруты', [v.Network, v.Routes]),
            details('Службы и gpupdate', [v.Units, v.Policy]),
            details('Пакеты · ' + (v.Packages?.length || 0), v.Packages),
            details('Репозиторий и обновления', [v.Repo, v.Updates]),
          );
        result.append(c);
      }
      if (r.ID)
        result.append(
          button(
            'Применить план',
            async () => {
              if (confirm('Выполнить показанные операции на выбранных узлах?')) await load('apply', r.ID);
            },
            true,
          ),
        );
      if (r.ID && ['package', 'service', 'repository'].includes(k)) {
        const when = field('Отложить до (в пределах суток)', 'datetime-local');
        result.append(
          group(
            when.box,
            button('Запланировать', async () => {
              if (!when.value) throw Error('Укажите время запуска');
              if (confirm('Запустить подтверждённый план в ' + when.value + ' по местному времени?')) {
                await api({
                  Action: 'later',
                  ID: r.ID,
                  At: new Date(when.value).toISOString(),
                  Confirm: true,
                });
                await systems();
              }
            }),
          ),
        );
      }
    }
    wave.min = 1;
    wave.max = 64;
    const form = card(
      'Зарегистрированные узлы',
      group(preset.box, remove, label.box, save),
      nodes.box,
      button('Инвентаризация', () => load('inventory'), true),
      group(action.box, target.box, op.box, repo.box, value.box, wave.box),
      el(
        'p',
        'После ошибки следующие группы пропускаются. Пустое значение SSH очищает управляемый файл ключей.',
      ),
      button('Рассчитать изменения', () => load('plan')),
    );
    form.oninput = () => result.replaceChildren();
    body.replaceChildren(form, result, pending);
  }
  async function support() {
    const d = await api(),
      report = d.Report;
    const state = (v) => (v ? 'Да' : 'Нет');
    tools.replaceChildren(
      button('Проверить заново', support),
      button('Скачать обезличенный отчёт', async () => {
        const stream = new Blob([JSON.stringify(report, null, 2)])
          .stream()
          .pipeThrough(new CompressionStream('gzip'));
        download(await new Response(stream).blob(), 'json.gz');
      }),
      link('Настроить уведомления', '/operations/alerts'),
    );
    body.replaceChildren(
      cards({ Версия: report.Version, База: report.Database, 'Каталог доступен': state(report.Catalog) }),
      card(
        'Проверка соединений',
        table(
          ['Узел', 'Регистрация', 'Helper', 'DNS', 'LDAP', 'LDAPS', 'Kerberos', 'Зависимости'],
          report.Checks.map((c, i) => [
            d.Nodes[i],
            state(c.Registered),
            c.Online ? c.Version || 'Доступен' : 'Нет ответа',
            ...[c.DNS, c.LDAP, c.LDAPS, c.Kerberos].map((v) => (c.Controller ? state(v) : '—')),
            c.Dependencies
              ? details(
                  'Проверки',
                  table(
                    ['Компонент', 'Доступен'],
                    Object.entries(c.Dependencies).map(([k, v]) => [k, state(v)]),
                  ),
                )
              : '—',
          ]),
        ),
      ),
      card(
        'Тестовое сообщение',
        group(
          ...(d.Channels || []).map((Channel) =>
            button(Channel, async () => {
              if (confirm('Отправить тест через ' + Channel + '?'))
                msg(await api({ Action: 'test', Channel, Confirm: true }));
            }),
          ),
        ),
      ),
    );
  }
  async function domains() {
    const peers = await api();
    tools.replaceChildren(
      button('Обновить', domains),
      el('p', 'Каждый сервер проверяет права доступа отдельно.'),
    );
    body.replaceChildren(
      ...peers.map((p) => {
        const d = p.Report,
          c = card(p.Label, el('p', p.Status + ' · ' + date(d?.At)));
        if (d)
          c.append(
            cards({
              Контроллеры: d.Nodes.length,
              Блокировки: d.Locked,
              'Копия, ч': d.BackupHours?.toFixed(1),
              'Версии SYSVOL': d.SYSVOL == null ? '—' : d.SYSVOL ? 'Совпадают' : 'Различаются',
            }),
            table(
              ['Узел', 'Helper', 'Репликация', 'LDAPS', 'Сертификат, дней'],
              d.Nodes.map((n) => [
                n.Node,
                ...[n.Helper, n.Replication, n.LDAPS].map((v) => (v ? 'OK' : 'Ошибка')),
                n.CertificateDays?.toFixed(1),
              ]),
            ),
          );
        if (p.URL) c.append(link('Открыть домен', p.URL));
        return c;
      }),
    );
  }
  run({ incidents, score, person, people, automation, history: timeline, systems, support, domains }[page]);
})();
