(() => {
  'use strict';
  const root = document.querySelector('[data-control]');
  if (!root) return;
  const page = root.dataset.control,
    tools = root.querySelector('#control-tools'),
    body = root.querySelector('#control-body'),
    notice = root.querySelector('#control-message');
  root.querySelector('a[href="/control/' + page + '"]')?.setAttribute('aria-current', 'page');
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
  const readOnly = root.dataset.observer === 'true';
  const readButton = (...args) => {
    const b = button(...args);
    b.classList.add('ctrl-read');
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
      readButton('Обновить', incidents),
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
            readOnly
              ? el('p', [d.Status, d.Priority, d.Owner].filter(Boolean).join(' · '))
              : group(status.box, priority.box, owner.box, comment.box, save),
            details(
              'История',
              table(
                ['Время', 'Автор', 'Изменение'],
                (d.Notes || []).map((n) => [date(n.At), n.Actor, n.Text]),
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
      const forecast=el('output');
      forecast.className='risk-forecast';
      const risks=a.Findings.filter(f=>f.Objects?.length);
      const review=risks.map(f=>field(f.Name+' · '+f.Objects.length,'checkbox'));
      const update=()=>{
        const remaining=risks.reduce((total,f,i)=>total+(review[i].checked?0:f.Weight),0);
        forecast.textContent='Оценка после устранения выбранных рисков · '+Math.floor((a.Checked-remaining)*100/a.Checked)+' / 100';
      };
      review.forEach(x=>x.onchange=update);
      if(a.Checked)update();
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
        ...(review.length&&a.Checked?[card('Предварительная оценка',el('p','Отметьте полностью устранённые риски. Расчёт использует тот же набор проверок и ничего не меняет в домене.'),group(...review.map(x=>x.box)),forecast,link('Посмотреть инциденты','/control/incidents'))]:[]),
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
            ['Группа', 'Членство', 'Путь от прямой или основной группы', 'DN'],
            p.Groups?.map((g) => [g.name, g.primary ? 'Основная' : g.nested ? 'Вложенное' : 'Прямое', g.path || 'Нет данных', g.dn]),
          ),
        'Входы по DC': () =>
          table(
            ['Контроллер', 'Журнал', 'События'],
            p.Sources?.map((s) => [s.Node, s.Status, details(String(s.Attempts?.length || 0), s.Attempts)]),
          ),
        'Закреплённые ПК': () =>
          table(
            ['Имя', 'DN'],
            p.Assigned?.map((x) => [x.Name, x.DN]),
          ),
        Сертификаты: () =>
          table(
            ['Субъект', 'Издатель', 'Срок', 'SHA-256'],
            p.Certificates?.map((x) => [x.Subject, x.Issuer, date(x.Until), x.Hash]),
          ),
        Инциденты: () =>
          table(
            ['Дата', 'Категория', 'Статус', 'Сообщение'],
            p.Incidents?.map((x) => [date(x.Updated), x.Kind, x.Status, x.Message]),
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
        ['handoff','Передать доступ к ресурсам'],
      ]),
      revoke=field('После немедленного увольнения отозвать перечисленные клиентские сертификаты через шлюз УЦ','checkbox'),
      reconcile=field('При переводе снять прямые группы из server.job_resources вне новой должности','checkbox'),
      homes=field('Домашние папки · создать при приёме, переместить в закрытый архив при увольнении','checkbox'),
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
          r.Error || r.Home || r.Plan?.error || r.Plan?.state,
          group(details('Шаги и изменения',r.Plan), ...(r.Certificates||[]).map(c=>el('p',(c.Revoked?'Отозван':b.ID?'К отзыву':'Отзыв не подтверждён')+' · '+c.Serial+' · '+c.ID))),
        ]) || b.Bulk?.items?.map((r) => [r.login, r.state, r.message]);
      result.replaceChildren(
        card(
          b.ID ? 'Предварительный просмотр' : 'Результат',
          el('p',b.HomeNode?'Домашние папки на '+b.HomeNode+' · после успешного изменения каждой записи AD':''),
          table(['Логин', 'Статус', 'Подробности'], rows),
        ),
      );
      if (b.ID && !b.RevokeCertificates && b.Rows?.length && b.Rows.every((r) => r.Plan?.scenario === 'offboard')) {
        const at = field('Отложить увольнение до (не более 30 суток)', 'datetime-local');
        result.append(
          group(
            at.box,
            button('Запланировать увольнение', async () => {
              if (!at.value) throw Error('Укажите дату и время');
              if (confirm('Подтвердить увольнение по этому плану на ' + at.value + '?')) {
                await api({ Action: 'defer', Homes: !!b.HomeNode, At: new Date(at.value).toISOString(), ID: b.ID, Confirm: true });
                await people();
                msg('Задание добавлено');
              }
            }),
          ),
        );
      }
      if (b.ID)
        result.append(
          button(
            'Подтвердить план',
            async () => {
              if (confirm('Выполнить показанные операции? Изменения выполняются последовательно.'))
                show(await api({ Action: 'apply', RevokeCertificates:!!b.RevokeCertificates, Homes: !!b.HomeNode, ID: b.ID, Confirm: true }));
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
            Action: 'preview',Homes:homes.checked,Reconcile:reconcile.checked,RevokeCertificates:revoke.checked,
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
      el('p','При передаче доступа укажите в login получателя, в copyFrom — источник. Копируются только прямые группы из server.job_resources. Доступ источника сохраняется до отдельного отзыва.'),
      el('p','Можно указать employeeID вместо логина. При приёме из номера 0012 получится e0012. Для существующего сотрудника требуется одно совпадение в каталоге.'),
      homes.box,reconcile.box,revoke.box,group(preset.box, remove),
      group(...Object.values(fields).map((x) => x.box)),
      group(label.box, save),
      group(
        kind.box,
        file.box,
        preview,
        button('Загрузить из кадровой системы', async () => {
          result.replaceChildren();
          show(await api({ Action: 'inbox', Homes:homes.checked, Reconcile:reconcile.checked,RevokeCertificates:revoke.checked, Kind: kind.value, Template: defaults() }));
        }),
        button('Получить CSV через тестовый шлюз 1С', async () => {
          result.replaceChildren();
          show(await api({Action:'hr-api',Homes:homes.checked,Reconcile:reconcile.checked,RevokeCertificates:revoke.checked,Kind:kind.value,Template:defaults()}));
        }),
        button('Образец CSV', () =>
          download('login;employeeID;displayName;department;title;mail;ou;copyFrom\r\nexample;;Пример;ИТ;;;;\r\n', 'csv'),
        ),
      ),
    );
    function options(){
 revoke.box.hidden=kind.value!=='offboard'||readOnly;
 reconcile.box.hidden=kind.value!=='transfer';
 if(revoke.box.hidden)revoke.checked=false;
 if(reconcile.box.hidden)reconcile.checked=false;
 }
 options();kind.onchange=options;
 form.oninput = () => result.replaceChildren();
    const pending = await api({ Action: 'pending' });
    body.replaceChildren(
      ...((pending || []).length
        ? [
            card(
              'Отложенные увольнения',
              table(
                ['Запуск', 'Автор', 'Учётные записи', ''],
                pending.map((r) => [
                  date(r.At),
                  r.Data.Actor.Name,
                  r.Data.Items.map((x) => x.Login).join(', '),
                  button('Отменить', async () => {
                    if (confirm('Отменить задание?')) {
                      await api({ Action: 'cancel', ID: r.ID, Revision: r.Revision, Confirm: true });
                      await people();
                    }
                  }),
                ]),
              ),
            ),
          ]
        : []),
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
  const reportsList=[['sla','Доступность DC'],['security','Безопасность'],['recovery','Копирование и восстановление']];
  const periods=[['1','Сутки'],['7','7 дней'],['30','30 дней']];
  async function reports() {
    const kind = field('Отчёт',reportsList),
      days = field('Период',periods,'7'),
      search = field('Фильтр по строке');
    let revision = 0;
    const draw = async () => {
      const current = ++revision, q = search.value.trim();
      const d = await api({Action:'preview',Kind:kind.value,Days:+days.value,Filter:{Text:q}});
      if (current !== revision) return;
      const hint = {
        sla: 'Доля успешных проверок по замерам. Пропущенные проверки в расчёт не входят.',
        security: 'Последняя сохранённая оценка и события за период. Для свежих данных запустите оценку безопасности.',
        recovery: 'Показано время выполнения задач. Проверка копии не измеряет время восстановления всей инфраструктуры.',
      };
      const result = el('div');
      const fields = d.Columns.map(name => field(name,'checkbox'));
      const save = () => {
        const ids = fields.flatMap((f,i)=>f.checked?[i]:[]);
        if (!ids.length) {
          result.replaceChildren(el('p','Выберите хотя бы один столбец.'));
          return;
        }
        const file = format => {
          const params = new URLSearchParams({kind:kind.value,days:days.value,q,format,columns:ids.join(',')});
          return link('Скачать '+format.toUpperCase(),'/reports/download?'+params);
        };
        const project = row => ids.map(i=>row[i]);
        result.replaceChildren(
          group(file('pdf'),file('xlsx'),link('Настроить рассылку полного отчёта','/control/automation')),
          table(project(d.Columns),d.Rows.map(project)),
          el('p','Показано '+d.Rows.length+' из '+d.Total+'. В файле доступны все подходящие строки.'));
      };
      for (const f of fields) {
        f.checked = true;
        f.onchange = save;
      }
      body.replaceChildren(card(d.Title+' · '+d.Domain,
        el('p',date(d.From)+' — '+date(d.Until)),el('p',hint[kind.value]),
        details('Столбцы для просмотра и скачивания',group(...fields.map(f=>f.box))),result));
      save();
    };
    tools.replaceChildren(kind.box,days.box,search.box,button('Построить',draw,true));
    for (const x of [kind,days,search]) x.oninput=()=>{ revision++; body.replaceChildren(); };
    await draw();
  }
  const kinds = {
    drill:'Проверить внешнюю копию в изолированном каталоге',domain: 'Проверка DC',
    score: 'Оценка безопасности',
    certificates: 'Проверка сертификатов',
    'renew-external': 'Продление LDAPS через внешний УЦ или ЦУС-ГОСТ с перезапуском Samba',
    'renew-ldaps': 'Продление LDAPS при остатке до 30 дней с перезапуском Samba на DC',
    hr: 'Проверка входящего файла кадров',
    sysvol: 'Сравнение файлов SYSVOL',
    lockouts: 'Сводка блокировок',
    updates: 'Проверка версий',
    inventory: 'Инвентаризация Linux',
    objects: 'Копия объектов',
    backup: 'Полная копия домена',
    verify: 'Проверка подтверждения восстановления',
    report: 'Месячный отчёт по почте',attachments:'Отчёт PDF и XLSX по почте',
  };
  async function automation() {
    const data = await api(),
      kind = field(
        'Задача',
        data.Kinds.map((k) => [k, kinds[k]]),
      ),
      report=field('Тип отчёта',reportsList),period=field('Период',periods,'7'),
      label = field('Название'),
      cron = field('Cron · UTC', 'text', '0 4 * * *'),
      timeout = field('Таймаут, с', 'number', '300'),
      retries = field('Повторы', 'number', '0'),
      notify = field('Уведомления', 'checkbox'),
      nodes = nodesPicker(data.Nodes);
    function change() {
      report.box.hidden=period.box.hidden=kind.value!=='attachments';
      nodes.box.hidden = !['backup', 'verify', 'inventory'].includes(kind.value);
      retries.disabled = ['backup', 'objects', 'report', 'attachments', 'renew-ldaps','renew-external'].includes(kind.value);
      if (['renew-ldaps','renew-external'].includes(kind.value)) timeout.value = '5400';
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
            Cron: cron.value,Report:report.value,Days:+period.value,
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
        group(kind.box,report.box,period.box, label.box, cron.box, timeout.box, retries.box, notify.box),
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
  function flag(text,state){
    const tag=el('span',text);tag.className='ctrl-flag '+state;return tag;
  }
  async function pulse(){
    const period=field('Период',[['1','Сутки'],['7','Неделя'],['30','30 дней']]);
    const gpo=field('GUID наблюдаемой GPO'), output=el('div');
    async function draw(){
      const d=await api({Action:'history',Days:Number(period.value)});
      const nodes=d.Nodes||[],availability=d.Availability||[],fail=d.Failures||[];
      const names=nodes.map(n=>n.Node);
      const short=n=>n.split('.')[0];
      const links=nodes.flatMap(n=>(n.Links||[]).filter(l=>l.direction==='inbound').map(l=>({...l,dc:n.Node})));
      const bad=l=>l.failures>0||!!l.result&&l.result!=='0';
      const matrix=nodes.map(n=>[n.Node,...names.map(source=>{
        if(source===n.Node)return '—';
        const peer=links.filter(l=>l.dc===n.Node&&l.partner.toLowerCase()===source.toLowerCase());
        const errors=peer.filter(bad).length;
        return !peer.length?flag('Нет связи DRS','muted'):errors?flag('Ошибок · '+errors,'bad'):peer.some(l=>!l.lastSuccess)?flag('Нет истории','warn'):flag('В норме · '+peer.length,'ok');
      })]);
      const delays=d.Delay.Seconds||{};
      const current=names.map(name=>{
        const a=availability.find(r=>r.Node===name),n=nodes.find(r=>r.Node===name);
        const health=b=>b?flag('Доступен','ok'):flag('Сбой','bad');
        return [name,health(n.DNS),health(n.LDAP),health(n.Kerberos),a?a.Percent.toFixed(2)+' %':'—',a?a.Good+' / '+a.Samples:'—',name in delays?delays[name].toFixed(2)+' с':'—'];
      });
      tools.replaceChildren(period.box,button('Обновить',draw,true),link('Здоровье DC','/control/map'),link('Роли FSMO','/control/continuity'),link('Отчёты','/control/reports'));
      body.replaceChildren(cards({'Контроллеры':nodes.length,'Входящие связи':links.length,'Связи с ошибками':links.filter(bad).length,'FSMO в норме':(d.Roles||[]).filter(v=>v.State==='В норме').length+' / 7'}),
        card('Входящая репликация',el('p','Строки получают изменения от контроллеров в столбцах. Число обозначает количество разделов. Снимок от '+date(d.At)),
          table(['Получатель ↓  /  Источник →',...names.map(short)],matrix)),
        card('Доступность служб',el('p','Доля проверок с ответом DNS, LDAP и Kerberos. Последний замер GPO · '+date(d.Delay.At)),
          table(['Контроллер','DNS','LDAP','Kerberos','Доступность','Проверки','Задержка GPO'],current)),
        card('Наблюдение за GPO',el('p','Запустите замер, затем в другом окне измените тестовую политику. Панель 45 секунд читает версии на DC. Отсчёт идёт от первого обнаружения новой версии.'),
          group(gpo.box,button('Начать замер',async()=>{msg('Ожидание изменения версии GPO…');const r=await api({Action:'watch',ID:gpo.value.trim()});await draw();msg('Версия '+r.Version+' · без подтверждения '+(r.Missing||[]).length)}),
          button('Проверить файлы SYSVOL',async()=>{
            const r=await api({Action:'consistency',ID:gpo.value.trim()});
            output.replaceChildren(table(['Узел','LDAP','SYSVOL','Различия','Файлы'],r.controllers.map(n=>[n.dns,n.ldap,n.sysvol,n.differenceCount,details('Хеши и различия',{files:n.files,differences:n.differences,errors:n.errors})])));
          })),output),
        card('Ошибки DRS · последние 200',table(['Когда','Контроллер','Партнёр','Раздел','Ошибок подряд','Код'],fail.map(v=>[date(v.At),v.Node,v.Partner,v.Partition,v.Failures,v.Result]))),
        details('Разделы каталога',table(['Получатель','Источник','Раздел','Успешная синхронизация','Код'],links.map(l=>[l.dc,l.partner,l.partition,date(l.lastSuccess),l.result]))));
    }
    period.onchange=()=>run(draw);await draw();
  }
  async function review(){
    const d=await api(),days=field('Неактивность, дней','number','90'),id=field('GUID для проверки ACL GPO (необязательно)'),out=el('div');
    const input=()=>({Action:'review',Days:Number(days.value),ID:id.value.trim()});
    const names={privilege:'Права группы',spray:'Аномалия входов',legacy:'Устаревший протокол',offhours:'Вне рабочего времени',failures:'Ошибки входа',lock:'Блокировка'};
    const exportReview=kind=>button(kind.toUpperCase(),async()=>{
      const encoded=await api({...input(),Format:kind});
      download(Uint8Array.from(atob(encoded),c=>c.charCodeAt(0)),kind);
    });
    const data=d.Scores||[],signals=d.Signals||[];
    tools.replaceChildren(days.box,id.box,button('Проверить каталог',async()=>{
      const rows=await api(input())||[],find=field('Фильтр по объекту или признаку','search'),results=el('div');
      find.oninput=()=>{
        const subset=rows.filter(v=>[v.Category,v.Target,v.Detail].join(' ').toLowerCase().includes(find.value.toLowerCase()));
        results.replaceChildren(el('p','Найдено '+subset.length+' · показаны первые 250'),table(['Признак','Объект','Подробности','Рекомендация'],subset.slice(0,250).map(v=>[v.Category,v.Target,v.Detail,v.Advice])));
      };
      find.oninput();
      out.replaceChildren(card('Рекомендации',el('p','Даты входа компьютеров приблизительные. Проверка ACL выделяет разрешающие ACE и не вычисляет эффективные права. Экспорт повторяет проверку по всему домену.'),group(find.box,exportReview('pdf'),exportReview('xlsx')),results));
    },true),link('Детальная оценка','/control/score'));
    body.replaceChildren(cards({'Последняя оценка':data.length?data[0].Data.Score+' / 100':'—','Изменения групп':signals.filter(v=>v.Kind==='privilege').length,'Блокировки':signals.filter(v=>v.Kind==='lock'&&!v.Cleared).length,'Аномалии входа':signals.filter(v=>['spray','offhours','legacy'].includes(v.Kind)&&!v.Cleared).length}),out,
      card('События безопасности',el('p','Выборка из последних 300 событий мониторинга'),table(['Когда','Категория','Состояние','Событие'],signals.map(v=>[date(v.At),names[v.Kind],flag(v.Cleared?'Закрыто':'Событие',v.Cleared?'ok':'warn'),v.Message]))),
      card('Динамика оценки',table(['Дата','Оценка','Проверено','Возможно'],data.map(v=>[date(v.At),v.Data.Score,v.Data.Checked,v.Data.Possible]))));
  }
  async function compare(){
    const data=await api(null,'','policies'),choices=(data.Policies||[]).map(g=>[g.guid,g.displayName]);
    const left=field('Исходная политика',choices),right=field('Сравнить с',choices),scope=field('Область',[['Machine','Компьютер'],['User','Пользователь']]);
    if(choices.length>1)right.selectedIndex=1;
    const hint=el('p','Сравниваются поддерживаемые параметры ADMX текущих политик. Для отката одного параметра откройте «Версии GPO».');
    body.replaceChildren(hint);
    for(const f of [left,right,scope])f.onchange=()=>body.replaceChildren(hint);
    tools.replaceChildren(left.box,right.box,scope.box,button('Сравнить',async()=>{
      const rows=await api({Action:'compare',ID:left.value,Label:right.value,Kind:scope.value})||[];
      const lines=rows.map(v=>[v.Name,v.Key,v.Before,v.After,v.Compatibility]);
      const head=['Параметр','Ключ',left.selectedOptions[0].text,right.selectedOptions[0].text,'Шаблон'];
      body.replaceChildren(hint,card('Различия · '+rows.length,exportsFor(rows,[head,...lines]),table(head,rows.map(r=>[r.Name,r.Key,flag(r.Before,'warn'),flag(r.After,'info'),r.Compatibility]))));
    },true),link('Версии GPO','/control/policies'),link('RSoP станций','/control/estate'));
  }
  async function calendar(){
    const d=await api(),rows=d.Rows||[],picked=new Set(),term=field('Узел, издатель или субъект','search'),out=el('div'),result=el('div');
    const window=field('Показать',[['','Все сроки'],['1','До суток'],['7','До недели'],['14','До двух недель'],['30','До месяца'],['expired','Истёкшие']]);
    const crl=field('Полный CRL в PEM','file'), renewal=field('Заявки JSON с новыми CSR','file'), mode=field('Способ продления',[['file','Регистрация ответов УЦ'],['gateway','Запросить у шлюза']]);
    const count=el('strong','Выбрано 0');
    async function read(input){
      const f=input.files[0];if(!f||f.size>2**21)throw Error('Выберите файл до 2 МиБ');return f.text();
    }
    function template(){
      if(!picked.size||picked.size>25)throw Error('Выберите от 1 до 25 сертификатов');
      download(JSON.stringify([...picked].map(id=>{const [ID,Revision]=id.split('|');return {ID,Revision,CSR:'',Certificate:''}}),null,2),'json');
    }
    async function renew(){
      const File=await read(renewal);
      if(!confirm('Обработать все заявки из файла? Старые сертификаты сохранятся.'))return;
      const r=await api({Action:'renew',File,Kind:mode.value,Confirm:true});
      await calendar();body.prepend(card('Результат продления',table(['Исходный отпечаток','Результат'],Object.entries(r))));
    }
    function draw(){
      const matching=rows.filter(v=>[v.Name,v.Subject,v.Issuer].join(' ').toLowerCase().includes(term.value.toLowerCase())&&(!window.value||v.State!=='Отозван'&&(window.value==='expired'?v.State==='Истёк':new Date(v.Until)-Date.now()<=86400000*Number(window.value))));
      const groups=new Map();
      for(const row of matching.slice(0,500)){
        const key=new Date(row.Until).toLocaleString('ru-RU',{year:'numeric',month:'long'});
        if(!groups.has(key))groups.set(key,[]);
        const check=el('input');check.type='checkbox';check.setAttribute('aria-label','Выбрать '+row.Subject);
        const id=row.ID+'|'+row.Revision;
        check.checked=picked.has(id);check.onchange=()=>{if(check.checked)picked.add(id);else picked.delete(id);count.textContent='Выбрано '+picked.size};
        groups.get(key).push([row.ID&&row.State!=='Отозван'?check:'—',row.Name,row.Subject,row.Issuer||'—',date(row.Until),flag(row.State,{'Истёк':'bad','Действует':'ok','Отозван':'muted'}[row.State]||'warn')]);
      }
      out.replaceChildren(el('p','Найдено '+matching.length+' · в календаре до 500 записей'),...Array.from(groups,([month,list])=>card(month,table(['','Источник','Субъект','Издатель','Срок','Статус'],list))));
    }
    async function batch(kind){
      if(!picked.size||picked.size>25)throw Error('Выберите от 1 до 25 клиентских сертификатов');
      const ids=[...picked],label=kind==='revoke'?prompt('Необратимый отзыв у издателя. Введите ОТОЗВАТЬ для '+ids.length+' сертификатов'):'';
      if(kind==='revoke'&&label!=='ОТОЗВАТЬ')return;
      const r=await api({Action:'batch',File:kind==='crl'?await read(crl):'',Nodes:ids,Kind:kind,Label:label,Confirm:true});
      await calendar();body.prepend(card('Результат обработки',table(['Отпечаток','Результат'],ids.map(id=>[id.split('|')[0],r[id.split('|')[0]]||'Не выполнялось']))));
    }
    term.oninput=window.onchange=()=>{picked.clear();count.textContent='Выбрано 0';draw()};
    tools.replaceChildren(term.box,window.box,link('Выпуск и продление','/control/pki'),link('Планировщик','/control/automation'));
    const number=state=>rows.filter(v=>v.State===state).length;
    body.replaceChildren(cards({'Сертификаты':rows.length,'Истекли':number('Истёк'),'До суток':number('До 1 дн.'),'От 1 до 7 дней':number('До 7 дн.'),'От 7 до 14 дней':number('До 14 дн.'),'От 14 до 30 дней':number('До 30 дн.')}),
     ...(d.Warnings||[]).map(w=>el('p',w)),group(count,button('Проверить OCSP',()=>batch('ocsp')),button('Отозвать выбранные',()=>batch('revoke'))),details('Проверка по CRL и пакетное продление',group(crl.box,button('Проверить CRL',()=>batch('crl')),button('Скачать список для продления',template),mode.box,renewal.box,button('Обработать заявки',renew),el('p','Заполните CSR и ответ УЦ в JSON. Для шлюза оставьте Certificate пустым. Закрытые ключи остаются на станциях.'))),result,out);
    draw();
  }
  async function playbooks(){
    const data=await api(),rules=data.Rules||[],runs=data.Runs||[];
    const events={replication:'Сбой репликации',lock:'Блокировка пользователя',certificate:'Истекает сертификат',backup:'Устарела копия',service:'Служба остановлена',privilege:'Изменение прав группы',spray:'Аномалия входов',expiring:'Истекает пароль',stale:'Нет связи со станцией',forbidden:'Запрещённое ПО',absence:'Началось замещение'};
    const actions={notify:'Уведомить администратора',incident:'Открыть инцидент',sysvol:'Сверить SYSVOL',certificates:'Проверить сертификаты',score:'Оценить безопасность',drill:'Проверить внешнюю копию','user-mail':'Написать пользователю',schedule:'Согласовать запуск задания'};
    const states={pending:'На согласовании',running:'Выполняется',failed:'Ошибка',done:'Готово',cancelled:'Отменено',queued:'В очереди',ready:'Ожидает'};
    const event=field('Когда',(data.Events||[]).map(k=>[k,events[k]])),action=field('Выполнить',(data.Actions||[]).map(k=>[k,actions[k]])),task=field('Включённое задание',Object.entries(data.Tasks||{}));
    action.onchange=()=>{task.box.hidden=action.value!=='schedule'};action.onchange();
    const update=async(input)=>{await api({...input,Confirm:true});await playbooks()};
    const apply=(text,r,what)=>button(text,async()=>{
      if(['approve','delete'].includes(what)&&!confirm(text+' · '+(r.Data.Result||events[r.Data.Trigger])+'?'))return;
      await update({Action:what,ID:r.ID,Revision:r.Revision});
    });
    tools.replaceChildren(link('К планировщику','/control/automation'),link('Инциденты','/control/incidents'));
    body.replaceChildren(cards({'Включено':rules.filter(v=>v.Data.Enabled).length,'Приостановлено':rules.filter(v=>!v.Data.Enabled).length,'На согласовании':runs.filter(v=>v.Data.Status==='pending').length,'Ошибки в журнале':runs.filter(v=>v.Data.Status==='failed').length}),
      card('Новый сценарий',group(event.box,el('strong','→'),action.box,task.box,button('Включить сценарий',async()=>{
        if(action.value==='schedule'&&!task.value)throw Error('Сначала включите подходящее задание в планировщике');
        if(confirm(events[event.value]+' → '+actions[action.value]+'?'))await update({Action:'save',Kind:event.value,Status:action.value,ID:task.value});
      },true)),el('p','Новые события обрабатываются при мониторинге. Для запуска задания требуется подтверждение другого администратора в течение суток.')),
      card('Правила',table(['Событие','Действие','Автор','Состояние','Управление'],rules.map(r=>[events[r.Data.Trigger],r.Data.Label||actions[r.Data.Action],r.Data.Owner,flag(r.Data.Enabled?'Включено':'Пауза',r.Data.Enabled?'ok':'muted'),group(apply(r.Data.Enabled?'Пауза':'Включить',r,'toggle'),apply('Удалить',r,'delete'))]))),
      card('Журнал выполнения',table(['Время','Условие','Объект','Действие','Состояние','Результат'],runs.map(r=>[date(r.Data.At),events[r.Data.Trigger],r.Data.Subject,actions[r.Data.Action],flag(states[r.Data.Status]||r.Data.Status,{failed:'bad',pending:'warn',done:'ok'}[r.Data.Status]||'muted'),r.Data.Status==='pending'?group(el('span',r.Data.Result),apply('Подтвердить',r,'approve'),apply('Отменить',r,'cancel')):r.Data.Result]))));
  }
  async function estate() {
    const term=field('Станция, ОС или серийный номер','search');
    const pkg=field('Программа или версия','search');
    const state=field('Состояние',[['','Все станции'],['updates','Есть обновления'],['unknown','Нет сведений об обновлениях'],['forbidden','Запрещённое ПО'],['stale','Сбой опроса или снимок старше 48 ч']]);
    let results=[], query={}, offset=0;
    async function inspect(row){
      const v=await api({Action:'inspect',Kind:row.Platform,ID:row.Node});
      const requested=field('Ожидаемые GPO · по одному имени или ID в строке','textarea');
      const compare=el('div'), statuses={applied:'Применена',disabled:'Отключена',filtered:'Исключена фильтром',denied:'Нет доступа',unknown:'Неизвестно'};
      const scope=field('Область',[['computer','Компьютер'],['user','Пользователь']]);
      function redraw(){
        const observed=scope.value==='computer'?v.Policies:v.UserPolicies;
        const expected=[...new Set(requested.value.split('\n').map(s=>s.trim()).filter(Boolean))];
        const rows=(observed||[]).map(p=>[p.Name,p.ID,statuses[p.Status],p.Version]);
        const differences=expected.map(name=>{
          const match=(observed||[]).filter(p=>[p.ID,p.Name].some(s=>s.toLowerCase()===name.toLowerCase()));
          return [name,!observed?'Нет данных':match.length>1?'Уточните ID':match.length?statuses[match[0].Status]:'Не найдена в RSoP'];
        });
        const rules=new Map();
        for(const entry of v.Settings||[]){
          if(entry.Scope!==scope.value)continue;
          const key=(entry.Key+' · '+entry.Name).toLowerCase();
          if(!rules.has(key))rules.set(key,[]);
          rules.get(key).push(entry);
        }
        const ordered=[...rules.values()].map(group=>group.sort((a,b)=>a.Priority-b.Priority));
        const conflicts=ordered.filter(g=>new Set(g.map(v=>v.GPO)).size>1);
        const projection=g=>[g[0].Key,g[0].Name,g.map(v=>v.Priority+' · '+v.GPO).join(' → ')];
        const head=['Ключ','Параметр','Приоритет и GPO'];
        compare.replaceChildren(
          ...(expected.length?[table(['Ожидаемая политика','Фактический результат'],differences)]:[]),
          observed?table(['Политика','Идентификатор','Статус','Версия'],rows):el('p','Нет сведений RSoP для выбранной области'),
          el('h3','Пересечения параметров · '+conflicts.length),
          el('p','Приоритет 1 — старший. Несколько источников одного параметра требуют проверки. Значения реестра не собираются.'),
          ...(conflicts.length?[table(head,conflicts.map(projection))]:[]),
          details('Все параметры реестра · '+ordered.length,table(head,ordered.map(projection))));
      }
      requested.oninput=scope.onchange=redraw;
      redraw();
      const programs=field('Поиск в списке программ','search',''+(query.Package||'')), found=el('div');
      programs.oninput=()=>found.replaceChildren(table(['Название и версия'],(v.Packages||[]).filter(p=>p.toLowerCase().includes(programs.value.toLowerCase())).map(p=>[p])));
      programs.oninput();
      const history=(v.History||[]).map(c=>[date(c.At),c.Hardware?.join(', '),c.Added?.join(', '),c.Removed?.join(', '),c.More]);
      const linux=el('div');
      if(row.Platform==='Linux'){
        const check=field('Ожидаемый GUID или имя GPO','search'), outcome=el('p');
        check.oninput=()=>outcome.textContent=!check.value?'':!v.GPResult?'Нет данных gpresult':v.GPResult.toLowerCase().includes(check.value.trim().toLowerCase())?'Упоминается в gpresult. Проверьте раздел применения.':'Не найдено в отчёте';
        linux.append(el('pre',v.Policy||'Нет данных gpupdate'),check.box,outcome,el('pre',v.GPResult||'Нет данных gpresult'));
      }
      tools.replaceChildren(button('Вернуться к реестру',show),el('strong',row.Node),el('span',row.OS));
      body.replaceChildren(row.Platform==='Windows'?card('Результирующие политики',group(scope.box,el('p',v.User?v.User+' · '+date(v.UserAt):'Пользовательский сеанс не указан')),requested.box,compare):card('Диагностика политик Альт',linux),
        card('Локальные администраторы',v.Admins?table(['Участник'],v.Admins.map(u=>[u])):el('p','Нет сведений'),button('Отправить инвентаризацию в GLPI',async()=>{
 if(!confirm('Передать имя, ОС, производителя, модель и серийный номер '+row.Node+' в настроенный GLPI?'))return;
 await api({Action:'glpi-send',ID:row.Node,Kind:row.Platform.toLowerCase(),Confirm:true},'','exchange');msg('GLPI принял запрос');
 })),
        card('Изменения оборудования и ПО',table(['Когда','Оборудование','Добавлено','Удалено','Ещё'],history)),
        card('Установленные программы',programs.box,found));
    }
    function show(){
      const controls=group(term.box,pkg.box,state.box,button('Найти',loadRows,true));
      tools.replaceChildren(controls,link('Подключить Windows','/control/exchange'),link('Опросить Linux','/control/systems'));
      const head=['Узел','ОС','Модель','Снимок','Программ','Обновления','Запрещено','Найдено','Изменений'];
      const cells=r=>[r.Node,r.OS||r.Platform,r.Model,date(r.At)+(r.Offline?' · Нет связи':''),r.Programs<0?'—':r.Programs,r.Update,r.Forbidden||'—',r.Match||'—',r.Changes];
      const nav=group(exportsFor(results,[head,...results.map(cells)]),button('Excel',async()=>{
        const encoded=await api({Action:'excel',Filter:query});
        download(Uint8Array.from(atob(encoded),c=>c.charCodeAt(0)),'xlsx');
      }));
      if(offset)nav.append(button('Назад',()=>{offset-=100;show()}));
      if(results.length>offset+100)nav.append(button('Далее',()=>{offset+=100;show()}));
      body.replaceChildren(cards({'В выборке':results.length,'Windows':results.filter(r=>r.Platform==='Windows').length,'Linux':results.filter(r=>r.Platform==='Linux').length,'Есть обновления':results.filter(r=>r.Update==='Есть').length,'Запрещённое ПО':results.filter(r=>r.Forbidden).length}),
        card('Станции · '+(results.length?offset+1:0)+'–'+Math.min(offset+100,results.length),nav,
        table(head,results.slice(offset,offset+100).map(r=>[!r.At || r.At.startsWith("0001-") ? r.Node : button(r.Node,()=>inspect(r)),...cells(r).slice(1)]))));
    }
    async function loadRows(){
      query={Text:term.value,Package:pkg.value,State:state.value};
      results=await api({Action:'find',Filter:query}); offset=0;show();
    }
    await loadRows();
  }

  async function absences(){
    const data=await api(), result=el('div');
    const login=field('Логин сотрудника'), deputy=field('Замещающий сотрудник');
    const kind=field('Причина',[['leave','Отпуск'],['trip','Командировка']]);
    const start=field('Начало','datetime-local'), end=field('Окончание','datetime-local');
    const access=field('Временная группа',[['','Без передачи прав'],...data.Groups]);
    const file=field('CSV из 1С · до 100 строк','file');
    const labels={scheduled:'Запланировано',active:'Действует',complete:'Завершено',expired:'Срок прошёл',cancelled:'Отменено',review:'Нужна проверка'};
    const cells=v=>[v.Login,v.Kind==='leave'?'Отпуск':'Командировка',date(v.Start),date(v.End),v.Deputy||'—',v.Group||'—'];
    const headers=['Сотрудник','Причина','Начало','Окончание','Заместитель','Временная группа'];
    const month=field('Месяц','month'),calendar=el('div');
    month.value=new Date().toISOString().slice(0,7);
    function refresh(){
      const from=new Date(month.value+'-01T00:00:00'),to=new Date(from);
      to.setMonth(to.getMonth()+1);
      const rows=data.Rows.filter(r=>!month.value||(new Date(r.Data.Start)<to&&new Date(r.Data.End)>from)).reverse();
      calendar.replaceChildren(table([...headers,'Статус','Действия'],rows.map(r=>[...cells(r.Data),labels[r.Data.Status],r.Data.Status==='scheduled'?button('Отменить',async()=>{
        if(!confirm('Отменить запланированное отсутствие '+r.Data.Login+'?'))return;
        await api({Action:'cancel',ID:r.ID,Revision:r.Revision,Confirm:true});await absences();
      }):'—'])));
    }
    refresh();month.onchange=refresh;
    async function preview(importFile){
      result.replaceChildren();
      const input={Action:'preview'};
      if(importFile){
        if(!file.files[0]||file.files[0].size>1000000)throw Error('Выберите CSV до 1 МБ');
        input.File=await file.files[0].text();
      }else{
        if(!login.value||!start.value||!end.value)throw Error('Укажите логин и период');
        input.Absence={Login:login.value,Deputy:deputy.value,Kind:kind.value,Group:access.value,Start:new Date(start.value),End:new Date(end.value)};
      }
      const plan=await api(input);
      result.append(card('Проверка перед записью',table(headers,plan.Plans.map(cells)),button('Внести в календарь',async()=>{
        if(!confirm('Подтвердить записи и указанную временную передачу прав?'))return;
        await api({...input,Action:'book',Confirm:true,Revision:plan.Revision});await absences();
      },true)));
    }
    tools.replaceChildren(month.box,link('Кадровые операции','/control/people'));
    body.replaceChildren(card('Отпуска и командировки',calendar),
      card('Новое отсутствие',group(login.box,kind.box,start.box,end.box),group(deputy.box,access.box),
        el('p','Можно передать одну разрешённую группу на срок до 90 дней. Исходные права сотрудника сохраняются. По окончании срока панель отзовёт выданный доступ.'),
        button('Проверить запись',()=>preview(false),true),
        details('Обмен с 1С',group(file.box,button('Проверить CSV',()=>preview(true)),button('Шаблон CSV',()=>download('login;kind;start;end;deputy;group\r\n','csv'))))),result);
  }
  async function continuity(){
    const d=await api();
    const issuer=field('Издатель',[['local','Локальный УЦ'],...(d.External?[['external','Внешний УЦ']]:[]),...(d.Issuers||[]).map(x=>['cus/'+x,'ЦУС-ГОСТ · '+x])]);
    const intermediate=field('Промежуточный УЦ в PEM (необязательно)','file'),gpo=field('GUID отдельной GPO для Windows'), certificate=el('div');
    const section=field('Раздел архива',d.Sections), file=field('Архив JSONL.GZ до 2 МиБ','file'), summary=el('div');
    async function trust(){
      certificate.replaceChildren();
      const pem=intermediate.files[0];if(pem&&pem.size>32768)throw Error('Максимальный размер PEM 32 КиБ');
      const input={Action:'root',ID:gpo.value.trim(),Kind:issuer.value,Certificate:pem?await pem.text():''};
      const root=await api(input);
      certificate.append(el('p',root.Subject+' · LocalMachine / '+root.Store+' · до '+date(root.Expires)),el('pre','SHA-256 · '+root.SHA256),
        ...(!pem?[button('Скачать PEM для Альт',()=>download(root.PEM,'crt')),link('Доставка через helper','/control/systems')]:[]));
      if(root.Revision){
        const hash=field('Подтвердите SHA-256 по независимому источнику');
        certificate.append(hash.box,button('Добавить сертификат в GPO',async()=>{
          if(!confirm('Добавить сценарий PowerShell для установки УЦ в '+root.Store+' при запуске компьютера в '+input.ID+'?'))return;
          await api({...input,Revision:root.Revision,Confirm:true,Label:hash.value.trim().toLowerCase()});
          certificate.replaceChildren(el('p','Политика обновлена. Проверьте применение на пилотном компьютере.'));
        }));
      }
    }
    async function archive(){
      summary.replaceChildren();
      const upload=file.files[0];if(!upload||upload.size>2**21)throw Error('Выберите архив до 2 МиБ');
      const buf=new Uint8Array(await upload.arrayBuffer());let binary='';
      for(let i=0;i<buf.length;i+=16384)binary+=String.fromCharCode(...buf.subarray(i,i+16384));
      const input={Action:'archive',Kind:section.value,File:btoa(binary)};
      const check=await api(input);
      summary.append(el('p',check.BaseDN+' · '+check.Kind+' · записей '+check.Count),el('pre',check.SHA256),button('Импортировать архив',async()=>{
        if(!confirm('Включить этот архив в поиск по истории домена?'))return;
        await api({...input,Revision:check.SHA256,Confirm:true});
        summary.replaceChildren(el('p','Архив включён в поиск по истории.'));
      }));
    }
    tools.replaceChildren(link('Карта и передача ролей','/control/map'),link('Резервные копии','/control/recovery'),link('Планировщик','/control/automation'));
    const peers=Object.entries(d.Peers);
    body.replaceChildren(cards({'Активный узел':d.Leader.Host||'—','Синхронизация':d.Sync?'Включена':'Отключена','Резервных узлов':peers.length,'Владельцы FSMO':d.Roles.filter(v=>v.State==='В норме').length+' / 7'}),
      card('Роли FSMO',el('p','Снимок домена · '+date(d.At)),table(['Роль','Контроллер','Состояние'],d.Roles.map(v=>[v.Role,v.Owner||'—',v.State]))),
      card('Резервная панель',peers.length?table(['Узел','Состояние'],peers.map(([n,ok])=>[n,ok?'Базовые настройки совпадают':'Проверьте синхронизацию, версию и настройки'])):el('p','Нет сигналов резервных узлов за 30 секунд.')),
      ...(d.Handover&&peers.length===1&&peers[0][1]?[card('Плановое переключение',el('p','Дождитесь окончания всех операций. Активная служба остановится, резервная получит блокировку PostgreSQL. После проверки потребуется запустить прежнюю службу вручную.'),
 button('Подготовить переключение',async()=>{
 const input={Action:'handover',ID:peers[0][0]};
 const p=await api(input);
 const value=prompt('Переход на '+input.ID+'. Для остановки текущего сервера введите '+p.Host);
 if(value!==p.Host)return;
 msg(await api({...input,Label:value,Revision:p.Revision,Confirm:true}));
 }))]:[]),
 card('Проверки восстановления объектов',el('p','Копия разворачивается во временном каталоге. Проверяются SHA-256, домен и структура объектов без записи в LDAP.'),
 table(['Когда','Копия','Объектов'],(d.Drills||[]).map(r=>[date(r.At),r.Data.Backup,r.Data.Objects]))),
 card('Проверка внешних копий',table(['Копия','Сохранена','Контрольная сумма','Пробное чтение'],(d.Backups||[]).map(r=>[r.Name,date(r.At),button('Проверить SHA-256',async()=>{
        await api({Action:'verify',ID:r.ID});msg('Контрольная сумма совпала · '+r.Name);
      }),button('Развернуть в изоляции',async()=>{const v=await api({Action:'drill',ID:r.ID});await continuity();msg('Проверено объектов · '+v.Objects)})]))),
      card('Доверенные корневые и промежуточные сертификаты',group(issuer.box,gpo.box,intermediate.box),el('p','Оставьте GUID пустым, чтобы проверить срок или скачать корень. Для Windows укажите отдельную политику с пустым разделом PowerShell при запуске компьютера.'),
        button('Проверить сертификат и политику',trust),certificate),
      card('Перенос архива истории',el('p','Для файлов без метки домена заранее подтвердите SHA-256, домен и раздел в legacy-archives.json.'),
        group(section.box,file.box,button('Проверить архив',archive)),summary));
  }

  async function exchange(issued = null) {
    const data=await api();
    const search=field('Поиск по узлам','search'), list=el('div'), detail=el('div');
    const windows=field('Отчёт windows-inventory.ps1','file'), proxmox=field('JSON cluster/resources из Proxmox','file');
    const text=async f=>{
      if(!f.files[0]||f.files[0].size>1000000)throw Error('Выберите JSON до 1 МБ');
      return f.files[0].text();
    };
    const exportGLPI=(id,kind)=>button('Скачать GLPI',async()=>{
      const record=await api({Action:'glpi',ID:id,Kind:kind});
      download(JSON.stringify(record,null,2),'json');
    });
    const station=field('DNS-имя станции Windows'), secret=el('div');
    station.placeholder='win01.example.org';
    const agents=data.Agents, received=data.Received;
    const stations=[...new Set([...data.Windows,...Object.keys(agents)])].sort();
    const secure=location.protocol==='https:';
    const issue=async (ID,Revision='')=>{
      if(!ID)throw Error('Введите полное DNS-имя станции');
      if(!confirm((Revision?'Заменить токен для ':'Выпустить токен для ')+ID+'?'))return;
      const key=await api({Action:'issueWindows',ID,Revision,Confirm:true});
      await exchange(key);
    };
    if(issued?.Token){
      const token=field('Одноразовый показ токена для '+issued.Node,'text',issued.Token);
      token.readOnly=true;
      token.autocomplete='off';
      secret.append(token.box,el('p','Скопируйте токен в запрос PowerShell. После закрытия его можно только заменить.'),
        el('code','.\\windows-inventory.ps1 -Register '+location.origin),
        button('Скрыть токен',()=>secret.replaceChildren()));
    }
    const showWindows=async n=>{
      const d=await api({Action:'readWindows',ID:n});
      const policies=d.Policies||[], packages=d.Packages||[];
      const status={applied:'Применена',disabled:'Отключена',denied:'Нет доступа',filtered:'Исключена фильтром',unknown:'Неизвестно'};
      const filter=field('Найти политику или программу','search'),results=el('div');
      const render=()=>{
        const q=filter.value.trim().toLowerCase();
        const rows=policies.filter(p=>[p.Name,p.ID,status[p.Status]].join(' ').toLowerCase().includes(q))
          .map(p=>[p.Name,status[p.Status],p.Version,p.ID]);
        const found=packages.filter(p=>p.toLowerCase().includes(q));
        results.replaceChildren(el('h3','Политики компьютера · RSoP'),
          !d.Policies?el('p','Нет данных RSoP. Проверьте права на чтение и версию сборщика.'):
          rows.length?table(['Политика','Результат','Версия','Идентификатор'],rows):el('p','Политик в выборке нет'),
          el('h3','Установленные программы · '+found.length),
          found.length?table(['Название и версия'],found.map(p=>[p])):el('p','Программ в выборке нет'));
      };
      filter.oninput=render;
      render();
      detail.replaceChildren(group(button('К списку',draw),el('h3',n),exportGLPI(n,'windows')),
        el('p',[date(d.At),d.Source==='agent'?'Агент':'Файл',d.OS,d.Model,d.CPU].filter(Boolean).join(' · ')),
        cards({'Память':d.RAM?(d.RAM/2**30).toFixed(1)+' ГиБ':'—','Программ':packages.length,
          'Политик применено':d.Policies?policies.filter(p=>p.Status==='applied').length:'—',
          'Исключено фильтром':d.Policies?policies.filter(p=>p.Status==='filtered').length:'—'}),
        filter.box,results,details('Оборудование и программы',d));
    };
    let matches={};
    const draw=()=>{
      const q=search.value.toLowerCase();
      const names=data.Hosts.filter(n=>n.includes(q));
      list.replaceChildren(el('p','Найдено узлов · '+names.length+' · показаны первые 250'),table(
        ['Узел','Proxmox','Обмен'],names.slice(0,250).map(n=>[
          n,matches[n]?.map(v=>[v.Node,v.Type,v.VMID,v.Status].join(' · ')).join(', '),
          group(exportGLPI(n,'linux'),button('Создать в Zabbix',async()=>{
            if(!confirm('Создать узел '+n+' с настроенными группой и шаблоном в Zabbix?'))return;
            await api({Action:'zabbix',ID:n,Confirm:true});await exchange();msg('Zabbix подтвердил создание узла '+n);
          }))
        ])));
      const reports=stations.filter(n=>n.includes(q));
      const rows=reports.map(n=>{
        const at=received[n]?.At;
        const state=!at?'Нет отчёта':Date.now()-Date.parse(at)>48*3600000?'Старше 48 ч':'Получен';
        return [n,state,date(at),agents[n]?'Выдан':'Нет'];
      });
      const headers=['Станция','Отчёт','Получен панелью','Токен'];
      detail.replaceChildren(group(el('p','Станций · '+rows.length+(rows.length>250?' · показаны первые 250':'')),
          exportsFor(rows.map(row=>Object.fromEntries(headers.map((h,i)=>[h,row[i]]))),[headers,...rows])),
        table([...headers,'Действия'],rows.slice(0,250).map(row=>{
          const n=row[0],rev=agents[n]?.Revision,actions=group();
          if(received[n])actions.append(button('Открыть отчёт',()=>showWindows(n),true));
          if(secure)actions.append(button(rev?'Заменить токен':'Выдать токен',()=>issue(n,rev)));
          if(secure&&rev)actions.append(button('Отозвать',async()=>{
            if(!confirm('Прекратить приём отчётов агента '+n+'?'))return;
            await api({Action:'revokeWindows',ID:n,Revision:rev,Confirm:true});await exchange();
          }));
          return [...row,actions];
        })));
    };
    search.oninput=draw;
    tools.replaceChildren(search.box,button('Скачать Ansible JSON',()=>download(JSON.stringify(data.Ansible,null,2),'json')),link('Компьютеры','/control/fleet'));
    body.replaceChildren(
      card('Инвентаризация Windows',
        el('p','Токен разрешает только отправку отчётов одной станции. Импорт не добавляет компьютер в список управляемых узлов.'),
        secure?group(station.box,button('Выпустить токен',()=>issue(station.value.trim()))):el('p','Для управления токенами откройте панель по HTTPS.'),
        secret,details('Ручной импорт JSON',group(windows.box,button('Загрузить отчёт',async()=>{
          const File=await text(windows);
          if(!confirm('Сохранить отчёт для '+JSON.parse(File).Node+' с заменой предыдущей версии?'))return;
          await api({Action:'windows',File,Confirm:true});await exchange();
        }))),detail),
      card('Настроенные узлы',el('p','Ansible использует только список настроенных узлов. Для GLPI нужен успешный опрос. В Zabbix заранее выберите группу и шаблон без обязательного интерфейса в настройках сервера.'),group(proxmox.box,button('Сопоставить ВМ',async()=>{
         matches=await api({Action:'proxmox',File:await text(proxmox)});draw();
         msg('Сопоставлено узлов · '+Object.keys(matches).length);
      })),list),
      card('Последние операции Zabbix',table(['Когда','Кто','Узел','Результат'],(data.History||[]).map(r=>[date(r.At),r.Data.Actor,r.Data.Node,r.Data.OK?'Создан':'Проверьте в Zabbix']))));
    draw();
  }
  async function timeline() {
    const kind = field('Раздел', [
      ['sample', 'Нагрузка DC'],
      ['partition','Репликация по разделам'],
      ['score', 'Оценка'],
      ['event', 'События'],
      ['job', 'Задания'],
      ['note', 'Комментарии'],
      ['configuration', 'Конфигурация'],
      ['change', 'Изменения каталога'],
      ['delivery', 'Уведомления'],
      ['accessHistory', 'Выдача прав'],
      ['roleHistory', 'Делегирование разделов'],
      ['batch', 'Кадровые операции'],
    ]);
    const from = field('С', 'datetime-local'),
      until = field('По', 'datetime-local'),
      q = field('Поиск', 'search'),
      archive = field('Поиск в архивах с меткой домена', 'checkbox'),
      metric = field('График', ['CPU', 'Memory', 'Disk', 'Drift', 'Score', ['AgeSeconds','С момента репликации, с'], ['Failures','Ошибки репликации']]),
      node = field('Узел', [['', 'Все']]);
    async function load() {
      const p = new URLSearchParams({ kind: kind.value });
      if (from.value) p.set('from', new Date(from.value).toISOString());
      if (until.value) p.set('until', new Date(until.value).toISOString());
      if (archive.checked) {
        p.set('archive', '1');
        p.set('term', q.value.trim());
      }
      const loadedKind = kind.value;
      const data = await api(null, '?' + p);
      node.length = 1;
      for (const name of new Set(data.Rows.map((r) => r.Data.Node).filter(Boolean)))
        node.add(new Option(name, name));
      metric.value = loadedKind === 'score' ? 'Score' : loadedKind === 'partition' ? 'AgeSeconds' : 'CPU';
      function draw(offset = 0) {
        const rows = data.Rows.filter(
          (r) =>
            (!node.value || r.Data.Node === node.value) &&
            (data.Archive || JSON.stringify(r.Data).toLowerCase().includes(q.value.toLowerCase())),
        );
        body.replaceChildren(
          el(
            'p',
            (data.Archive ? 'Архив домена · для нового поиска нажмите «Показать» · ' : data.Driver + ' · хранение ' + data.Days + ' дн. · ') +
              rows.length +
              ' записей' +
              (data.Truncated ? ' · неполная выборка, сузьте период или уточните поиск' : ''),
          ),
        );
        const series = new Map();
        for (const r of rows) {
          const v = r.Data[metric.value],
            k = loadedKind==='partition'?[r.Data.Node,r.Data.Partner,r.Data.Direction,r.Data.Partition].join(' · '):r.Data.Node || 'Домен';
          if (typeof v !== 'number') continue;
          if (!series.has(k)) series.set(k, []);
          series.get(k).push([Date.parse(r.At), v]);
        }
        const limit = 12;
        if (series.size > limit) {
          const prev = button('Предыдущие графики', () => draw(offset - limit));
          const next = button('Следующие графики', () => draw(offset + limit));
          prev.disabled = offset === 0;
          next.disabled = offset + limit >= series.size;
          body.append(group(prev, el('span', 'Графики ' + (offset+1) + '–' + Math.min(offset+limit,series.size) + ' из ' + series.size), next));
        }
        for (const [name, points] of Array.from(series).slice(offset, offset+limit)) {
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
                metric.selectedOptions[0].textContent +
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
      q.oninput = data.Archive ? () => msg('Нажмите «Показать» для нового поиска в архиве') : () => draw();
      metric.onchange = node.onchange = () => draw();
      draw();
    }
    tools.replaceChildren(
      kind.box,
      from.box,
      until.box,
      ...(!readOnly ? [archive.box] : []),
      readButton('Показать', load, true),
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
  async function fleet() {
    const admin = root.dataset.observer !== 'true';
    const states = {
      online: 'Есть связь',
      offline: 'Нет ответа',
      unknown: 'Не проверены',
      missing: 'Нет helper',
      stale: 'Старше суток',
      updates: 'Есть обновления',
      forbidden:'Запрещённое ПО',unverified:'Нет свежего списка RPM',
      policy: 'Ошибка gpupdate',
      low: 'Диск менее 10%',
      reboot: 'Нужен перезапуск',
    };
    const fields = {
      Text: field('Узел, модель или номер', 'search'),
      OU: field('Фрагмент DN подразделения'),
      OS: field('ОС'),
      Package: field('Имя пакета'),
      State: field('Статус', [['', 'Все'], ...Object.entries(states)]),
    };
    const label = field('Название динамической группы'),
      detail = el('div'),
      listing = el('div'),
      filters = el('div');
    const values = () => Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, v.value]));
    async function open(d) {
      const p = await api({ Action: 'device', ID: d.Node }),
        v = p.Inventory;
      const c = card(
        d.Node,
        details('Объект каталога', p.Computer || 'Нет данных'),
        details('Сертификаты в AD', p.Certificates || p.CertificateWarning || 'Нет данных'),
        details('Запрещённое ПО по инвентаризации',d.Forbidden||[]),
        details('Модель GPO и причины фильтрации', p.Model || 'Модель недоступна'),
        ...(v?.GPResult && p.Model?.sections ? [details('Сверка модели с gpresult',group(
          el('p','Сопоставление по GUID в тексте отчёта. Упоминание само по себе не подтверждает применение. Проверьте раздел отчёта и фильтры.'),
          table(['Политика','Связь','Модель','GUID в gpresult'],p.Model.sections.flatMap(section=>(section.links||[]).map(l=>{
            const id=(l.guid||'').replace(/[{}]/g,'').toLowerCase();
            return [l.name,l.enabled?'Включена':'Выключена',l.reason||'—',!id?'Нет GUID':v.GPResult.toLowerCase().includes(id)?'Найден':'Не найден'];
          })))
        ))]:[]),
      );
      if (v)
        c.append(
          cards({
            Производитель: v.Vendor,
            Модель: v.Model,
            'Серийный номер': v.Serial,
            Процессор: v.CPU,
            RAM: Math.round(v.RAM / 1073741824) + ' ГБ',
            Загрузка: v.Load,
          }),
          details('Сеансы и локальные администраторы', [v.Sessions, v.Admins]),
          details('SMART, диски и температура', [v.SMART, v.Disks, v.Thermal]),
          details('Пакеты и обновления', [v.Packages, v.Updates]),
          details('gpresult · применённые политики компьютера',v.GPResult||'Нет отчёта. Проверьте gpresult на станции.'),
          details('Службы и применение политик', [v.Units, v.Policy]),
        );
      else c.append(el('p', 'Нет текущих данных helper'), details('Сохранённые пакеты', p.Packages || []));
      if (admin && d.Wake)
        c.append(
          button('Wake-on-LAN', async () => {
            if (confirm('Отправить сигнал включения ' + d.Node + '?'))
              msg(await api({ Action: 'wake', ID: d.Node, Confirm: true }));
          }),
        );
      if (admin && d.Registered && d.Workstation) {
        const unit = field('Служба', [
            'gpupdate.service',
            'sambaadm-upgrade.service',
            'sssd.service',
            'chronyd.service',
            'zabbix-agent.service',
          ]),
          q = field('Поиск в журнале', 'search'),
          out = el('pre');
        c.append(
          group(
            unit.box,
            q.box,
            button('Показать журнал', async () => {
              out.textContent = '';
              out.textContent =
                (await api({ Action: 'journal', ID: d.Node, Kind: unit.value, Comment: q.value })) ||
                'Нет совпадений';
            }),
          ),
          out,
        );
      }
      detail.replaceChildren(c);
      detail.scrollIntoView({ block: 'start' });
    }
    async function list(offset = 0) {
      const d = await api({ Action: 'filter', Filter: values(), Wave: offset }),
        rows = d.Devices || [];
      const preset = field('Динамические группы', [
        ['', 'Выберите группу'],
        ...(d.Filters || []).map((x) => [x.ID, x.Data.Label]),
      ]);
      preset.onchange = () =>
        run(async () => {
          const v = d.Filters.find((x) => x.ID === preset.value)?.Data.Filter;
          for (const [k, f] of Object.entries(fields)) f.value = v?.[k] || '';
          await list();
        });
      const stats = { 'В каталоге и реестре': d.Total };
      for (const [k, n] of Object.entries(states)) stats[n] = d.Counts?.[k] || 0;
      filters.replaceChildren(
        cards(stats),
        group(
          preset.box,
          admin
            ? button('Удалить группу', async () => {
                const x = d.Filters.find((x) => x.ID === preset.value);
                if (x && confirm('Удалить ' + x.Data.Label + '?')) {
                  await api({ Action: 'deleteFilter', ID: x.ID, Revision: x.Revision, Confirm: true });
                  await list();
                }
              })
            : el('span'),
        ),
      );
      const nav = group(el('strong', 'Найдено · ' + d.Count));
      if (offset) nav.append(button('Назад', () => list(offset - 100)));
      if (offset + 100 < d.Count) nav.append(button('Далее', () => list(offset + 100)));
      const selected = rows.filter((x) => x.Registered).map((x) => x.Node);
      if (admin && selected.length > 0 && selected.length <= 64)
        nav.append(
          link(
            'Открыть в парке Linux · ' + selected.length,
            '/control/systems?' + new URLSearchParams(selected.map((x) => ['node', x])),
          ),
        );
      const head = [
        'Компьютер',
        'Связь',
        'Последняя проверка',
        'ОС',
        'Модель',
        'Helper',
        'Обновления',
        'Сигналы',
      ];
      const valuesList = rows.map((x) => [
        x.Node,
        states[x.State],
        date(x.At),
        x.OS,
        x.Model,
        x.Version,
        x.At && !x.At.startsWith('0001') && x.Updates >= 0 ? x.Updates : '—',
        [x.Forbidden?.join(', '),x.PackageUnknown&&states.unverified,x.PolicyFailure && states.policy, x.LowSpace && states.low, x.Reboot && states.reboot]
          .filter(Boolean)
          .join(' · '),
      ]);
      listing.replaceChildren(
        el(
          'p',
          d.Warning ||
            'Состояние на момент последней инвентаризации. При потере связи показаны последние известные параметры.',
        ),
        nav,
        table(
          head,
          valuesList.map(([name, ...rest], i) => [button(name, () => open(rows[i])), ...rest]),
        ),
        exportsFor(rows, [head, ...valuesList]),
      );
      detail.replaceChildren();
    }
    const search = group(
      ...Object.values(fields).map((f) => f.box),
      button('Найти', () => list(), true),
    );
    body.replaceChildren(
      filters,
      search,
      admin
        ? group(
            label.box,
            button('Сохранить условия', async () => {
              await api({ Action: 'saveFilter', Label: label.value, Filter: values() });
              label.value = '';
              await list();
            }),
          )
        : el('span'),
      listing,
      detail,
    );
    await list();
  }
  async function roles() {
    const d = await api(),
      sections = Object.entries(d.Sections),
      label = field('Название роли'),
      dn = field('Группа AD · полный DN'),
      days = field('Срок в днях', 'number', '30');
    days.min = 1;
    days.max = 365;
    const options = nodesPicker(sections.map((x) => x[1]));
    const presets = [
      ['Аудитор', ['history', 'incidents', 'score']],
      ['Безопасность', ['score', 'incidents', 'rights', 'map']],
      ['Linux', ['fleet', 'policies']],
      ['PKI', ['pki', 'map']],
      ['Наблюдатель', ['map', 'domains', 'score']],
    ];
    const enabled = card(
      'Доступ к разделам',
      el(
        'p',
        'Прямое членство проверяется при каждом запросе. Можно делегировать просмотр, моделирование, поиск и инвентаризацию. Изменения в домене и запуск команд в эти права не входят.',
      ),
    );
    if (d.Enabled)
      enabled.append(
        group(
          ...presets.map(([name, keys]) =>
            button(name, () => {
              label.value = name;
              options.select(keys.map((k) => d.Sections[k]).filter(Boolean));
            }),
          ),
        ),
        group(label.box, dn.box, days.box),
        options.box,
        button(
          'Выдать права',
          async () => {
            const names = options.values(),
              Nodes = sections.filter(([, v]) => names.includes(v)).map(([k]) => k);
            if (
              confirm(
                'Дать доступ группе ' +
                  dn.value +
                  ' на ' +
                  days.value +
                  ' дн. к разделам ' +
                  names.join(', ') +
                  '?',
              )
            ) {
              await api({
                Action: 'add',
                Label: label.value,
                Owner: dn.value,
                Days: Number(days.value),
                Nodes,
                Confirm: true,
              });
              await roles();
            }
          },
          true,
        ),
      );
    else
      enabled.append(
        el(
          'p',
          'Для управления ролями включите auth.control_roles после настройки HTTPS, LDAPS и групп администраторов.',
        ),
      );
    const rows = (d.Roles || []).map(({ ID, Revision, Data: r }) => [
      r.Label,
      r.Group,
      r.Sections.map((k) => d.Sections[k]).join(', '),
      r.Actor,
      date(r.Until),
      Date.parse(r.Until) <= Date.now() ? 'Истекла' : 'Действует',
      button('Отозвать', async () => {
        if (confirm('Отозвать ' + r.Label + '?')) {
          await api({ Action: 'remove', ID, Revision, Confirm: true });
          await roles();
        }
      }),
    ]);
    body.replaceChildren(
      enabled,
      table(['Роль', 'Группа', 'Разделы', 'Выдал', 'До', 'Статус', 'Действие'], rows),
    );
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
        ['station', 'Рабочая станция'],
        ['profile', 'profile.conf · открытые данные'],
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
    nodes.select(new URLSearchParams(location.search).getAll('node'));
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
      const names={'remove-smartmontools':'Удалить smartmontools','remove-zabbix-agent':'Удалить zabbix-agent','remove-cups-client':'Удалить cups-client','usb-hide':'Скрывать USB-накопители в UDisks','usb-restore':'Снять ограничение UDisks','wheel-add':'Добавить локального пользователя в wheel','wheel-remove':'Удалить локального пользователя из wheel'};
      for (const name of data.Options[k] || []) target.add(new Option(names[name]||name, name));
      target.onchange=()=>{
        if(k!=='station')return;
        value.box.hidden=!target.value.startsWith('wheel-') && target.value!=='usb-hide';
        value.placeholder=target.value==='usb-hide'?'Исключения VID:PID, например 1234:abcd,0123:4567':'Локальный логин, разрешённый на станции';
        value.value='';
      };
      op.box.hidden = k !== 'service';
      repo.box.hidden = k !== 'repository';
      value.box.hidden = ['package', 'service', 'repository', 'station'].includes(k);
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
            details('Рабочая станция', {
              Производитель: v.Vendor,
              Модель: v.Model,
              Номер: v.Serial,
              Сеансы: v.Sessions,
              Администраторы: v.Admins,
              Температура: v.Thermal,
              Нагрузка: v.Load,
              RAM: v.Memory,
            }),
            details('Диски, SMART и RAID', [v.Disks, v.SMART, v.RAID]),
            details('Сеть и маршруты', [v.Network, v.Routes]),
            details('Службы и gpupdate', [v.Units, v.Policy]),
            details('Пакеты · ' + (v.Packages?.length || 0), v.Packages),
            details('Репозиторий и обновления', [v.Repo, v.Updates]),
          );
        result.append(c);
      }
      if (r.ID && data.Dual)
        result.append(
          el(
            'p',
            'Запрошено согласование. После подтверждения вторым администратором обновите страницу или примените этот план.',
          ),
        );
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
      if (
        r.ID &&
        (['package', 'service', 'repository'].includes(k) || (k === 'station' && target.value === 'upgrade'))
      ) {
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
      link('Сводка и динамические группы', '/control/fleet'),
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
    const review = card(
      'Согласование операций',
      el(
        'p',
        'Второй администратор проверяет план в течение пяти минут. После согласования инициатор запускает операцию.',
      ),
    );
    for (const [ID, p] of Object.entries(data.Reviews || {})) {
      const decide = (Action, title) =>
        button(title, async () => {
          if (confirm(title + ' · ' + p.Actor + ' · ' + p.Nodes.join(', ') + '?')) {
            await api({ Action, ID, Confirm: true });
            await systems();
          }
        });
      const row = card(
        [p.Actor, p.Task.Action, p.Task.Target, date(p.Expires)].join(' · '),
        details('План по узлам', p.Summary),
      );
      if (p.Approver)
        row.append(
          el('p', 'Согласовано'),
          button('Запустить согласованный план', async () => {
            if (confirm('Выполнить план?')) await load('apply', ID);
          }),
        );
      else row.append(group(decide('approve', 'Согласовать'), decide('deny', 'Отклонить')));
      review.append(row);
    }
    body.replaceChildren(...(data.Dual ? [review] : []), form, result, pending);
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
      card('Резервная панель',
        cards({
          'Режим Active/Passive': state(d.Standby),
          'Общая база PostgreSQL':state(report.Database==='postgres'),
          'Общий мониторинг': state(d.Sync),
          'Резервные узлы за 30 с': (d.Passive||[]).length,
        }),
        ...(d.Passive||[]).map(n=>el('p',n.Host+' · '+date(n.At))),
        el('p','Отметка узла подтверждает ожидание блокировки в базе. Доступ к LDAP, helper и SMTP проверяется отдельно.'),
        details('Как подключить резервную панель',[
          '1. Задайте одинаковый Base DN, явные группы администраторов, разные имена узлов и отдельные каталоги настроек.',
          '2. В server укажите operations_dsn_env с именем переменной подключения к общей PostgreSQL. Включите standby на обеих панелях.',
          '3. Для общей конфигурации мониторинга включите standby_sync на обеих панелях. Первой запускайте панель с актуальными настройками.',
          '4. Проверьте TLS, локальные ключи и доступ к службам на каждом узле. Запустите вторую панель и обновите эту страницу.'
        ])),
      ...(d.Leader
        ? [
            card(
              'Активный сервер',
              el('p', d.Leader.Host + ' · ' + date(d.Leader.At)),
              details('Смена активного узла', d.Switches || []),
            ),
          ]
        : []),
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
      cards({
        'Доменов': peers.length,
        'Нет снимка': peers.filter(p=>!p.Report).length,
        'Ошибки репликации DC': peers.flatMap(p=>p.Report?.Nodes||[]).filter(n=>n.Replication===0).length,
        'Расхождения SYSVOL':peers.filter(p=>p.Report?.SYSVOL===0).length,
      }),
      ...peers.map((p) => {
        const d = p.Report,
          c = card(p.Label, el('p', p.Status + ' · ' + date(d?.At)));
        if (d)
          c.append(
            cards({
              Контроллеры: (d.Nodes||[]).length,
              Блокировки: d.Locked,
              'Копия, ч': d.BackupHours?.toFixed(1),
              'Версии SYSVOL': d.SYSVOL == null ? '—' : d.SYSVOL ? 'Совпадают' : 'Различаются',
            }),
            table(
              ['Узел', 'Helper', 'Репликация', 'LDAPS', 'Сертификат, дней'],
              (d.Nodes||[]).map((n) => [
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
  function roleWizard(snapshot) {
    const role = field('Роль FSMO', snapshot.Roles.map(r => r.role));
    const box = el('div');
    const read = async path => {
      const response = await fetch('/api/v1/' + path, {cache:'no-store'});
      if (!response.ok) throw Error('Не удалось получить сведения из каталога');
      return response.json();
    };
    role.onchange = () => box.replaceChildren();
    const start = button('Проверить владельца и кандидатов',async () => {
      box.replaceChildren();
      const selected = role.value;
      const [roles, nodes] = await Promise.all([read('domain/fsmo'),read('sites/controllers')]);
      if (role.value !== selected) return;
      const owner = roles.find(r=>r.role===selected)?.owner;
      const source = nodes.find(n=>n.ntds && n.ntds.toLowerCase()===owner?.toLowerCase());
      if (!source?.dns) throw Error('Владелец не сопоставлен с контроллером. Проверьте LDAP и репликацию.');
      const candidates = nodes.filter(n=>!n.rodc && n.dns && n.ntds && n!==source);
      const target = field('Новый владелец', [['','Выберите RWDC'],...candidates.map(n=>[n.dns,n.dns])]);
      const checks = el('div');
      box.append(el('p','Текущий владелец · '+source.dns),target.box,checks);
      if (!candidates.length) checks.append(el('p','Других доступных для выбора RWDC нет.'));
      target.onchange = () => {
        checks.replaceChildren();
        const dest = target.value;
        if (!dest) return;
        const pair = [source.dns,dest].map(dns=>snapshot.Nodes?.find(n=>n.Node.toLowerCase()===dns.toLowerCase()));
        const fresh = () => Date.now() >= Date.parse(snapshot.At) && Date.now()-Date.parse(snapshot.At)<900000;
        const healthy = n => n?.LDAP && n.LDAPS && n.DNS && n.Kerberos && n.Replication==='healthy';
        checks.append(table(['Узел','Репликация','DNS','LDAP','LDAPS','Kerberos'],pair.map((n,i)=>[
          [source.dns,dest][i],n?.Replication,...['DNS','LDAP','LDAPS','Kerberos'].map(k=>n?.[k]?'OK':'Нет подтверждения')
        ])));
        if (!fresh() || !pair.every(healthy)) {
          checks.append(el('p','Проверьте оба контроллера и обновите снимок. Для мастера нужен успешный опрос за последние 15 минут.'));
          return;
        }
        const typed=field('Введите DNS-имя нового владельца для подтверждения');
        const transfer=button('Передать роль',async()=>{
          if(typed.value.trim().toLowerCase()!==dest.toLowerCase())throw Error('Проверьте имя нового владельца');
          const current = await read('domain/fsmo');
          if (!fresh()||selected!==role.value||dest!==target.value||current.find(r=>r.role===selected)?.owner!==owner)
            throw Error('Состояние изменилось. Повторите проверку.');
          if(!confirm('Передать '+selected+' с '+source.dns+' на '+dest+'?'))return;
          transfer.disabled=true;
          const response=await fetch('/api/v1/domain/fsmo/transfer',{
            method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':document.querySelector('meta[name=csrf-token]').content},
            body:JSON.stringify({role:selected,targetDC:dest})
          });
          const reply=await response.json();
          if(!response.ok||reply.status!=='transferred') throw Error(reply.error||'Сверьте владельца в каталоге перед повтором.');
          box.replaceChildren(el('p','Передача подтверждена целевым контроллером. Обновите карту после репликации.'));
        });
        checks.append(group(typed.box,transfer));
      };
    });
    const panel=el('div');
    panel.append(group(role.box,start),box);
    return details('Передача роли FSMO',panel);
  }
  async function map() {
    const d = await api(),
      search = field('Контроллер, сайт или партнёр', 'text'),
      user = field('Поиск по событиям', 'text');
    const clusters = el('div'),
      detail = el('div'),
      events = el('div');
    clusters.className = 'domain-clusters';
    const draw = () => {
      const sites = new Map();
      for (const n of d.Nodes || []) {
        const key = n.Site || 'Сайт не определён';
        if (
          ![n.Node, key, ...(n.Partners || []), ...(n.Links || []).map((l) => l.partner)]
            .join(' ')
            .toLowerCase()
            .includes(search.value.toLowerCase())
        )
          continue;
        if (!sites.has(key)) sites.set(key, card(key));
        const b = button(n.Node + ' · ' + (n.Replication || 'нет данных'), () => {
          detail.replaceChildren(
            card(
              n.Node,
              cards({
                DNS: n.DNS ? 'OK' : 'Ошибка',
                LDAP: n.LDAP ? 'OK' : 'Ошибка',
                Kerberos: n.Kerberos ? 'OK' : 'Ошибка',
                LDAPS: n.LDAPS ? 'OK' : 'Ошибка',
                Helper: n.Helper,
                SYSVOL: n.SYSVOL,
              }),
              details('Ответ DNS · LDAP SRV', n.SRV || 'Нет данных'),
              el('h3', 'Партнёры репликации'),
              n.Links?.length
                ? table(
                    ['Источник', 'Получатель', 'Раздел', 'Состояние', 'Последний успех', 'Прошло, мин', 'Ошибок подряд'],
                    n.Links.map((l) => [
                      l.direction === 'outbound' ? n.Node : l.partner,
                      l.direction === 'outbound' ? l.partner : n.Node,
                      l.partition,
                      l.resultDescription || l.health,
                      l.lastSuccess || '—',
                      Date.parse(d.At)>=Date.parse(l.lastSuccess)?Math.floor((Date.parse(d.At)-Date.parse(l.lastSuccess))/60000):'—', l.failures,
                    ]),
                  )
                : el('p', n.Partners?.join(' · ') || 'Нет сведений'),
            ),
          );
        });
        sites.get(key).append(b);
        const neighbors = new Map();
        for (const l of n.Links || []) {
          const source = l.direction === 'outbound' ? n.Node : l.partner,
            target = l.direction === 'outbound' ? l.partner : n.Node,
            route = source + ' → ' + target;
          neighbors.set(route, neighbors.get(route) || l.health === 'degraded');
        }
        for (const [route, bad] of neighbors) {
          const line = el('small', (bad ? '⚠ ' : '') + route);
          line.className = bad ? 'edge bad' : 'edge';
          sites.get(key).append(line);
        }
      }
      clusters.replaceChildren(...sites.values());
      if (!sites.size) clusters.append(el('p', 'Нет контроллеров в выборке'));
      detail.replaceChildren();
    };
    const filter = () =>
      events.replaceChildren(
        table(
          ['Дата', 'Событие', 'Описание'],
          (d.Events || [])
            .slice()
            .reverse()
            .filter((e) => (e.Kind + ' ' + e.Message).toLowerCase().includes(user.value.toLowerCase()))
            .map((e) => [date(e.At), e.Kind, e.Message]),
        ),
      );
    search.oninput = draw;
    user.oninput = filter;
    tools.replaceChildren(
      search.box,
      button(
        'Проверить сейчас',
        async () => {
          await api({ Action: 'scan' });
          await map();
        },
        true,
      ),
      link('Все инциденты', '/control/incidents'),
    );
    body.replaceChildren(
      el('p', 'Последняя проверка · ' + date(d.At)),
      ...(d.Warnings || []).map((w) => el('p', w)),
      ...(!readOnly && d.Roles?.length ? [roleWizard(d)] : []),
      clusters,
      detail,
      card('Последние события и изменения прав', user.box, events),
    );
    draw();
    filter();
  }
  async function policies() {
    const d = await api(),
      gpo = field(
        'Политика',
        (d.Policies || []).map((g) => [g.guid, g.displayName]),
      ),
      scope = field('Область', ['Machine', 'User']);
    const input = (Action) => ({ Action, Label: gpo.value, Kind: scope.value });
    const makeVersion = (text, live) =>
      field(text, [
        ...(live ? [['', 'Текущая версия']] : []),
        ...d.Versions.map((v) => [
          v.ID,
          [
            (d.Policies || []).find((p) => p.guid === v.GUID)?.displayName || v.GUID,
            v.Scope,
            v.Version,
            date(v.At),
            v.Actor,
          ].join(' · '),
        ]),
      ]);
    const portable = field('Файл настроек ALT (.json)', 'file');
    const left = makeVersion('Снимок', false),
      right = makeVersion('Сравнить с', true),
      diff = el('div'),
      ous = field('DN подразделений, по одному в строке', 'textarea'),
      plan = el('div');
    const compare = async () => {
      if (!left.value) throw Error('Сначала сохраните снимок');
      const a = await api({ Action: 'read', ID: left.value }),
        b = await api(right.value ? { Action: 'read', ID: right.value } : input('live'));
      if (a.Scope !== b.Scope) throw Error('Выберите одинаковую область настроек');
      const changes = [],
        same = a.GUID === b.GUID;
      for (const id of new Set([...Object.keys(a.Settings || {}), ...Object.keys(b.Settings || {})])) {
        const x = a.Settings?.[id],
          y = b.Settings?.[id];
        const str = (v) => (v ? v.State + ' ' + JSON.stringify(v.Values || {}) : 'Нет шаблона');
        if (str(x) === str(y) && x?.Digest === y?.Digest) continue;
        const conflict = !same && x && y && x.State !== 'not-configured' && y.State !== 'not-configured';
        const can =
          !readOnly &&
          !right.value &&
          x &&
          y &&
          x.Digest === y.Digest &&
          x.Key === y.Key &&
          x.Value === y.Value;
        const restore = button(same ? 'Восстановить' : 'Из шаблона', async () => {
          if (
            !confirm(
              'Сохранить версию ' +
                b.GUID +
                ' и применить «' +
                x.Label +
                '» из снимка ' +
                a.GUID +
                ' · ' +
                date(a.At) +
                '?',
            )
          )
            return;
          await api({
            Action: same ? 'restore' : 'template',
            Label: b.GUID,
            Kind: b.Scope,
            ID: a.ID,
            Comment: id,
            Revision: b.Revision,
            Confirm: true,
          });
          await policies();
          msg('Параметр восстановлен');
        });
        changes.push([
          (x || y).Label,
          str(x),
          str(y),
          can
            ? group(restore, el('small', conflict ? '⚠ Возможный конфликт' : ''))
            : conflict
              ? '⚠ Возможный конфликт'
              : '—',
        ]);
      }
      diff.replaceChildren(
        el('p', 'Отличий · ' + changes.length + ' · ' + a.GUID + ' ↔ ' + b.GUID),
        table(['Параметр', 'Снимок', 'Сравнение', 'Действие'], changes),
      );
    };
    const preview = async () => {
      const p = {
        ...input('links'),
        Nodes: ous.value
          .split('\n')
          .map((n) => n.trim())
          .filter(Boolean),
      };
      const result = await api(p);
      plan.replaceChildren(
        el('pre', gpo.selectedOptions[0].text + '\n' + result.Nodes.join('\n')),
        button('Привязать к выбранным OU', async () => {
          if (confirm('Подтвердите привязку к ' + result.Nodes.length + ' OU'))
            plan.replaceChildren(
              el(
                'pre',
                JSON.stringify(
                  await api({ ...p, Action: 'applyLinks', Confirm: true, Revision: result.Revision }),
                  null,
                  2,
                ),
              ),
            );
        }),
      );
    };
    for (const v of [gpo, scope, left, right, ous])
      v.oninput = () => {
        diff.replaceChildren();
        plan.replaceChildren();
      };
    tools.replaceChildren(
      gpo.box,
      scope.box,
      button(
        'Сохранить снимок',
        async () => {
          await api(input('snapshot'));
          await policies();
          msg('Снимок сохранён');
        },
        true,
      ),
      link('Редактор и моделирование', '/gpo'),
    );
    body.replaceChildren(
      card(
        'Сравнение параметров ALT',
        el(
          'p',
          'Для отката сравните снимок с текущей версией той же политики. При сравнении разных GPO приоритет и фильтры не учитываются.',
        ),
        group(left.box, right.box, button('Сравнить', compare)),
        group(
          button('Скачать снимок JSON', async () => {
            if (!left.value) throw Error('Выберите снимок');
            const v = await api({ Action: 'read', ID: left.value });
            download(
              JSON.stringify(
                { Schema: 'sambaadm.alt.v1', Scope: v.Scope, Settings: v.Settings || {} },
                null,
                2,
              ),
              'json',
            );
          }),
          ...(root.dataset.observer === 'true'
            ? []
            : [
                portable.box,
                button('Импортировать шаблон', async () => {
                  const file = portable.files[0];
                  if (!file || file.size > 1500000) throw Error('Выберите снимок до 1,5 МБ');
                  if (
                    confirm('Сохранить шаблон для сравнения? Действующая политика останется без изменений.')
                  ) {
                    await api({ Action: 'import', File: await file.text(), Confirm: true });
                    await policies();
                    msg('Выберите импортированный снимок и сравните с целевой политикой.');
                  }
                }),
              ]),
        ),
        el(
          'small',
          'Только поддерживаемые параметры ALT. Файлы SYSVOL, скрипты, фильтры и привязки в JSON не входят.',
        ),
        diff,
      ),
      ...(d.Native && root.dataset.observer !== 'true'
        ? [
            card(
              'Копии GPO с SYSVOL',
              el(
                'p',
                'Содержимое файлов, права SYSVOL и атрибуты GPO сохраняются в базе операций. Восстановление создаёт новую политику в этом домене без привязок к OU.',
              ),
              button('Создать копию выбранной GPO', async () => {
                if (gpo.value && confirm('Сохранить политику целиком в базе операций?')) {
                  await api({ Action: 'backup', Label: gpo.value, Confirm: true });
                  await policies();
                }
              }),
              table(
                ['Политика', 'Дата', 'Автор', 'Файлы', 'Объём', 'SHA-256', 'Восстановление'],
                (d.Archives || []).map((r) => [
                  r.Data.Name,
                  date(r.At),
                  r.Data.Actor,
                  r.Data.Files,
                  r.Data.Bytes,
                  details('Отпечаток', r.Data.Hash),
                  button('Создать из копии', async () => {
                    const name = prompt('Имя новой GPO');
                    if (!name?.trim()) return;
                    if (confirm('Создать «' + name + '» из копии «' + r.Data.Name + '»?')) {
                      await api({
                        Action: 'clone',
                        ID: r.ID,
                        Revision: r.Revision,
                        Label: name,
                        Confirm: true,
                      });
                      await policies();
                      msg('Политика восстановлена без привязок');
                    }
                  }),
                ]),
              ),
            ),
          ]
        : []),
      ...(readOnly
        ? []
        : [card('Назначение подразделениям', ous.box, button('Подготовить план', preview), plan)]),
    );
  }
  async function recovery() {
    const d = await api(),
      period = field('Месяц', 'month'),
      list = el('div');
    const jobs = d.Jobs || [],
      certified = jobs.filter((j) => j.Verified).sort((a, b) => b.At.localeCompare(a.At))[0];
    const redraw = () => {
      const rows = [
        ...(d.Copies || []).map((c) => [
          c.created,
          c.id,
          'Объекты · ' + c.count,
          c.actor,
          readOnly
            ? '—'
            : d.Enabled
              ? button('В архив', async () => {
                  if (!confirm('Скопировать ' + c.id + ' и применить настроенную ротацию архива?')) return;
                  await api({ Action: 'copy', ID: c.id, Confirm: true });
                  await recovery();
                  msg('Внешняя копия проверена');
                })
              : 'Архив не настроен',
        ]),
        ...jobs.map((j) => [
          j.At,
          j.ID,
          'Домен · ' + j.Node,
          j.Status,
          j.Verified ? 'Восстановление проверено' + (j.RehearsalSeconds!=null?' · '+j.RehearsalSeconds+' с':'') : 'Без подтверждения',
        ]),
      ]
        .filter((r) => r[0].startsWith(period.value))
        .sort((a, b) => b[0].localeCompare(a[0]));
      list.replaceChildren(
        table(
          ['Дата', 'ID', 'Тип', 'Автор / статус', 'Проверка'],
          rows.map(([t, ...rest]) => [date(t), ...rest]),
        ),
      );
    };
    period.oninput = redraw;
    tools.replaceChildren(
      link('Копирование и мастер восстановления', '/backups'),
      link('Настроить расписание', '/control/automation'),
    );
    body.replaceChildren(
      cards({
        'Восстановление подтверждено': certified ? date(certified.At) : 'Нет данных',
        'Возраст проверенной копии, ч': certified && Date.parse(certified.At)<=Date.now()? Math.floor((Date.now()-Date.parse(certified.At))/3600000):'—',
        'Проверено полных копий': jobs.filter((j) => j.Verified).length,
        'Ротация архива': d.Retention ? d.Retention + ' дн. · ' + d.Weeks + ' нед. · ' + d.Months + ' мес.' : 'Отключена',
      }),
      el(
        'p',
        d.Incomplete
          ? 'Некоторые источники недоступны'
          : 'Показаны последние 10 заданий, последнее задание каждого DC и локальные снимки объектов. Месяц указан в UTC.',
      ),
      card('Последняя полная копия каждого DC',table(['Контроллер','Задание','Результат','Пробное восстановление'],(d.Controllers||[]).map(node=>{
 const j=jobs.find(v=>v.Node.toLowerCase()===node.toLowerCase());
 return [node,j?date(j.At):'—',j?j.Status:'Нет задания',j?.Verified?flag('Подтверждено','ok'):flag('Нет подтверждения','warn')];
 }))),
 card('Календарь копий', period.box, list),
      card(
        'Проверенные внешние копии',
        table(
          ['Дата', 'Локальная копия', 'Период хранения', 'SHA-256'],
          (d.Receipts || []).map((r) => [date(r.At), r.Data.Backup, d.Protected?.[r.ID] || 'Общий срок', r.Data.Hash]),
        ),
      ),
    );
    redraw();
  }
  async function pki() {
    const d = await api();
    tools.replaceChildren(
      link('Установка и привязка LDAPS', '/settings/certificates'),
      link('Доставка доверенного УЦ', '/control/systems'),
      link('Обновить данные DC', '/control/map'),
    );
    body.replaceChildren(
      ...(d.Warnings || []).map((w) => el('p', w)),
      table(
        ['Назначение', 'Кому выдан', 'Издатель', 'Действует до', 'Осталось дней', 'Проверка', 'SHA-256'],
        (d.Items || [])
          .sort((a, b) => a.Until.localeCompare(b.Until))
          .map((i) => {
            const days = Math.floor((Date.parse(i.Until) - Date.now()) / 86400000);
            return [
              i.Name,
              i.Subject,
              i.Issuer || '—',
              date(i.Until),
              days < 0 ? 'Истёк' : days <= 30 ? '⚠ ' + days : days,
              i.Status || '—',
              i.Hash ? details('Отпечаток', i.Hash) : '—',
            ];
          }),
      ),
    );
    if (readOnly || (!d.External && !d.Issuers?.length)) return;
    if(d.External){
    const type = field('Объект',[['user','Пользователь'],['computer','Компьютер']]),
      name = field('Логин или полное DNS-имя компьютера'),
      request = field('Подписанный запрос CSR в PEM','file'),
      signed = field('Сертификат из файла для регистрации','file'),
      clients = el('div');
    const loadClients = async () => {
      const certs = await api({Action:'clients'});
      clients.replaceChildren(table(['Имя','Тип','Серийный номер','Действует до','Операции'],(certs||[]).map(r=>{
        const c = r.Data;
        const buttons = group(button('Скачать PEM',()=>download(c.PEM,'pem')));
        if(d.OCSP && c.Revoked.startsWith('0001')){
          const status=el('output');
          buttons.append(button('Статус OCSP',async()=>{
            status.textContent='';
            status.textContent=await api({Action:'ocsp',ID:r.ID,Revision:r.Revision,Confirm:true});
          }),status);
        }
        if (c.Revoked.startsWith('0001')) buttons.append(button('Отозвать' ,async()=>{
          if(!confirm('Передать тестовому шлюзу запрос на отзыв сертификата '+c.Name+' № '+c.Serial+'?'))return;
          await api({Action:'revoke',ID:r.ID,Revision:r.Revision,Confirm:true});
          await loadClients();
        }));
        else buttons.append(el('span','Шлюз подтвердил отзыв '+date(c.Revoked)));
        return [c.Name,c.Kind,c.Serial,date(c.Until),buttons];
      })));
    };
    const pem = async (input,label) => {
      const file = input.files[0];
      if (!file || file.size > 32768) throw Error('Выберите '+label+' в PEM до 32 КиБ');
      const value = (await file.text()).trim();
      if (!value.startsWith('-----BEGIN '+label+'-----') || value.includes('PRIVATE KEY')) throw Error('Проверьте PEM. Закрытые ключи загружать нельзя.');
      return value;
    };
    const issue = async Action => {
      const File = await pem(request,'CERTIFICATE REQUEST');
      const Certificate = Action==='register'?await pem(signed,'CERTIFICATE'):'';
      if(!confirm((Certificate?'Зарегистрировать сертификат для ':'Передать CSR тестовому шлюзу для ')+name.value+'?'))return;
      const result = await api({Action,Kind:type.value,Login:name.value,File,Certificate,Confirm:true});
      download(result.PEM,'pem');
      await loadClients();
    };
    body.append(card('Клиентские сертификаты · тестовый обмен',
      el('p','Нужны HTTPS, LDAPS и действующий объект AD. В запросе укажите только CN с точным именем, без расширений. Назначение сертификата — clientAuth. Закрытый ключ остаётся на устройстве.'),
      group(type.box,name.box,request.box),group(button('Запросить через шлюз',()=>issue('issue')),signed.box,button('Зарегистрировать из файла',()=>issue('register'))),
      button('Последние 250 сертификатов',loadClients),clients));
    }
    const rollout = async (input) => {
      const r = await fetch(
        '/api/v1/certificates/rollouts',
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
      const result = await r.json();
      if (!r.ok) throw Error(result.error || 'Ошибка подготовки');
      return result;
    };
    const issuer=field('Издатель LDAPS',[...(d.External?[[ '', 'Основной УЦ']]:[]),...(d.Issuers||[])]);
    const box = card(
      'Корпоративный УЦ',issuer.box,
      el(
        'p',
        'Запросы создаются на самих контроллерах. Подпишите их в течение часа и загрузите отдельный PEM для каждого DC.',
      ),
      button('Подготовить CSR на всех DC', async () => {
        if (!confirm('Сформировать новые запросы на каждом контроллере?')) return;
        const job = await rollout({ action: 'plan', external: true,issuer:issuer.value });
        if (job.status !== 'awaiting-ca') throw Error('Проверьте журнал развёртывания LDAPS');
        await pki();
      }),
    );
    body.append(box);
    for (const j of (await rollout()) || []) {
      if (j.status !== 'awaiting-ca' || Date.now() - Date.parse(j.created) > 3600000) continue;
      const inputs = new Map();
      const panel = card(date(j.created) + ' · ' + j.actor + ' · ' + (j.issuer || 'Основной УЦ'));
      for (const n of j.nodes) {
        if(j.issuer){panel.append(el('p',n.node));continue;}
        const file = field('Ответ УЦ для ' + n.node, 'file');
        inputs.set(n.node, file);
        const a = link(
          'Скачать CSR · ' + n.node,
          URL.createObjectURL(new Blob([atob(n.state.csr)], { type: 'application/pkcs10' })),
        );
        a.download = n.node + '.csr';
        panel.append(group(a, file.box));
      }
      if (d.CUS || j.issuer) {
        const queue=el('div');
        panel.append(button('ЦУС-ГОСТ · отправить или проверить заявки',async()=>{
          if (!confirm('Передать публичные CSR этих контроллеров в очередь ЦУС-ГОСТ? При повторной проверке используется тот же запрос.')) return;
          const state=await rollout({action:'cus-gost',id:j.id,confirm:true});
          if(state.status==='planned'){
            await pki();
            msg('Сертификаты ЦУС-ГОСТ проверены. Подтвердите установку в разделе LDAPS.');
            return;
          }
          const names={issued:'Выпущен',pending:'Ожидает оператора',rejected:'Отклонён'};
          queue.replaceChildren(table(['Узел','Состояние заявки'],Object.entries(state.states).map(([name,value])=>[name,names[value]||value])));
        }),queue);
      }
      if (j.issuer) { box.append(panel); continue; }
      panel.append(
        button('Отправить CSR через шлюз УЦ',async()=>{
          if (!confirm('Отправить запросы всех узлов в настроенный УЦ для выпуска сертификатов?')) return;
          await rollout({action:'gateway',id:j.id,confirm:true});
          await pki();
          msg('Получены и проверены сертификаты. Подтвердите установку в разделе LDAPS.');
        }),
        button('Проверить и сохранить план', async () => {
          const issued = {};
          for (const [name, input] of inputs) {
            const f = input.files[0];
            if (!f || f.size > 16384) throw Error('Нужен сертификат PEM для ' + name);
            issued[name] = await f.text();
          }
          await rollout({ action: 'import', id: j.id, issued });
          await pki();
          msg('План готов. Подтвердите установку в разделе LDAPS.');
        }),
      );
      box.append(panel);
    }
  }
  async function rights() {
    const login = field('Логин или все ресурсы'),
      name = field('Ресурс', 'search'),
      risk = field('Только на проверку', 'checkbox');
    const note = el(
      'p',
      'Совпадения по правилам Samba и членству в группах. ACL файлов, исключения и ограничения конкретной сессии проверяются отдельно. Без логина показаны все правила, включая гостевой доступ.',
    );
    const result = el('div');
    const load = async () => {
      const data = await api({ Action: 'inspect', Login: login.value });
      const draw = () => {
        const rows = (data || [])
          .filter(
            (r) => (!risk.checked || r.Risk) && r.Share.toLowerCase().includes(name.value.toLowerCase()),
          )
          .map((r) => [r.Share, r.Principal, r.Rule, r.Risk ? 'Проверить' : '—']);
        const header = ['Ресурс', 'Участник', 'Правило', 'Широкий доступ'];
        result.replaceChildren(table(header, rows), exportsFor(rows, [header, ...rows]));
      };
      name.oninput = risk.onchange = draw;
      draw();
    };
    tools.replaceChildren(
      login.box,
      readButton('Проверить', load, true),
      name.box,
      risk.box,
      link('Заявки и согласование', '/me?tab=access'),
    );
    body.replaceChildren(note, result);
  }
  async function tasks() {
    const search = field('Задача, автор или статус', 'search'),
      info = el('p');
    const draw = async () => {
      const items = await api();
      const filter = () => {
        const rows = items
          .filter((i) =>
            [i.Title, i.Actor, i.State].join(' ').toLowerCase().includes(search.value.toLowerCase()),
          )
          .map((i) => {
            const meter = el('progress');
            if (i.Total) {
              meter.max = i.Total;
              meter.value = i.Done;
            }
            return [
              date(i.At),
              link(i.Title, i.Path),
              i.Actor,
              i.State,
              i.Total
                ? group(meter, el('span', i.Done + ' / ' + i.Total))
                : i.State === 'running'
                  ? meter
                  : '—',
            ];
          });
        body.replaceChildren(table(['Обновлено', 'Задача', 'Автор', 'Состояние', 'Обработано узлов'], rows));
      };
      search.oninput = filter;
      filter();
      info.textContent = 'Обновлено · ' + new Date().toLocaleTimeString();
    };
    tools.replaceChildren(
      search.box,
      readButton('Обновить', draw),
      link('Планировщик', '/control/automation'),
      info,
    );
    await draw();
    const timer = setInterval(() => {
      if (!document.hidden) run(draw);
    }, 15000);
    window.addEventListener('pagehide', () => clearInterval(timer), { once: true });
  }
  run(
    {
      reports,
      incidents,
      tasks,
      rights,
      pki,
      recovery,
      policies,
      map,
      score,
      person,
      people,
      automation,
      pulse, review, compare, calendar, playbooks, estate, absences, continuity, exchange,
      history: timeline,
      roles,
      fleet,
      systems,
      support,
      domains,
    }[page],
  );
})();
