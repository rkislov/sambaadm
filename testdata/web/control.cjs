const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os');
const { execFileSync } = require('node:child_process');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sambaadm-control-'));
const Node = 'dc01.example.org',
  At = new Date().toISOString();
const fixtures = {
  tasks: [],
  rights: [{ Share: 'office', Principal: '@staff', Rule: 'write list', Risk: true }],
  map: {
    At,
    Nodes: [
      {
        Node,
        Site: 'Office',
        LDAP: true,
        LDAPS: true,
        Partners: ['dc02'],
        Links: [{ partner: 'dc02', direction: 'outbound', partition: 'DC=example,DC=org' }],
      },
    ],
    Events: [{ At, Kind: 'spray', Message: 'DC' }],
  },
  recovery: { Jobs: [{ At, Node, Verified: true, ID: 'backup' }] },
  pki: { Items: [{ Name: 'LDAPS', Subject: Node, Until: At }] },
  policies: {
    Policies: [{ guid: 'one', displayName: 'Linux' }],
    Versions: [{ ID: 'v1', GUID: 'one', Scope: 'Machine', Version: 1, At, Actor: 'test' }],
  },
  score: [
    {
      Data: {
        At,
        Score: 82,
        Checked: 100,
        Possible: 100,
        Computers: 12,
        Covered: 12,
        Findings: [
          {
            Name: 'Бессрочные пароли администраторов',
            Weight: 18,
            Objects: ['admin1'],
            Advice: 'Проверьте исключения из политики паролей',
          },
        ],
      },
    },
  ],
  incidents: [
    {
      ID: 'id',
      Revision: 'v',
      Data: {
        Opened: At,
        Count: 2,
        Kind: 'lock',
        Priority: 'high',
        Status: 'open',
        Message: 'Повторная блокировка · user1',
        Notes: [],
      },
    },
  ],
  history: { Days: 180, Driver: 'sqlite', Rows: [{ At, Data: { Node, CPU: 36 } }] },
  roles: { Enabled: true, Sections: { map: 'Карта домена' }, Roles: [] },
  fleet: {
    Total: 1,
    Count: 1,
    Counts: { online: 1 },
    Devices: [{ Node, At: new Date().toISOString(), Registered: true, State: 'online', Version: '0.66.0' }],
    Filters: [],
  },
  people: [],
  person: { User: { samAccountName: 'user1' }, Timeline: [], Groups: [], Sources: [] },
  automation: { Nodes: [Node], Kinds: ['sysvol', 'inventory'], Tasks: [], Jobs: [] },
  systems: { Nodes: [Node], Groups: [], Options: { package: ['gpupdate'], action: ['start'] } },
  domains: [
    {
      Label: 'example.org',
      URL: '/operations/health',
      Report: { At, Nodes: [{ Node, Helper: 1, Replication: 1, LDAPS: 1 }] },
    },
  ],
  support: { Nodes: [Node], Report: { Checks: [{ ID: 1, Online: true, Registered: true }] } },
};
(async () => {
  execFileSync('go', ['test', './internal/web', '-run', '^TestWorkspaceBrowserFixtures$', '-count=1'], {
    env: { ...process.env, SAMBAADM_WEB_FIXTURE_DIR: dir },
  });
  const browser = await chromium.launch();
  try {
    const p = await browser.newPage({ viewport: { width: 1366, height: 880 } });
    p.setDefaultTimeout(5000);
    const errors = [],
      actions = [];
    p.on('pageerror', (err) => errors.push(err.message));
    p.on('dialog', (d) => d.accept());
    let delegated = false;
    await p.route('**/*', (route) => {
      const req = route.request(),
        file = new URL(req.url()).pathname,
        k = file.split('/').pop();
      if (file.startsWith('/static/') && fs.existsSync('internal/web' + file))
        return route.fulfill({ path: 'internal/web' + file });
      if (req.isNavigationRequest()) {
        const pathName = path.join(dir, 'admin-control_' + k + '.html');
        if (delegated)
          return route.fulfill({
            contentType: 'text/html',
            body: fs.readFileSync(pathName, 'utf8').replace('data-observer="false"', 'data-observer="true"'),
          });
        return route.fulfill({ path: pathName });
      }
      if (file.startsWith('/api/v1/control/')) {
        const body = req.postDataJSON() || {};
        if (body.Action) {
          assert.ok(req.headers()['x-csrf-token']);
          actions.push(body.Action);
          if (body.Action === 'read' || body.Action === 'live')
            return route.fulfill({
              json: {
                ID: 'v1',
                GUID: 'one',
                Scope: 'Machine',
                Revision: 'v2',
                Settings: { one: { Label: 'Audit', State: body.Action === 'read' ? 'enabled' : 'disabled' } },
              },
            });
          if (body.Action === 'preview')
            return route.fulfill({
              json: { ID: 'abc', Rows: [{ Login: 'user1', Plan: { state: 'ready' } }] },
            });
          if (body.Action === 'inventory')
            return route.fulfill({
              json: { Rows: [{ Node, Result: { OS: 'ALT Linux', Summary: 'OK', RAM: 1000 } }] },
            });
        }
        return route.fulfill({ json: fixtures[k] });
      }
      return route.fulfill({ json: {} });
    });
    for (const k of Object.keys(fixtures)) {
      await p.goto('http://localhost/control/' + k + (k === 'person' ? '?login=user1' : ''));
      await p.waitForSelector('[data-control][aria-busy=false]');
      assert.equal(await p.locator('#control-message').innerText(), '', k);
      assert.ok((await p.locator('#control-body').innerText()).length > 0, k);
      if (k === 'roles') {
        await p.getByRole('button', { name: 'Наблюдатель', exact: true }).click();
        assert.equal(await p.getByLabel('Название роли').inputValue(), 'Наблюдатель');
        assert.equal(await p.locator('.ctrl-nodes input:checked').count(), 1);
      }
      if (k === 'fleet') {
        await p.getByLabel('Имя пакета').fill('gpupdate');
        await p.getByRole('button', { name: 'Найти', exact: true }).click();
        await p.getByRole('button', { name: Node, exact: true }).click();
        await p.getByText('Нет текущих данных helper').waitFor();
      }
      if (k === 'map') {
        await p.locator('.domain-clusters button').first().click();
        await p.getByText('Партнёры репликации').waitFor();
        const flow = await p
          .locator('#control-body table')
          .first()
          .locator('tbody tr')
          .first()
          .locator('td')
          .allTextContents();
        assert.deepEqual(flow.slice(0, 2), [Node, 'dc02']);
        await p.getByLabel('Поиск по событиям').fill('other');
        await p.locator('#control-body').getByText('Нет записей').waitFor();
        await p.locator('.my-settings summary').click();
        await p.getByLabel('Тёмная тема').check();
        assert.ok(await p.locator('html.night').count());
        await p.getByLabel('Тёмная тема').uncheck();
        await p.locator('.my-settings summary').click();
      }
      if (k === 'rights') {
        await p.locator('#control-tools button').click();
        await p.getByText('@staff').waitFor();
      }
      if (k === 'policies') {
        await p.getByText('Сравнить', { exact: true }).click();
        await p.getByText('Восстановить', { exact: true }).waitFor();
      }
      if (k === 'incidents') await p.getByText('Сохранить', { exact: true }).click();
      if (k === 'person')
        for (const title of [
          'Группы',
          'Сертификаты',
          'Закреплённые ПК',
          'Инциденты',
          'SMB',
          'GPO',
          'Хронология',
        ])
          await p.locator('#control-body').getByRole('button', { name: title, exact: true }).click();
      if (k === 'people') {
        await p
          .locator('input[type=file]')
          .setInputFiles({ name: 'one.csv', mimeType: 'text/csv', buffer: Buffer.from('login\nuser1') });
        await p.getByText('Проверить файл').click();
        await p.getByText('Подтвердить план').waitFor();
      }
      if (k === 'systems') {
        await p.locator('.ctrl-nodes input').check();
        await p.getByText('Инвентаризация', { exact: true }).click();
        await p.getByText(/ALT Linux/).waitFor();
      }
      if (process.env.CONTROL_SHOTS)
        await p.screenshot({ path: path.join(process.env.CONTROL_SHOTS, k + '.png') });
      await p.setViewportSize({ width: 390, height: 844 });
      assert.ok(
        await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
        k + ' mobile overflow',
      );
      await p.setViewportSize({ width: 1366, height: 880 });
    }
    delegated = true;
    for (const [section, visible, hidden] of [
      ['rights', 'Проверить', ''],
      ['history', 'Показать', 'Архивировать старые записи'],
      ['incidents', 'Обновить', 'Сохранить'],
    ]) {
      await p.goto('http://localhost/control/' + section);
      await p.waitForSelector('[data-observer=true][aria-busy=false]');
      assert.ok(await p.getByRole('button', { name: visible, exact: true }).isVisible(), section);
      if (hidden)
        assert.equal(await p.getByRole('button', { name: hidden, exact: true }).count(), 0, section);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(actions, [
      'inspect',
      'read',
      'live',
      'edit',
      'filter',
      'filter',
      'device',
      'pending',
      'preview',
      'inventory',
    ]);
    console.log('Control pages OK');
  } finally {
    await browser.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
