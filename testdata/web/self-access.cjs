const { chromium } = require('playwright'),
  fs = require('fs'),
  os = require('os'),
  path = require('path'),
  http = require('http'),
  assert = require('assert/strict'),
  { execFileSync } = require('child_process');
const repo = path.resolve(__dirname, '../..'),
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sambaadm-search-'));
execFileSync('go', ['test', './internal/web', '-run', '^TestWorkspaceBrowserFixtures$', '-count=1'], {
  cwd: repo,
  env: { ...process.env, SAMBAADM_WEB_FIXTURE_DIR: dir },
});
const server = http.createServer((req, res) => {
  const p = new URL(req.url, 'http://localhost').pathname,
    file = p.startsWith('/static/')
      ? path.join(repo, 'internal/web', p)
      : path.join(dir, 'portal-' + p.slice(1) + '.html');
  if (!fs.existsSync(file)) {
    res.writeHead(404).end();
    return;
  }
  res.setHeader(
    'Content-Type',
    file.endsWith('.js') ? 'application/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html',
  );
  res.end(fs.readFileSync(file));
});
(async () => {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
    page.setDefaultTimeout(7500);
    const errors = [],
      actions = [];
    page.on('pageerror', (e) => errors.push(e.message));
    page.on('dialog', (d) => d.accept());
    const group = 'CN=Read,OU=Test,DC=example,DC=org';
    const at = new Date().toISOString();
    const entry = {
      ID: 'req',
      Login: 'ivan',
      By: 'anna',
      Group: group,
      Reason: 'Годовой отчёт',
      Days: 5,
      At: at,
      Until: at,
      Status: 'pending',
      Revision: 'v1',
      Review: true,
    };
    const expires = String(BigInt(Date.now() + 4 * 86400000 + 11644473600000) * 10000n);
    await page.route('**/api/v1/**', async (route) => {
      const req = route.request(),
        p = new URL(req.url()).pathname;
      if (p === '/api/v1/me/access') {
        if (req.method() === 'POST') {
          const body = req.postDataJSON();
          actions.push({ body, csrf: req.headers()['x-csrf-token'] });
          if (body.Action === 'approve') {
            entry.Status = 'active';
            entry.Revision = 'v2';
          }
          if (body.Action === 'revoke') {
            entry.Status = 'revoked';
            entry.Revision = 'v3';
          }
          return route.fulfill({ json: { ok: true } });
        }
        return route.fulfill({ json: { Resources: ['reports'], Groups: [group], Requests: [entry] } });
      }
      return route.fulfill({
        json: {
          samAccountName: 'anna',
          displayName: 'Анна Иванова',
          attributes: { 'msDS-UserPasswordExpiryTimeComputed': [expires] },
          groups: [],
        },
      });
    });
    await page.goto('http://127.0.0.1:' + server.address().port + '/me?tab=access');
    await page.getByText('До смены пароля осталось дней · 4').waitFor();
    await page.getByText(/reports/).waitFor();
    await page.getByLabel('Основание').fill('Отчёт');
    const click = (name) => page.getByRole('button', { name, exact: true }).click();
    await Promise.all([
      page.waitForResponse((r) => r.request().method() === 'POST'),
      click('Отправить заявку'),
    ]);
    await click('Одобрить');
    await click('Отозвать');
    await page.getByText('ivan · Отозван').waitFor();
    assert.deepEqual(
      actions.map((a) => a.body),
      [
        { Action: 'request', Group: group, Days: 7, Reason: 'Отчёт' },
        { Action: 'approve', ID: 'req', Revision: 'v1' },
        { Action: 'revoke', ID: 'req', Revision: 'v2' },
      ],
    );
    assert.ok(actions.every((a) => a.csrf));
    assert.deepEqual(errors, []);
    console.log('PASS portal expiry, access request, approval, revocation and revision checks');
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
