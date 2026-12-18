const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

const repo = path.resolve(__dirname, '../..');
const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'sambaadm-audit-'));
execFileSync('go', ['test', './internal/web', '-run', '^TestWorkspaceBrowserFixtures$', '-count=1'], {
  cwd: repo, env: {...process.env, SAMBAADM_WEB_FIXTURE_DIR: fixture},
});
const server = http.createServer((request, response) => {
  const url = new URL(request.url, 'http://localhost');
  const file = url.pathname.startsWith('/static/')
    ? path.join(repo, 'internal/web', url.pathname)
    : path.join(fixture, 'admin-audit_samba.html');
  if (!fs.existsSync(file)) {
    response.writeHead(404).end();
    return;
  }
  response.setHeader('Content-Type', file.endsWith('.js') ? 'application/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html');
  response.end(fs.readFileSync(file));
});

(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const browser = await chromium.launch({headless: true, ...(process.env.SAMBAADM_CHROME ? {channel: 'chrome'} : {})});
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const node = 'dc.example.com';
    const revision = 'a'.repeat(64);
    const plan = {node, file: '/var/log/samba/auth.json', current: '1', proposed: '1 auth_json_audit:4', logging: 'file', backend: 'file', revision};
    await page.route('**/api/v1/**', async route => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.pathname.endsWith('/sites/controllers')) {
        return route.fulfill({json: [{dns: node}, {dns: 'dc2.example.com'}]});
      }
      if (url.pathname.endsWith('/audit/samba/config')) {
        if (request.method() === 'POST') {
          assert(request.headers()['x-csrf-token']);
          assert.deepEqual(request.postDataJSON(), {confirm: true, revisions: {[node]: revision}});
          return route.fulfill({json: [{node, status: 'applied', plan}]});
        }
        return route.fulfill({json: [{node, status: 'ready', plan}, {node: 'dc2.example.com', status: 'unavailable', error: 'Helper не подключён'}]});
      }
      if (!url.pathname.endsWith('/audit/samba/events')) return route.fulfill({json: []});
      if (url.searchParams.has('format')) {
        return route.fulfill({headers: {'Content-Disposition': 'attachment; filename=audit.'+url.searchParams.get('format')}, body: 'fixture'});
      }
      assert.equal(url.searchParams.get('account'), 'Alice');
      assert.equal(url.searchParams.get('node'), node);
      return route.fulfill({json: {
        events: [{controller: node, time: '2026-12-01T10:00:00Z', type: 'Authentication', account: 'Alice', client: '192.0.2.1', status: 'NT_STATUS_OK'}],
        sources: [{node, status: 'available', matched: 1, malformed: 0}], matched: 1,
      }});
    });
    await page.goto('http://127.0.0.1:'+server.address().port+'/audit/samba');
    await page.getByRole('button', {name: 'Проверить конфигурацию'}).click();
    await page.getByText('Helper не подключён').waitFor();
    assert.equal(await page.getByRole('checkbox', {name: 'Настроить '+node}).isChecked(), true);
    await page.locator('[data-config-confirm]').check();
    await page.getByRole('button', {name: 'Применить выбранные планы'}).click();
    await page.getByText('Применено', {exact: true}).waitFor();
    await page.locator('[name=node]').selectOption(node);
    await page.locator('[name=account]').fill('Alice');
    await page.getByRole('button', {name: 'Найти события'}).click();
    await page.locator('[data-event-rows]').getByText('Alice', {exact: true}).waitFor();
    const [filtered] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', {name: 'CSV по фильтру'}).click()]);
    const [all] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', {name: 'JSONL все события'}).click()]);
    assert.deepEqual(Object.fromEntries(new URL(filtered.url()).searchParams), {node, account: 'Alice', format: 'csv'});
    assert.deepEqual(Object.fromEntries(new URL(all.url()).searchParams), {format: 'jsonl'});
    assert.deepEqual(errors, []);
    console.log('PASS Samba audit controller plans, confirmation, filtering and exports');
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(fixture, {recursive: true, force: true});
  }
})().catch(error => {
  console.error(error);
  server.close();
  process.exitCode = 1;
});
