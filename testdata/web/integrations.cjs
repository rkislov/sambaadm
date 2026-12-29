const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

(async () => {
  const { PANEL_URL, PANEL_SESSION, PANEL_DIR, SAMBAADM_MONITORING_SCREENSHOT } = process.env;
  const browser = await chromium.launch({channel: process.env.CHROME_CHANNEL || undefined});
  try {
    const context = await browser.newContext({ignoreHTTPSErrors:true, locale:'ru-RU', viewport:{width:1360,height:1000}});
    await context.addCookies([{name:'sambaadm_session', value:PANEL_SESSION, url:PANEL_URL}]);
    const page = await context.newPage();
    page.setDefaultTimeout(6000);
    page.on('dialog', dialog => dialog.accept());
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(PANEL_URL + '/settings');
    await page.locator('a[href="/settings/integrations"]').click();
    await page.waitForURL('**/settings/integrations');
    const address = page.locator('input[name=origin]');
    assert.equal(await address.inputValue(),'https://panel.example.com:8443');
    await address.fill('https://dc.example.com:8443');
    const button = name => page.getByRole('button',{name, exact:true});
    for (const name of ['zabbix.json','prometheus.yml','grafana.json']) {
      const [download] = await Promise.all([page.waitForEvent('download'),button('Скачать ' + name).click()]);
      assert.equal(download.suggestedFilename(),name);
      const content = fs.readFileSync(await download.path(),'utf8');
      assert.ok(content.includes('dc.example.com:8443'));
      if (name.endsWith('.json')) JSON.parse(content);
    }
    await button('Сгенерировать токен').click();
    await page.locator('#issued-key').waitFor();
    const key = await page.locator('#new-key').inputValue();
    assert.equal(key.length,64);
    async function check(text) {
      await button('Проверить метрики').click();
      for (const id of ['prom-status','json-status']) {
        await page.locator('#'+id).filter({hasText:text}).waitFor();
      }
    }
    await check('503');
    const snapshot = seconds => fs.writeFileSync(path.join(PANEL_DIR,'domain-monitor.json'),
      JSON.stringify({At:new Date(Date.now()-seconds*1000),Counts:{locked:1},Nodes:[{Node:'dc.example.com'}]}));
    snapshot(3600);
    await check('устарел');
    await button('Скрыть').click();
    assert.equal(await page.locator('#new-key').inputValue(), '');
    assert.equal(await page.locator('#check-key').inputValue(), '');
    if (process.env.SAMBAADM_MONITORING_GALLERY) {
      const dir = process.env.SAMBAADM_MONITORING_GALLERY;
      await page.setViewportSize({width:1280,height:1460});
      await page.locator('main section').filter({hasText:'Шаблоны мониторинга'}).screenshot({path:path.join(dir,'monitoring-templates.png')});
      const menu = page.locator('.my-settings summary');
      await menu.click();
      await page.getByLabel('Тёмная тема').check();
      await menu.click();
      await page.locator('#metrics-check').screenshot({path:path.join(dir,'monitoring-check.png')});
      await menu.click();
      await page.getByLabel('Тёмная тема').uncheck();
      await menu.click();
      await page.setViewportSize({width:1360,height:1000});
    }
    snapshot(30);
    await page.locator('#check-key').fill(key);
    await check('Доступно');
    await page.locator('#check-key').fill('');
    assert.ok(!(await page.locator('#check-key').inputValue()));
    if (SAMBAADM_MONITORING_SCREENSHOT) {
      await page.evaluate(() => window.scrollTo({top:0, behavior:'instant'}));
      await page.screenshot({path:SAMBAADM_MONITORING_SCREENSHOT,fullPage:true});
    }
    await page.reload();
    await button('Заменить токен').click();
    await page.locator('#issued-key').waitFor();
    await check('Доступно');
    await page.locator('#check-key').fill(key);
    await check('401');
    await button('Отозвать токен').click();
    await button('Сгенерировать токен').waitFor();
    await page.setViewportSize({width:390,height:844});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
    assert.deepEqual(errors,[]);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
