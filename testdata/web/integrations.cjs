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
    await page.goto(PANEL_URL + '/control/reports');
    await button('Построить').click();
    await page.getByRole('link',{name:'Скачать PDF'}).waitFor();
    await page.locator('#control-tools select').first().selectOption('security');
    await button('Построить').click();
    await page.locator('a[href*="kind=security"][href*="format=xlsx"]').waitFor();
    await page.getByText('Столбцы для просмотра и скачивания').click();
    await page.getByRole('checkbox',{name:'Результат',exact:true}).uncheck();
    const href = await page.getByRole('link',{name:'Скачать PDF'}).getAttribute('href');
    assert.equal(new URL(href,PANEL_URL).searchParams.get('columns'),'0,2');
    for (const ext of ['pdf','xlsx']) {
      const [download] = await Promise.all([page.waitForEvent('download'),page.getByRole('link',{name:'Скачать '+ext.toUpperCase()}).click()]);
      assert.equal(download.suggestedFilename(),'sambaadm-security-7.'+ext);
    }
    const gallery = process.env.SAMBAADM_RELEASE_GALLERY;
    if (gallery) {
      await page.setViewportSize({width:1320,height:1460});
      const capture = async (target, name) => {
        await page.mouse.move(1,1);
        await target.screenshot({path:path.join(gallery,name+'.png'),animations:'disabled'});
      };
      await page.goto(PANEL_URL + '/control/reports');
      await page.getByText('dc04.example.com').waitFor();
      await page.getByText('Столбцы для просмотра и скачивания').click();
      await capture(page.locator('#control-body .setup-card'),'domain-sla');
      await page.locator('#control-tools select').first().selectOption('security');
      await button('Построить').click();
      await page.getByText('pc07.example.com',{exact:false}).waitFor();
      await capture(page.locator('#control-body .setup-card'),'report-security');
      await page.route('**/api/v1/control/pki', route => route.fulfill({json:{Items:[],External:true,CUS:true}}));
      const states={'dc01.example.com':'issued','dc02.example.com':'pending'};
      await page.route('**/api/v1/certificates/rollouts', route => {
        const job={id:'demo',status:'awaiting-ca',actor:'lab-admin',created:new Date().toISOString(),
          nodes:Object.keys(states).map(node=>({node,state:{csr:''}}))};
        return route.fulfill({json:route.request().method()==='GET' ? [job] : {status:job.status,states}});
      });
      await page.goto(PANEL_URL + '/control/pki');
      await button('ЦУС-ГОСТ · отправить или проверить заявки').click();
      await page.getByText('Ожидает оператора').waitFor();
      await capture(page.locator('#control-body > section').filter({hasText:'Корпоративный УЦ'}),'domain-cus');
      await page.goto(PANEL_URL + '/control/people');
      await button('Получить CSV через тестовый шлюз 1С').waitFor();
      await capture(page.locator('#control-body > section').filter({hasText:'Проверить файл'}),'domain-people');
    }
    const nodes=['dc01.example.com','dc02.example.com','rodc.example.com'].map((dns,i)=>({dns,ntds:'CN='+dns,rodc:i===2}));
    const roles=[{role:'RIDMaster',owner:nodes[0].ntds}];
    await page.route('**/api/v1/control/map',r=>r.fulfill({json:{At:new Date().toISOString(),Roles:roles,Nodes:nodes.map(n=>({
      Node:n.dns,LDAP:true,LDAPS:true,DNS:true,Kerberos:true,Replication:'healthy'
    }))}}));
    await page.route('**/api/v1/domain/fsmo',r=>r.fulfill({json:roles}));
    await page.route('**/api/v1/sites/controllers',r=>r.fulfill({json:nodes}));
    let transferred;
    await page.route('**/api/v1/domain/fsmo/transfer',r=>{
      transferred=r.request().postDataJSON();return r.fulfill({json:{status:'transferred'}});
    });
    await page.goto(PANEL_URL+'/control/map');
    await page.getByText('Передача роли FSMO',{exact:true}).click();
    await button('Проверить владельца и кандидатов').click();
    const candidate=page.getByLabel('Новый владелец',{exact:false}).first();
    await candidate.selectOption(nodes[1].dns);
    assert.equal(await candidate.locator('option').count(),2);
    await page.getByLabel('Введите DNS-имя нового владельца для подтверждения').fill(nodes[1].dns);
    await button('Передать роль').click();
    await page.getByText('Передача подтверждена',{exact:false}).waitFor();
    assert.deepEqual(transferred,{role:'RIDMaster',targetDC:nodes[1].dns});
    await page.route('**/api/v1/control/score' , route=>route.fulfill({json:[{Data:{
      At:new Date().toISOString(),Score:80,Checked:100,Possible:100,Computers:176,Covered:174,
      Findings:[{Name:'Нет актуального срока LAPS',Weight:12,Objects:['pc01.example.com','pc02.example.com'],Advice:'Проверьте применение политики'},
        {Name:'Устаревшие протоколы',Weight:8,Objects:['dc02.example.com · NTLMv1'],Advice:'Сверьте события входа'}]
    }}]}));
    await page.goto(PANEL_URL + '/control/score');
    await page.getByRole('checkbox',{name:/Нет актуального срока LAPS/}).check();
    await page.getByText('Оценка после устранения выбранных рисков · 92 / 100').waitFor();
    if(gallery)await page.locator('main').screenshot({path:path.join(gallery,'assessment-preview.png')});
    await page.goto(PANEL_URL + '/control/exchange');
    await button('Скачать Ansible JSON').waitFor();
    await page.getByLabel('DNS-имя станции Windows').fill('win01.example.com');
    await button('Выпустить токен').click();
    const stationToken = page.getByLabel(/Одноразовый показ токена/);
    const originalToken = await stationToken.inputValue();
    assert.equal(originalToken.length,64);
    await button('Скрыть токен').click();
    await button('Заменить токен').click();
    assert.notEqual(await stationToken.inputValue(),originalToken);
    await button('Отозвать').click();
    await page.getByText('Ручной импорт JSON').click();
    await page.getByLabel('Отчёт windows-inventory.ps1').setInputFiles({
      name:'pc.json', mimeType:'application/json',buffer:Buffer.from(JSON.stringify({Node:'win01.example.com',OS:'Windows 11',User:'LAB / ivanov',PendingUpdates:2,UserPolicies:[{Name:'Рабочая среда',ID:'Desktop',Status:'applied',Version:9}],
        Settings:[{Scope:'computer',Key:'Software\\Policies\\Lab',Name:'Enable',GPO:'Baseline',Priority:1},
          {Scope:'computer',Key:'Software\\Policies\\Lab',Name:'Enable',GPO:'Legacy',Priority:2}],
        Model:'ThinkCentre M90',CPU:'Core i5',RAM:17179869184,At:new Date().toISOString(),
        Policies:[{Name:'Базовые настройки',ID:'Baseline',Status:'applied',Version:12},
          {Name:'Сетевые принтеры',ID:'Printers',Status:'applied',Version:6},
          {Name:'Удалённая работа',ID:'Remote',Status:'filtered',Version:3}],
        Packages:['7-Zip 24.09','LibreOffice 25.2','Mozilla Firefox ESR 140']}))
    });
    await button('Загрузить отчёт').click();
    await button('Открыть отчёт').click();
    await page.getByText('Оборудование и программы').waitFor();
    if(gallery)await page.locator('section.setup-card').filter({hasText:'Инвентаризация Windows'}).screenshot({path:path.join(gallery,'windows-rsop.png')});
    const filter=page.getByLabel('Найти политику или программу');
    await filter.fill('сетевые');
    assert.equal(await page.getByText('Базовые настройки',{exact:true}).count(),0);
    await page.getByText('Сетевые принтеры',{exact:true}).waitFor();
    await filter.fill('Firefox');
    await page.getByText('Mozilla Firefox ESR 140',{exact:true}).waitFor();
    await button('К списку').click();
    await page.getByText('Получен',{exact:true}).waitFor();
    const matches=await page.request.get(PANEL_URL + '/api/v1/infra-search?term=win01');
    assert.ok((await matches.json()).Items.some(item=>item.Kind==='Windows' && item.Title==='win01.example.com'));
    await page.goto(PANEL_URL+'/control/estate');
    await button('win01.example.com').waitFor();
    if(gallery)await page.locator('main').screenshot({path:path.join(gallery,'estate.png')});
    await page.getByLabel('Программа или версия').fill('LibreOffice');
    await button('Найти').click();
    await page.getByText('LibreOffice 25.2',{exact:true}).waitFor();
    const [xlsx]=await Promise.all([page.waitForEvent('download'),button('Excel').click()]);
    assert.equal(fs.readFileSync(await xlsx.path()).subarray(0,2).toString(),'PK');
    await button('win01.example.com').click();
    await page.getByText('Пересечения параметров · 1').waitFor();
    await page.getByLabel(/Ожидаемые GPO/).fill('Baseline\nRemote\nBranch');
    await page.getByText('Не найдена в RSoP').waitFor();
    if(gallery)await page.locator('section.setup-card').first().screenshot({path:path.join(gallery,'policy-result.png')});
    await page.locator('#control-body select').first().selectOption('user');
    await page.getByText('Рабочая среда',{exact:true}).waitFor();
    await page.goto(PANEL_URL+'/control/absences');
    await button('Проверить запись').waitFor();
    if(gallery)await page.locator('main').screenshot({path:path.join(gallery,'absences.png')});
    await page.goto(PANEL_URL+'/control/continuity');
    await button('Проверить архив').waitFor();
    await page.getByText('SchemaMaster',{exact:true}).waitFor();
    for (const [section,heading] of [['playbooks','Новый сценарий'],['pulse','Входящая репликация'],['calendar','Сертификаты'],['review','Динамика оценки']]){
      await page.goto(PANEL_URL+'/control/'+section);
      await page.locator('#control-body').filter({hasText:heading}).waitFor();
      if(section==='playbooks'){
        await page.locator('#control-body select').nth(1).selectOption('schedule');
        assert.equal(await page.locator('#control-body select').last().isVisible(),true);
        await page.locator('#control-body select').nth(1).selectOption('sysvol');
        assert.equal(await page.locator('#control-body select').last().isVisible(),false);
      }
    }
    if(gallery){
      const ids=['dc01','dc02','dc03','dc04'].map(n=>n+'.example.com');
      const now=Date.now();
      const nodes=ids.map((Node,i)=>({Node,DNS:true,LDAP:i!==3,Kerberos:true,Replication:i===3?'degraded':'healthy',
        Certificate:new Date(now+[8,26,93,4][i]*86400000),
        Links:ids.filter(n=>n!==Node).flatMap(partner=>['DC=example,DC=com','CN=Configuration','DC=DomainDnsZones'].map((partition,j)=>({
          direction:'inbound',partner,partition,result:i===3&&partner===ids[1]&&!j?'1722':'0',failures:i===3&&partner===ids[1]&&!j?3:0,lastSuccess:new Date(now-300000)
        })))}));
      const roles=['PDC','RIDMaster','SchemaMaster','InfrastructureMaster','DomainDnsZonesMaster','ForestDnsZonesMaster','DomainNamingMaster'].map((Role,i)=>({Role,Owner:ids[i%3]}));
      fs.writeFileSync(path.join(PANEL_DIR,'domain-monitor.json'),JSON.stringify({At:new Date(),Nodes:nodes,Roles:roles}));
      for(const [section,title] of [['pulse','Входящая репликация'],['calendar','Выпуск и продление'],['playbooks','Журнал выполнения'],['review','Динамика оценки']]){
        await page.goto(PANEL_URL+'/control/'+section);
        await page.getByText(title,{exact:true}).first().waitFor();
        if(section==='playbooks')await page.locator('#control-body select').nth(1).selectOption('sysvol');
        await page.mouse.move(1,1);
        await page.locator('main').screenshot({path:path.join(gallery,section+'.png'),animations:'disabled'});
      }
      snapshot(30);
    }
    await page.route('**/api/v1/control/history?*',route=>route.fulfill({json:{
      Days:30,Driver:'SQLite',Rows:Array.from({length:13},(_,i)=>({
        At:new Date().toISOString(), Data:{Node:'dc01',Partner:'dc02',Partition:'domain-'+i,AgeSeconds:30}
      }))
    }}));
    await page.goto(PANEL_URL + '/control/history');
    await page.locator('#control-tools select').first().selectOption('partition');
    await button('Показать').click();
    await button('Следующие графики').waitFor();
    assert.equal(await page.locator('#control-body canvas').count(),12);
    await button('Следующие графики').click();
    assert.equal(await page.locator('#control-body canvas').count(),1);
    await button('Предыдущие графики').click();
    assert.equal(await page.locator('#control-body canvas').count(),12);
    await page.unroute('**/api/v1/control/history?*');
    await page.getByLabel('Поиск в архивах с меткой домена').check();
    await button('Показать').click();
    await page.getByText(/Архив домена · для нового поиска/).waitFor();
    await page.route('**/test-widgets',route=>route.fulfill({contentType:'text/html',body:
       '<html lang="ru"><meta name="preferences" content="test"><main class="dashboard-home"><section id="dashboard-services"></section><section id="domain-dashboard"></section></main><script src="/static/js/preferences.js"></script></html>'}));
    await page.goto(PANEL_URL + '/test-widgets');
    await page.locator('.my-settings summary').click();
    await button('Службы · Ниже').click();
    await page.reload();
    const first = () => page.locator('main > section').first().getAttribute('id');
    assert.equal(await first(),'domain-dashboard');
    await page.locator('.my-settings summary').click();
    await page.locator('[data-widget=dashboard-services]').dragTo(page.locator('[data-widget=domain-dashboard]'));
    assert.equal(await first(),'dashboard-services');
    await page.locator('[data-widget=dashboard-services] select').selectOption('70');
    await page.reload();
    assert.ok(await page.locator('#dashboard-services.widget-small').count());
    assert.deepEqual(errors,[]);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
