const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {execFileSync}=require('node:child_process');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'sambaadm-domain-'));
const node='dc01.example.org',now=new Date().toISOString();
const rows=Array.from({length:108},(_,i)=>({
  login:'user'+i,name:i===0?'=test':'Сотрудник '+i,enabled:true,password:i<8?'expired':'valid',
  lockout:i<2?'locked':'clear',badPasswords:i<2?6:0,revision:'opaque',categories:['total',...(i<2?['locked']:[]),...(i<8?['expired']:[])]
}));
const snapshot={
  At:now,Settings:{Enabled:false,Days:30,Channels:[],Email:''},
  Nodes:[{Node:node,Helper:'dev',Replication:'healthy',LDAP:true,LDAPS:true,DNS:true,Kerberos:true,SYSVOL:'1234',Drift:80,Sample:{cpu:12,memory:22,disk:9}}],
  Trends:{[node]:[{time:Date.now()-2000,cpu:12,memory:22,disk:9}]}
};
(async()=>{
  execFileSync('go',['test','./internal/web','-run','^TestWorkspaceBrowserFixtures$','-count=1'],{env:{...process.env,SAMBAADM_WEB_FIXTURE_DIR:dir}});
  const browser=await chromium.launch();
  try{
    const p=await browser.newPage({viewport:{width:1440,height:960}});
    p.setDefaultTimeout(5000);
    const errors=[],actions=[];
    p.on('pageerror',err=>errors.push(err.message));
    p.on('dialog',d=>d.accept());
    await p.route('**/*',route=>{
      const req=route.request(),url=new URL(req.url()),file=url.pathname;
      if(file.startsWith('/static/')&&fs.existsSync('internal/web'+file))return route.fulfill({path:'internal/web'+file});
      if(req.isNavigationRequest())return route.fulfill({path:path.join(dir,'admin-'+file.slice(1).replaceAll('/','_')+'.html')});
      const json=data=>route.fulfill({json:data});
      const body=req.postDataJSON()||{};
      if(body.Action){
        assert.ok(req.headers()['x-csrf-token']);
        actions.push(body.Action);
      }
      if(file==='/api/v1/user-security'){
        assert.equal(url.searchParams.get('scope'),'domain');
        return json({days:14,inactiveDays:90,controller:node,observedAt:now,counts:{total:108,expired:8,locked:2,laps:1},rows,computers:[{name:'PC01$',state:'missing'}]});
      }
      if(file.endsWith('/health')||file.endsWith('/alerts'))return json(snapshot);
      if(file.endsWith('/changes'))return json([{Time:now,Target:'CN=test',ID:'1',Restore:true,Actor:'admin',Changes:[{Field:'department',Before:'A',After:'B'}]}]);
      if(file.endsWith('/linux')){
        if(!body.Action)return json({Nodes:[node],Options:{service:['chronyd.service'],package:['chrony'],action:['start']}});
        return json({ID:'nonce',Rows:[{Node:node,Result:{OS:'ALT',Packages:['gpupdate 1.0'],Summary:'APT'}}]});
      }
      return json({});
    });
    const go=file=>p.goto('http://localhost/'+file);
    await go('users/security-dashboard');
    await p.waitForSelector('[data-security-rows] tr');
    assert.equal(await p.locator('[data-security-rows] tr').count(),50);
    const download=async fmt=>{
      const d=p.waitForEvent('download');
      await p.click('[data-export='+fmt+']');
      return fs.readFileSync(await (await d).path(),'utf8');
    };
    const full=await download('jsonl');
    assert.equal(full.trim().split('\n').length,108);
    assert.ok(!full.includes('opaque'));
    await p.click('[data-category=locked]');
    await p.fill('[data-security-search]','user0');
    assert.equal(await p.locator('[data-security-rows] tr').count(),1);
    assert.match(await download('csv'),/'=test/);
    await p.click('[data-category=laps]');
    await p.getByText('PC01$').waitFor();
    await go('operations/health');
    await p.click('#scan');
    await p.selectOption('#period','7');
    await p.waitForSelector('canvas:visible');
    await go('operations/alerts');
    await p.check('#channels input[value=email]');
    await p.fill('input[name=Email]','admin@example.org');
    await p.click('#settings button');
    await p.getByText('Настройки сохранены').waitFor();
    await go('operations/changes');
    await p.fill('#query','department');
    await p.getByText('Вернуть изменения').click();
    await p.getByText('Изменения профиля восстановлены').waitFor();
    await go('operations/linux');
    await p.check('#nodes input');
    await p.click('#inventory');
    await p.getByText('gpupdate 1.0',{exact:true}).waitFor();
    await p.click('#task button');
    await p.click('#apply');
    await p.getByText(/Операция завершена/).waitFor();
    assert.deepEqual(errors,[]);
    assert.deepEqual(actions,['scan','save','restore','inventory','plan','apply']);
  }finally{await browser.close();fs.rmSync(dir,{recursive:true,force:true});}
})().catch(err=>{console.error(err);process.exitCode=1;});
