// Command-contract browser test: synthetic helper responses; no domain mutations.
// NODE_PATH=/path/to/playwright/node_modules node testdata/web/dfsr.cjs
const {chromium}=require('playwright');
const fs=require('fs'),path=require('path'),os=require('os'),http=require('http'),assert=require('assert/strict'),{execFileSync}=require('child_process');
const repo=path.resolve(__dirname,'../..'),dir=fs.mkdtempSync(path.join(os.tmpdir(),'sambaadm-dfsr-browser-'));
execFileSync('go',['test','./internal/web','-run','^TestDFSRBrowserFixtures$','-count=1'],{cwd:repo,env:{...process.env,SAMBAADM_DFSR_FIXTURE_DIR:dir}});
let supported=true,role='admin',failure=false;const calls=[];
const server=http.createServer((req,res)=>{
 const url=new URL(req.url,'http://localhost');
 if(url.pathname.startsWith('/api/v1/dfsr/')){let raw='';req.on('data',b=>raw+=b);req.on('end',()=>{calls.push({operation:url.pathname.split('/').pop(),node:url.searchParams.get('node'),method:req.method,body:raw?JSON.parse(raw):null,csrf:req.headers['x-csrf-token']});res.setHeader('Content-Type','application/json');if(req.method==='POST'){res.statusCode=failure?409:200;res.end(JSON.stringify(failure?{error:'Сбой запуска для проверки'}:{accepted:true}));}else res.end(JSON.stringify({supported,reason:'Samba без DFS-R',periodic:'LoadState=loaded\nActiveState=active\nUnitFileState=enabled',once:'ActiveState=inactive',journal:'peer.example: applied 4 updates to /srv/samba/replica\n<img src=x onerror=alert(1)>',settings:'INTERVAL=60\nRETRY_MIN=5\nRETRY_MAX=300',stateFile:'/var/lib/samba/sambaadm-dfsr/state.sqlite'}));});return;}
 const file=url.pathname==='/shares/dfsr'?path.join(dir,role+'.html'):path.join(repo,'internal/web',url.pathname);
 if(!file.startsWith(dir)&&!file.startsWith(path.join(repo,'internal/web/static/'))){res.writeHead(404);res.end();return;}
 try{res.setHeader('Content-Type',file.endsWith('.js')?'application/javascript':file.endsWith('.css')?'text/css':'text/html');res.end(fs.readFileSync(file));}catch(e){res.writeHead(404);res.end();}
});
(async()=>{let browser;try{
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));browser=await chromium.launch({headless:true,...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE?{executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE}:{})});const page=await browser.newPage({viewport:{width:1360,height:1100}}),errors=[];page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept());const base='http://127.0.0.1:'+server.address().port;
 await page.goto(base+'/shares/dfsr');await page.locator('#dfsr-journal').filter({hasText:'applied 4 updates'}).waitFor();assert.equal(await page.locator('#dfsr-journal img').count(),0);assert.match(await page.locator('#dfsr-summary').textContent(),/Работает/);
 await page.locator('#dfsr-run').click();await page.locator('#dfsr-message').filter({hasText:'Команда принята'}).waitFor();assert.equal(calls.find(c=>c.operation==='run').body.confirm,true);assert.ok(calls.find(c=>c.operation==='run').csrf);
 await page.locator('[name=interval]').fill('120');await page.locator('#dfsr-config button').click();await page.locator('#dfsr-message').filter({hasText:'Команда принята'}).waitFor();assert.deepEqual(calls.find(c=>c.operation==='configure').body,{interval:120,retryMin:5,retryMax:300,confirm:true});
 await page.locator('#dfsr-node').selectOption('dc2.example.test');await page.locator('#dfsr-refresh').click();await page.waitForFunction(()=>document.querySelector('#dfsr-message').textContent.startsWith('Обновлено:'));assert.equal(calls.at(-1).node,'dc2.example.test');
 failure=true;await page.locator('#dfsr-run').click();await page.locator('#dfsr-message').filter({hasText:'Сбой запуска для проверки'}).waitFor();failure=false;
 if(process.env.SAMBAADM_DFSR_SCREENSHOT)await page.screenshot({path:process.env.SAMBAADM_DFSR_SCREENSHOT,fullPage:true});
 supported=false;await page.locator('#dfsr-refresh').click();await page.locator('#dfsr-support').filter({hasText:'Samba без DFS-R'}).waitFor();assert.equal(await page.locator('#dfsr-run').isDisabled(),true);assert.equal(await page.locator('#dfsr-stop').isDisabled(),false);
 role='readonly';await page.reload();assert.equal(await page.locator('#dfsr-config').count(),0);await page.locator('#dfsr-journal').filter({hasText:'applied 4 updates'}).waitFor();assert.deepEqual(errors,[]);console.log('PASS: DFS-R browser status, RBAC controls, request contract, CSRF, node selection, errors and safe journal');
 }finally{if(browser)await browser.close();await new Promise(r=>server.close(r));fs.rmSync(dir,{recursive:true,force:true});}})().catch(e=>{console.error(e);process.exitCode=1;});
