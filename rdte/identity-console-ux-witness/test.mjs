// Public-safe synthetic UI browser witness, no private product/source or credentials.
// Uses a real Chromium/Chrome binary and serves only fixtures from this directory.
import {chromium} from 'playwright-core';
import {spawn, execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {dirname,join} from 'node:path';
import {mkdirSync,writeFileSync,readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const root=dirname(fileURLToPath(import.meta.url)), results=join(root,'results');
mkdirSync(results,{recursive:true});
const checks=[], images=[];
const checksums={html: createHash('sha256').update(readFileSync(join(root,'index.html'))).digest('hex')};
function mark(name,ok,details={}){checks.push({name,result:ok?'PASS':'FAIL',...details});if(!ok)throw Error('FAIL '+name);}
function screenshot(page,name){const file=join(results,name+'.png');return page.screenshot({path:file,fullPage:true}).then(()=>images.push(name+'.png'));}
function chromePath(){
 if(process.env.CHROME_BIN)return process.env.CHROME_BIN;
 for(const cmd of ['google-chrome','google-chrome-stable','chromium','chromium-browser']){
   try{return execFileSync('which',[cmd],{encoding:'utf8'}).trim();}catch{}
 }
 throw Error('No real Chrome/Chromium executable on this runner');
}
const server=spawn('python3',['-m','http.server','8766','--bind','127.0.0.1','--directory',root],{stdio:['ignore','ignore','pipe']});
let serverError='',browser;
server.stderr.on('data',b=>serverError+=String(b).slice(0,1000));
function delay(ms){return new Promise(r=>setTimeout(r,ms));}
try{
 let ready=false;for(let i=0;i<55;i++){if(server.exitCode!==null)throw Error('HTTP fixture exited '+server.exitCode+' '+serverError);try{const r=await fetch('http://127.0.0.1:8766/index.html');if(r.ok){ready=true;break}}catch{}await delay(200)}
 mark('synthetic HTTP server ready',ready);
 const executablePath=chromePath();
 browser=await chromium.launch({executablePath,headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});
 const context=await browser.newContext({viewport:{width:1440,height:920},colorScheme:'light',deviceScaleFactor:1});
 const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(String(e)));
 await page.goto('http://127.0.0.1:8766/index.html',{waitUntil:'domcontentloaded'});
 mark('fixture disclosure', (await page.locator('body').textContent()).includes('All records, names and actions are synthetic'));
 mark('overview navigation selected',await page.locator('#nav-overview').getAttribute('aria-current')==='page');
 await screenshot(page,'01-overview-desktop');
 await page.locator('#nav-identities').click();
 mark('identity view selected',await page.locator('#title').textContent()==='Identities');
 mark('identity inventory',await page.locator('tbody tr').count()===3);
 await screenshot(page,'02-identities-desktop');
 await page.locator('#search').fill('agent-build');mark('live search filters resources',await page.locator('tbody tr').count()===1);
 await page.locator('#search').fill('');
 await page.locator('#f-name').fill('sample-agent-demo');
 await page.locator('#f-type').selectOption('persona');
 await page.locator('button[type=submit]').click();
 mark('create synthetic persona with visible receipt',await page.locator('tbody tr').count()===4 && (await page.locator('#toast').textContent()).includes('sample-agent-demo'));
 await screenshot(page,'03-identity-created');
 await page.locator('#nav-grants').click();
 await screenshot(page,'04-grants-desktop');
 await page.locator('#f-name').fill('grant-sample');
 await page.locator('#f-subject').selectOption('agent-build');
 await page.locator('#f-scope').selectOption('read');
 await page.locator('#f-duration').fill('5');
 await page.locator('button[type=submit]').click();
 mark('delegate synthetic restricted scope', (await page.locator('tbody').textContent()).includes('grant-sample'));
 await page.locator('#nav-credentials').click();
 await screenshot(page,'05-credentials-desktop');
 await page.locator('#f-name').fill('lease-example');
 await page.locator('#f-kind').selectOption('certificate_lease');
 await page.locator('button[type=submit]').click();
 mark('issue synthetic certificate metadata only',(await page.locator('tbody').textContent()).includes('lease-example'));
 await page.locator('#nav-activity').click();
 await page.locator('#receipt-id').fill('receipt-1024');
 await page.locator('#find-receipt').click();
 mark('read-only receipt lookup',(await page.locator('#receipt-result').textContent()).includes('issue_certificate'));
 await screenshot(page,'06-activity-receipt-desktop');
 await page.setViewportSize({width:390,height:844});
 await page.locator('#nav-overview').click();
 const dims=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,viewport:innerWidth}));
 mark('mobile 390px no page horizontal overflow',dims.scroll<=dims.viewport+2,dims);
 await screenshot(page,'07-overview-mobile');
 await page.locator('#nav-identities').click();
 await screenshot(page,'08-identities-mobile');
 const cards=await page.locator('tbody tr').first().locator('td').evaluateAll(cells=>cells.map(c=>({label:c.dataset.label,width:c.getBoundingClientRect().width,display:getComputedStyle(c).display})));
 mark('mobile records become readable labeled cards',cards.length===5&&cards.every(c=>c.label&&c.width>250&&c.display==='grid'),{fields:cards.map(c=>c.label)});

 await page.emulateMedia({colorScheme:'dark'});
 await page.setViewportSize({width:1440,height:920});
 await page.locator('#nav-overview').click();
 await screenshot(page,'09-overview-dark');
 await page.emulateMedia({forcedColors:'active'});
 await page.setViewportSize({width:390,height:844});
 await page.locator('#nav-activity').click();
 const highContrast=await page.evaluate(()=>({forced:matchMedia('(forced-colors: active)').matches,scroll:document.documentElement.scrollWidth,viewport:innerWidth}));
 mark('forced colors and narrow layout',highContrast.forced&&highContrast.scroll<=highContrast.viewport+2,highContrast);
 await screenshot(page,'10-activity-forced-colors-mobile');
 // Keyboard navigation is real browser interaction, not a static DOM claim.
 await page.emulateMedia({forcedColors:'none',colorScheme:'light'});
 await page.keyboard.press('Tab');
 const focused=await page.evaluate(()=>document.activeElement?.tagName);
 mark('keyboard reaches interactive control',['BUTTON','INPUT'].includes(focused),{focused});
 mark('no uncaught browser errors',errors.length===0,{count:errors.length});
 await context.close();await browser.close();browser=null;
 const report={schema:'public.synthetic-identity-console-ui/v1',result:'PASS',runner:process.platform,real_browser:true,chrome_executable:executablePath,checksums,checks,images,source:'synthetic stand-alone public workcell',private_product_tested:false,provider_connected:false,secrets_included:false};
 writeFileSync(join(results,'report.json'),JSON.stringify(report,null,2)+'\n');
 console.log(JSON.stringify({result:'PASS',cases:checks.length,images:images.length,environment:process.platform,private_product_tested:false},null,2));
}catch(e){
 const report={schema:'public.synthetic-identity-console-ui/v1',result:'FAIL',error:String(e),checks,images,checksums,private_product_tested:false};
 writeFileSync(join(results,'report.json'),JSON.stringify(report,null,2)+'\n');
 console.error(String(e));process.exitCode=1;
}finally{if(browser)await browser.close().catch(()=>{});server.kill('SIGTERM')}
