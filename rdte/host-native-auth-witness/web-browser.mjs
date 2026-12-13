// Real Chrome against HTTPS protected app that verifies synthetic Linux PAM/NSS.
// Temporary credentials arrive via stdin; no argv/env/log/screenshot retention.
import {chromium} from 'playwright-core';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
const root=dirname(fileURLToPath(import.meta.url)),out=join(root,'results');
mkdirSync(out,{recursive:true});
const args=JSON.parse(readFileSync(0,'utf8'));
const report={schema:'public.real-pam-protected-web-browser/v1',real_os_auth:true,
  private_product_tested:false,result:'INCOMPLETE',images:[],checks:[]};
const check=(name,value)=>{const pass=Boolean(value);report.checks.push({name,result:pass?'PASS':'FAIL'});if(!pass)throw Error('browser assertion failed: '+name);};
const photo=async(page,name)=>{await page.screenshot({path:join(out,name+'.png'),fullPage:true});report.images.push(name+'.png');};
let b;
try{
 b=await chromium.launch({executablePath:process.env.CHROME_BIN||'/usr/bin/google-chrome',
   headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});
 report.browser_version=await b.version();
 const ctx=await b.newContext({ignoreHTTPSErrors:true,viewport:{width:1440,height:960},colorScheme:'light'});
 const page=await ctx.newPage();
 const errors=[];page.on('pageerror',e=>errors.push(String(e)));
 await page.goto(args.url,{waitUntil:'domcontentloaded'});
 check('real HTML served over TLS',await page.title()==='Host Access · Live PAM witness');
 check('no external identity provider', (await page.locator('body').textContent()).includes('No external identity provider'));
 await photo(page,'01-host-auth-login-desktop');
 await page.locator('#username').fill(args.user);
 await page.locator('#password').fill(args.password);
 await page.locator('#verify').click();
 await page.locator('#result.status.allowed').waitFor({state:'visible',timeout:15000});
 check('real PAM-authenticated browser request allowed',await page.locator('#result').textContent().then(s=>s.includes('Access allowed')));
 check('protected workload rendered after second OS check',await page.locator('#protected').isVisible());
 check('workflow status advances after real native auth',(await page.locator('#stage-protected').getAttribute('aria-current'))==='step'
       &&(await page.locator('#stage-verify').getAttribute('class')).includes('completed')
       &&(await page.locator('#stage-group').getAttribute('class')).includes('completed'));
 check('password erased before screenshot',await page.locator('#password').inputValue()==='');
 await photo(page,'02-real-native-pam-protected-desktop');
 await page.setViewportSize({width:390,height:844});
 const dim=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,view:innerWidth}));
 check('mobile host-auth no page overflow',dim.scroll<=dim.view+2);
 const progress=await page.locator('.sidebar .step').evaluateAll(nodes=>nodes.map(n=>({left:n.getBoundingClientRect().left,right:n.getBoundingClientRect().right,visible:n.getBoundingClientRect().height>0})));
 check('all three status stages visible without horizontal clipping on mobile',progress.length===3&&progress.every(x=>x.visible&&x.left>=0&&x.right<=dim.view+2));
 await photo(page,'03-real-native-pam-protected-mobile');
 await page.setViewportSize({width:1440,height:960});await page.emulateMedia({colorScheme:'dark'});
 await photo(page,'04-real-native-pam-protected-dark');
 await page.emulateMedia({colorScheme:'light'});
 await page.locator('#password').fill('invalid-synthetic-password');
 await page.locator('#verify').click();
 await page.locator('#result.status.denied').waitFor({state:'visible',timeout:15000});
 check('native PAM denied wrong browser password',await page.locator('#result').textContent().then(s=>s.includes('Access denied')));
 check('protected view hidden after denial',!(await page.locator('#protected').isVisible()));
 check('workflow status resets after denial',(await page.locator('#stage-verify').getAttribute('aria-current'))==='step'
       &&(await page.locator('#stage-protected').getAttribute('aria-current'))===null);
 check('no browser credential persistence',await page.evaluate(()=>localStorage.length===0&&sessionStorage.length===0&&document.cookie===''));
 check('no uncaught browser error',errors.length===0);
 await photo(page,'05-real-native-pam-denied-desktop');
 await ctx.close();
 report.result='PASS';report.cases=report.checks.length;
}catch(e){
 report.result='FAIL';report.failure_class=e?.name||'Error';
 report.failure_message=String(e?.message||e).slice(0,160).replaceAll(args.password,'<redacted>');
}finally{
 if(b)await b.close().catch(()=>{});
 writeFileSync(join(out,'browser-report.json'),JSON.stringify(report,null,2)+'\n');
 console.log(JSON.stringify({result:report.result,cases:report.checks.length,
   images:report.images.length,real_os_auth:true,private_product_tested:false}));
 if(report.result!=='PASS')process.exitCode=1;
}
