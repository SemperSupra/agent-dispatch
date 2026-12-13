// Actual Windows Chrome/Edge screenshots of the real native OpenBao UI.
// One synthetic root fixture token arrives through stdin only, not env/argv.
import {chromium} from 'playwright-core';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
const cfg=JSON.parse(readFileSync(0,'utf8'));
const root=dirname(fileURLToPath(import.meta.url)),out=join(root,'results');
mkdirSync(out,{recursive:true});
const report={schema:'public.native-windows-openbao-browser/v1',result:'INCOMPLETE',
  real_native_windows:true,private_product_tested:false,checks:[],images:[]};
const check=(name,v)=>{report.checks.push({name,result:v?'PASS':'FAIL'});if(!v)throw Error('browser check failed: '+name)};
let browser;
try{
 browser=await chromium.launch({executablePath:cfg.browser,headless:true,args:['--no-sandbox']});
 report.browser_version=await browser.version();
 const ctx=await browser.newContext({viewport:{width:1365,height:850},ignoreHTTPSErrors:true});
 const page=await ctx.newPage();
 const response=await page.goto(cfg.provider+'/ui/',{waitUntil:'domcontentloaded',timeout:20000});
 check('actual native OpenBao Windows login page HTTP success',response && response.status()===200);
 await page.waitForTimeout(1500);
 await page.screenshot({path:join(out,'windows-openbao-login.png'),fullPage:true});
 report.images.push('windows-openbao-login.png');
 const input=page.locator('input[type="password"]').first();
 check('native Windows provider has token sign-in field',await input.count()===1);
 await input.fill(cfg.token);
 await page.getByRole('button',{name:/sign in/i}).click();
 await page.waitForURL(/\/ui\/vault\//,{timeout:20000});
 await page.waitForTimeout(1500);
 const body=await page.locator('body').innerText();
 check('native Windows provider logged into Secrets Engines',body.includes('Secrets Engines'));
 check('synthetic credential absent from rendered body',!body.includes(cfg.token));
 check('synthetic credential input no longer visible',await page.locator('input[type="password"]:visible').count()===0);
 await page.screenshot({path:join(out,'windows-openbao-authenticated.png'),fullPage:true});
 report.images.push('windows-openbao-authenticated.png');
 report.result='PASS';
 await ctx.close();
}catch(e){
 report.result='FAIL';
 report.failure_class=e.name||'Error';
 report.failure_message=String(e.message||'unknown').replaceAll(cfg.token,'<synthetic-token-redacted>').slice(0,120);
}finally{
 if(browser)await browser.close().catch(()=>{});
 writeFileSync(join(out,'windows-openbao-browser-report.json'),JSON.stringify(report,null,2)+'\n');
 if(report.result!=='PASS')process.exitCode=1;
 console.log(JSON.stringify({result:report.result,checks:report.checks.length,images:report.images.length,
   real_native_windows:true,private_product_tested:false}));
}
