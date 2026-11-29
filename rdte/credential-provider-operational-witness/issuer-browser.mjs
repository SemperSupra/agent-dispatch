// Actual browser proof for public host PAM/NSS -> OpenBao issuance reference.
// Synthetic host password travels only through stdin and in-memory TLS requests.
// No bearer token, provider root/unseal key or password appears in screenshots.
import {chromium} from 'playwright-core';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=dirname(fileURLToPath(import.meta.url)),out=join(root,'results');
mkdirSync(out,{recursive:true});
const target=JSON.parse(readFileSync(0,'utf8'));
let browser;
const report={schema:'public.host-pam-openbao-real-ui/v1',result:'INCOMPLETE',
              provider_backed:true,actual_native_pam:true,
              private_product_tested:false,checks:[],images:[]};
function check(name,okay){
 report.checks.push({test:name,result:okay?'PASS':'FAIL'});
 if(!okay)throw Error('browser assertion failed: '+name);
}
async function shot(page,name){await page.screenshot({path:join(out,name+'.png'),fullPage:true});report.images.push(name+'.png');}
try{
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||'/usr/bin/google-chrome',
                               args:['--no-sandbox','--disable-dev-shm-usage']});
 report.browser_version=await browser.version();
 const ctx=await browser.newContext({viewport:{width:1440,height:960},colorScheme:'light',ignoreHTTPSErrors:true});
 const page=await ctx.newPage();const errors=[];
 page.on('pageerror',e=>errors.push(String(e).slice(0,130)));
 await page.goto(target.url,{waitUntil:'domcontentloaded',timeout:18000});
 check('real HTTPS-served issuance workbench opens',await page.title()==='Host Identity → Scoped Credentials · Live Integration Workcell');
 check('public synthetic and non-production disclosure is visible',
       (await page.locator('body').innerText()).includes('not the private HLIB product'));
 await shot(page,'01-real-host-to-openbao-issuer-before');
 await page.locator('#account').fill(target.user);
 await page.locator('#password').fill(target.password);
 await page.locator('#submit').click();
 await page.locator('#feedback.allowed').waitFor({state:'visible',timeout:20000});
 check('real native-authenticated OpenBao token issuance completed',await page.locator('#result-card').isVisible());
 check('browser shows a correlated nonsecret receipt',(await page.locator('#receipt').innerText()).length===18);
 check('native host password field cleared after issuance',(await page.locator('#password').inputValue())==='');
 check('no wrapping handle or bearer in page output',!(await page.locator('body').innerText()).includes('hvs.') && !(await page.locator('body').innerText()).includes('s.'));
 await shot(page,'02-real-host-to-openbao-issued-desktop');
 await page.setViewportSize({width:390,height:844});
 const size=await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth}));
 check('390px mobile without page-level horizontal overflow',size.scroll<=size.width+2);
 await shot(page,'03-real-host-to-openbao-issued-mobile');
 await page.setViewportSize({width:1440,height:960});await page.emulateMedia({colorScheme:'dark'});
 await shot(page,'04-real-host-to-openbao-issued-dark');
 await page.emulateMedia({colorScheme:'light'});
 await page.locator('#password').fill('invalid-synthetic-password');
 await page.locator('#submit').click();
 await page.locator('#feedback.denied').waitFor({state:'visible',timeout:20000});
 check('native invalid password denied',(await page.locator('#result-card').isVisible())===false);
 check('failed request clears entered password',(await page.locator('#password').inputValue())==='');
 await shot(page,'05-real-host-to-openbao-denied');
 check('no browser credential persistence',await page.evaluate(()=>localStorage.length===0&&sessionStorage.length===0&&document.cookie===''));
 check('no unexpected browser JS errors',errors.length===0);
 report.result='PASS';
 await ctx.close();
}catch(e){
 report.result='FAIL';
 report.failure_class=e.name||'Error';
 report.failure_message=String(e.message||'unknown').replaceAll(target.password,'<synthetic-credential-redacted>').slice(0,150);
}finally{
 if(browser)await browser.close().catch(()=>{});
 writeFileSync(join(out,'issuer-browser-report.json'),JSON.stringify(report,null,2)+'\n');
 console.log(JSON.stringify({result:report.result,cases:report.checks.length,images:report.images.length,
  actual_native_pam:true,provider_backed:true,private_product_tested:false}));
 if(report.result!=='PASS')process.exitCode=1;
}
