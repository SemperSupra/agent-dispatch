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
 check('empty credential result announced before any issuance',await page.locator('#result-empty').isVisible());
 check('workflow sidebar contains functional real in-page links',(await page.locator('.rail-nav a[href^="#"]').count())===3);
  await shot(page,'01-real-host-to-openbao-issuer-before');
 await page.locator('#account').fill(target.user);
 await page.locator('#password').fill(target.password);
 await page.locator('#submit').click();
 await page.locator('#feedback.allowed').waitFor({state:'visible',timeout:20000});
 check('real native-authenticated OpenBao token issuance completed',await page.locator('#result-detail').isVisible());
 check('workflow navigation advances to result',await page.locator('#nav-result').getAttribute('aria-current')==='step');
 check('credential issuance empty state disappears',!(await page.locator('#result-empty').isVisible()));
 check('browser shows a correlated nonsecret receipt',(await page.locator('#receipt').innerText()).length===18);
 check('native host password field cleared after issuance',(await page.locator('#password').inputValue())==='');
 const visibleText=await page.locator('body').innerText();
 check('no wrapping handle or bearer in page output',!/\b(?:hvs|s)\.[A-Za-z0-9._-]{12,}/.test(visibleText));
 await shot(page,'02-real-host-to-openbao-issued-desktop');
 await page.setViewportSize({width:390,height:844});
 const size=await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth}));
 check('390px mobile without page-level horizontal overflow',size.scroll<=size.width+2);
 const tabs=await page.locator('.rail-nav a').evaluateAll(xs=>xs.map(x=>({left:x.getBoundingClientRect().left,right:x.getBoundingClientRect().right,visible:x.getBoundingClientRect().height>0})));
 check('all mobile workflow links entirely visible and navigable',tabs.length===3&&tabs.every(x=>x.visible&&x.left>=0&&x.right<=size.width+2));
 await shot(page,'03-real-host-to-openbao-issued-mobile');
 await page.setViewportSize({width:1440,height:960});await page.emulateMedia({colorScheme:'dark'});
 await shot(page,'04-real-host-to-openbao-issued-dark');
 await page.emulateMedia({colorScheme:'light'});
 await page.locator('#password').fill('invalid-synthetic-password');
 await page.locator('#submit').click();
 await page.locator('#feedback.denied').waitFor({state:'visible',timeout:20000});
 check('native invalid password denied',(await page.locator('#result-detail').isVisible())===false);
 check('denial restores empty state and identity workflow step',
       await page.locator('#result-empty').isVisible()&&await page.locator('#nav-identity').getAttribute('aria-current')==='step');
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
