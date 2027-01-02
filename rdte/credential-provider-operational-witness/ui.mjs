// Capture only the synthetic OpenBao sign-in page; never input or render tokens.
// The Python client independently verifies TLS. Screenshot browser uses a temporary
// synthetic CA that is not installed into the GitHub runner trust store.
import {chromium} from 'playwright-core';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {mkdirSync,readFileSync} from 'node:fs';
const root=dirname(fileURLToPath(import.meta.url));
const dir=join(root,'results');mkdirSync(dir,{recursive:true});
const browser=await chromium.launch({executablePath:process.env.CHROME_BIN||'/usr/bin/google-chrome',headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});
try{
 const context=await browser.newContext({viewport:{width:1365,height:850},ignoreHTTPSErrors:true});
 const page=await context.newPage();
 const r=await page.goto((process.env.PROVIDER_PREVIEW_URL||'https://127.0.0.1:18201')+'/ui/',{waitUntil:'domcontentloaded',timeout:18000});
 if(!r || r.status()>=400) throw Error('OpenBao UI did not load');
 await page.waitForTimeout(2000);
 await page.screenshot({path:join(dir,'openbao-real-login.png'),fullPage:true});
 // The ephemeral fixture passes its synthetic token through stdin, never argv
 // or environment. Capture only after the token input has disappeared.
 const token=readFileSync(0,'utf8').trim();
 if(token.length<12)throw Error('synthetic token not supplied for authenticated preview');
 let field=page.locator('input[type="password"]').first();
 if(await field.count()===0)field=page.getByLabel('Token',{exact:true});
 if(await field.count()!==1)throw Error('OpenBao token field not uniquely discoverable');
 await field.fill(token);
 await page.getByRole('button',{name:/sign in/i}).click();
 await page.waitForURL(/\/ui\/vault\//,{timeout:18000});
 await page.waitForTimeout(1400);
 const body=await page.locator('body').innerText();
 if(body.includes(token)||await page.locator('input[type="password"]:visible').count())throw Error('authenticated UI still displays credential value');
 await page.screenshot({path:join(dir,'openbao-real-authenticated.png'),fullPage:true});
 await context.close();
}finally{await browser.close();}
