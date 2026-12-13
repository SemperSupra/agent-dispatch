"""BCRE R4: owned loopback fixture; no real providers or credentials.
Default: HTTP witness tests only. --browser explicitly runs admitted Chromium.
Reference is Playwright-driven, not a human/stock-browser equivalence claim.
"""
import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import threading
import time
import unittest
import re
import uuid
from pathlib import Path
from capture_candidate import capture
from verify_browserparity_stream import VERSION

PAGE = b'''<!doctype html><html lang="en"><meta charset="utf-8"><title>Owned save</title>
<main><h1>Owned save fixture</h1><button id="save">Save document A</button>
<output id="result" aria-live="polite">Ready</output></main>
<script>document.querySelector('#save').addEventListener('click', async () => {
 const r = await fetch('/save', {method:'POST', headers:{'Content-Type':'application/json'},
 body:JSON.stringify({target:'a',operation:'save'})});
 const saved = r.ok && (await r.json()).saved === true;
 document.querySelector('#result').textContent = saved ? 'Saved' : 'Failed';
});</script></html>'''
ARMS = ('reference', 'native-observation', 'runtime-positive-control', 'dom-positive-control')
EXPECTED = [{'target':'a','operation':'save'}]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def reply(self, status, data, kind='application/json'):
        self.send_response(status); self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data))); self.send_header('Cache-Control','no-store')
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path == '/page': self.reply(200, PAGE, 'text/html; charset=utf-8')
        else: self.reply(404, b'{}')
    def do_POST(self):
        try: n = int(self.headers.get('Content-Length','-1'))
        except ValueError: n = -1
        if self.path != '/save' or not 0 <= n <= 1024:
            self.server.rejected += 1; self.reply(400,b'{}'); return
        self.connection.settimeout(2)
        try:
            raw = self.rfile.read(n)
            if len(raw) != n: raise ValueError('truncated body')
            def unique(pairs):
                out = {}
                for k,v in pairs:
                    if k in out: raise ValueError('duplicate key')
                    out[k]=v
                return out
            d = json.loads(raw, object_pairs_hook=unique)
            if not isinstance(d,dict) or set(d) != {'target','operation'} or d['target'] not in ('a','b') or d['operation'] != 'save': raise ValueError('schema')
        except (ValueError,TypeError,OSError):
            self.server.rejected += 1; self.reply(400,b'{}'); return
        # Observe accepted effects, including wrong-target and duplicate controls.
        self.server.effects.append(d); self.reply(200,b'{"saved":true}')

@contextlib.contextmanager
def preserve_cleanup(close):
    """Keep the operational failure primary when cleanup also fails."""
    try:
        yield
    except BaseException as first:
        try:
            close()
        except BaseException as cleanup:
            first.add_note('cleanup failed: '+type(cleanup).__name__)
        raise
    else:
        close()

@contextlib.contextmanager
def fixture(scope=None):
    server = http.server.HTTPServer(('127.0.0.1',0),Handler)
    server.effects=[]; server.rejected=0
    server.scope=None if scope is None else dict(scope)
    t=threading.Thread(target=server.serve_forever,kwargs={'poll_interval':0.01}); t.start()
    def close():
        try:
            server.shutdown(); t.join(3)
        finally:
            server.server_close()
    with preserve_cleanup(close):
        yield server


def witness(server):
    return 'PASS_EFFECT' if server.effects == EXPECTED and server.rejected == 0 else 'FAIL_EFFECT'

def request(server,body,path='/save'):
    c=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
    try:
        c.request('POST',path,body,{'Content-Type':'application/json'}); r=c.getresponse(); r.read(); return r.status
    finally: c.close()

def order(block): return [ARMS[(i+block)%4] for i in (0,1,3,2)]
def sha(data): return hashlib.sha256(data).hexdigest()

# Controller-owned planned occurrences; these are correlation IDs, not grants.
SCOPE_KEYS={'run','trial','block','arm'}
HEX32=re.compile(r'[0-9a-f]{32}\Z')
HEX64=re.compile(r'[0-9a-f]{64}\Z')

def scope_ok(s):
    return (type(s) is dict and set(s)==SCOPE_KEYS and
            all(type(s[k]) is str and HEX32.fullmatch(s[k]) for k in ('run','trial')) and
            type(s['block']) is int and 0<=s['block']<4 and s['arm'] in ARMS)

def block_plan(run,block):
    return [dict(run=run,trial=uuid.uuid4().hex,block=block,arm=arm) for arm in order(block)]

def trial(browser,scope,raw_dir):
    if not scope_ok(scope): raise ValueError('invalid trial scope')
    arm=scope['arm']; server=None
    try:
        with fixture(scope) as server:
            if server.effects != [] or server.rejected != 0:
                raise RuntimeError('fixture not fresh')
            context=browser.new_context(viewport={'width':800,'height':600},locale='en-US',device_scale_factor=1,color_scheme='light',reduced_motion='reduce')
            native=[]; tracked=set(); start=time.monotonic()
            base_url=f'http://127.0.0.1:{server.server_port}'
            save_url=base_url+'/save'
            with preserve_cleanup(context.close):
                if arm=='runtime-positive-control': context.add_init_script("window.__ownedFixturePerturbation=true")
                if arm=='dom-positive-control': context.add_init_script("document.addEventListener('DOMContentLoaded',()=>document.body.setAttribute('data-owned-perturbation','true'))")
                page=context.new_page()
                if arm=='native-observation':
                    cdp=context.new_cdp_session(page)
                    def on_request(e):
                        if e.get('request',{}).get('url')==save_url:
                            rid=e['requestId']; tracked.add(rid)
                            native.append(['request',rid,e['request'].get('method')])
                        elif e.get('requestId') in tracked:
                            native.append(['unexpected-route',e['requestId']])
                    def on_response(e):
                        if e.get('requestId') in tracked or e.get('response',{}).get('url')==save_url:
                            native.append(['response',e['requestId'],e['response'].get('status'),e['response'].get('url')==save_url])
                    cdp.on('Network.requestWillBeSent',on_request)
                    cdp.on('Network.responseReceived',on_response)
                    cdp.on('Network.loadingFinished',lambda e:native.append(['finished',e['requestId']]) if e['requestId'] in tracked else None)
                    cdp.on('Network.loadingFailed',lambda e:native.append(['failed',e['requestId']]) if e['requestId'] in tracked else None)
                    cdp.send('Network.enable'); cdp.send('Accessibility.enable')
                page.goto(base_url+'/page',wait_until='load',timeout=12000)
                before=capture(page,raw_dir,scope,'before')
                if arm=='native-observation' and not cdp.send('Accessibility.getFullAXTree').get('nodes'):
                    raise RuntimeError('native accessibility tree absent')
                page.get_by_role('button',name='Save document A').click(timeout=5000)
                page.wait_for_function("document.querySelector('#result').textContent==='Saved'",timeout=5000)
                after=capture(page,raw_dir,scope,'after')
    except BaseException as first:
        # Failure rows are deliberately not accepted by the success-stream reducer.
        witnessed=None if server is None else {'scope':server.scope,'effects':server.effects,'rejected':server.rejected}
        print(json.dumps({'failure':{'scope':dict(scope),'error_type':type(first).__name__},'witness':witnessed},sort_keys=True),flush=True)
        raise
    observed={'scope':dict(scope),'before':before,'after':after,'native_events':native,
              'elapsed_ms':round((time.monotonic()-start)*1000)}
    witnessed={'scope':server.scope,'effects':server.effects,'rejected':server.rejected}
    return observed,witnessed


def snapshot_ok(v):
    return (type(v) is dict and set(v)=={'dom','ax','pixels','runtime_marker'} and
            all(type(v[k]) is str and HEX64.fullmatch(v[k]) for k in ('dom','ax','pixels')) and
            type(v['runtime_marker']) is bool)

def native_ok(events):
    if type(events) is not list or len(events)!=3: return False
    req,res,fin=events
    if not all(type(e) is list for e in events) or len(req)!=3: return False
    rid=req[1]
    return (type(rid) is str and 0<len(rid)<=128 and req==['request',rid,'POST'] and
            len(res)==4 and type(res[2]) in (int,float) and res[2]==200 and res[3] is True and
            res[:2]==['response',rid] and fin==['finished',rid])

def check_block(plan,rows,witnesses):
    # Local fixture consistency, not authenticity or proof of complete event collection.
    if not all(type(x) is list and len(x)==4 for x in (plan,rows,witnesses)): return False
    if not all(scope_ok(s) for s in plan): return False
    run,block=plan[0]['run'],plan[0]['block']
    if any(s['run']!=run or s['block']!=block for s in plan): return False
    if len({s['trial'] for s in plan})!=4 or [s['arm'] for s in plan]!=order(block): return False
    for s,r,w in zip(plan,rows,witnesses):
        if type(r) is not dict or set(r)!={'scope','before','after','native_events','elapsed_ms'}: return False
        if type(w) is not dict or set(w)!={'scope','effects','rejected'}: return False
        if not scope_ok(r['scope']) or r['scope']!=s or not scope_ok(w['scope']) or w['scope']!=s: return False
        if w['effects']!=EXPECTED or type(w['rejected']) is not int or w['rejected']!=0: return False
        if type(r['elapsed_ms']) is not int or r['elapsed_ms']<0: return False
        if not all(snapshot_ok(r[stage]) for stage in ('before','after')): return False
        if s['arm']=='native-observation':
            if not native_ok(r['native_events']): return False
        elif r['native_events']!=[]: return False
    by_arm={r['scope']['arm']:r for r in rows}
    a,b,c,d=(by_arm[arm] for arm in ARMS)
    return (all(a[s]==b[s] for s in ('before','after'))
            and all(not a[s]['runtime_marker'] and c[s]['runtime_marker'] and not d[s]['runtime_marker'] for s in ('before','after'))
            and all(a[s]['dom']==c[s]['dom'] and a[s]['dom']!=d[s]['dom'] for s in ('before','after')))

def browser_run(run,raw_dir):
    from playwright.sync_api import sync_playwright
    if type(run) is not str or not HEX32.fullmatch(run):
        raise ValueError('invalid execution occurrence')
    raw_dir=Path(raw_dir)
    raw_dir.mkdir(mode=0o700,exist_ok=False)
    pw=sync_playwright().start()
    with preserve_cleanup(pw.stop):
        browser=pw.chromium.launch(headless=True, chromium_sandbox=True)
        with preserve_cleanup(browser.close):
            if browser.version != VERSION:
                raise RuntimeError('unexpected Chromium version')
            print('BROWSER_VERSION='+browser.version,flush=True)
            for block in range(4):
                plan=block_plan(run,block); rows=[]; witnesses=[]
                print(json.dumps({'plan':plan},sort_keys=True),flush=True)
                for scope in plan:
                    r,w=trial(browser,scope,raw_dir); rows.append(r); witnesses.append(w)
                    print(json.dumps({'observation':r,'witness':w},sort_keys=True),flush=True)
                if not check_block(plan,rows,witnesses): raise RuntimeError(f'block {block} failed differential checks')

class WitnessTests(unittest.TestCase):
    def test_exact(self):
        with fixture() as s:
            self.assertEqual(request(s,b'{"target":"a","operation":"save"}'),200); self.assertEqual(witness(s),'PASS_EFFECT')
    def test_wrong_target(self):
        with fixture() as s:
            self.assertEqual(request(s,b'{"target":"b","operation":"save"}'),200); self.assertEqual(witness(s),'FAIL_EFFECT')
    def test_duplicate(self):
        with fixture() as s:
            for _ in range(2): self.assertEqual(request(s,b'{"target":"a","operation":"save"}'),200)
            self.assertEqual(len(s.effects),2); self.assertEqual(witness(s),'FAIL_EFFECT')
    def test_no_effect(self):
        with fixture() as s: self.assertEqual(witness(s),'FAIL_EFFECT')
    def test_invalid(self):
        with fixture() as s:
            for b in (b'{}',b'null',b'{"target":"a","target":"b","operation":"save"}',b'x'*1025,b'{"target":"a","operation":"delete"}'):
                self.assertEqual(request(s,b),400)
            self.assertEqual(s.effects,[]); self.assertEqual(s.rejected,5)
    def test_wrong_path(self):
        with fixture() as s: self.assertEqual(request(s,b'{}','/other'),400); self.assertEqual(s.effects,[])
    def test_fresh_fixture(self):
        with fixture() as s: request(s,b'{"target":"a","operation":"save"}')
        with fixture() as s: self.assertEqual(s.effects,[]); self.assertEqual(s.rejected,0)
    def test_mixed_attempts(self):
        with fixture() as s:
            request(s,b'{}'); request(s,b'{"target":"a","operation":"save"}'); self.assertEqual(witness(s),'FAIL_EFFECT')
    def test_orders(self):
        self.assertEqual(len({(i,a) for b in range(4) for i,a in enumerate(order(b))}),16)
        self.assertEqual(len({(a,c) for b in range(4) for a,c in zip(order(b),order(b)[1:])}),12)

class BlockTests(unittest.TestCase):
    def setUp(self):
        import copy
        self.plan=block_plan('0'*32,0); self.rows=[]; self.witnesses=[]
        for scope in self.plan:
            arm=scope['arm']; snapshot={'dom':'d'*64,'ax':'a'*64,'pixels':'b'*64,'runtime_marker':False}
            if arm=='runtime-positive-control': snapshot['runtime_marker']=True
            if arm=='dom-positive-control': snapshot['dom']='c'*64
            self.rows.append({'scope':dict(scope),'before':copy.deepcopy(snapshot),'after':copy.deepcopy(snapshot),
              'native_events':[['request','id1','POST'],['response','id1',200,True],['finished','id1']] if arm=='native-observation' else [],'elapsed_ms':10})
            self.witnesses.append({'scope':dict(scope),'effects':[{'target':'a','operation':'save'}],'rejected':0})
    def verdict(self): return check_block(self.plan,self.rows,self.witnesses)
    def test_equal_with_controls(self): self.assertTrue(self.verdict())
    def test_wrong_effect(self):
        self.witnesses[0]['effects']=[{'target':'b','operation':'save'}]
        self.assertFalse(self.verdict())
    def test_foreign_block(self):
        self.rows[-1]['scope']['block']=3
        self.assertFalse(self.verdict())
    def test_wrong_order(self):
        self.rows[0],self.rows[1]=self.rows[1],self.rows[0]
        self.assertFalse(self.verdict())
    def test_rejected_attempt(self):
        self.witnesses[0]['rejected']=1
        self.assertFalse(self.verdict())
    def test_native_missing(self):
        self.rows[1]['native_events']=[]
        self.assertFalse(self.verdict())
    def test_missing_perturbation(self):
        self.rows[2]['before']['dom']='d'*64
        self.assertFalse(self.verdict())
    def test_replay_prior_run(self):
        self.plan=block_plan('1'*32,0); self.assertFalse(self.verdict())
    def test_replay_same_run_new_trial(self):
        self.plan=block_plan('0'*32,0); self.assertFalse(self.verdict())
    def test_foreign_witness(self):
        self.witnesses[0]['scope']=dict(self.plan[1]); self.assertFalse(self.verdict())
    def test_non_hash(self):
        for r in self.rows:
            for stage in ('before','after'): r[stage]['pixels']='not-a-hash'
        self.assertFalse(self.verdict())
    def test_non_bool_marker(self):
        next(r for r in self.rows if r['scope']['arm']=='runtime-positive-control')['before']['runtime_marker']='yes'
        self.assertFalse(self.verdict())
    def test_extra_receipt_field(self):
        self.rows[0]['run']='another-run'; self.assertFalse(self.verdict())
    def test_malformed_row(self):
        self.rows[0]=None; self.assertFalse(self.verdict())
    def test_missing_finish(self):
        self.rows[1]['native_events'].pop(); self.assertFalse(self.verdict())
    def test_foreign_response(self):
        self.rows[1]['native_events'][1][1]='other'; self.assertFalse(self.verdict())
    def test_failed_request(self):
        self.rows[1]['native_events'][2][0]='failed'; self.assertFalse(self.verdict())
    def test_wrong_method(self):
        self.rows[1]['native_events'][0][2]='GET'; self.assertFalse(self.verdict())
    def test_server_scope(self):
        with fixture(self.plan[0]) as server:
            self.assertEqual(request(server,b'{"target":"a","operation":"save"}'),200)
        self.assertEqual(server.scope,self.plan[0]); self.assertEqual(server.effects,EXPECTED)
        self.assertIsNot(server.scope,self.plan[0])

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--browser',action='store_true')
    parser.add_argument('--run-scope')
    parser.add_argument('--raw-dir',type=Path)
    args=parser.parse_args()
    if args.browser:
        if args.run_scope is None or args.raw_dir is None:
            parser.error('--browser requires --run-scope and --raw-dir from the admitted launcher')
        browser_run(args.run_scope,args.raw_dir)
    else:
        if args.run_scope is not None or args.raw_dir is not None:
            parser.error('browser arguments require --browser')
        unittest.main(argv=['paired_fixture.py'],verbosity=2)
