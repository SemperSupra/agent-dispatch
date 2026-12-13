"""Offline reducer for the R4 JSONL witness, not a native authorization grant.
A separate observer must bind the raw archive digest and native run metadata.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

ARMS=('reference','native-observation','runtime-positive-control','dom-positive-control')
VERSION='151.0.7922.34'
HEX32=re.compile(r'[0-9a-f]{32}\Z')
HEX64=re.compile(r'[0-9a-f]{64}\Z')
MAX_STREAM=256*1024
MAX_RAW=4*1024*1024

class Denied(ValueError): pass

def require(ok, reason):
    if not ok: raise Denied(reason)

def unique(pairs):
    out={}
    for key,value in pairs:
        require(key not in out,'DUPLICATE_FIELD'); out[key]=value
    return out

def parse(line):
    try:
        return json.loads(line, object_pairs_hook=unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(Denied('NONFINITE')))
    except (UnicodeError, ValueError, RecursionError) as e:
        raise Denied('INVALID_JSON') from e

def digest(data): return hashlib.sha256(data).hexdigest()

def shape(obj,keys): return type(obj) is dict and set(obj)==set(keys.split())

def ident(x,pat): return type(x) is str and pat.fullmatch(x) is not None

def read_file(root, name, cap):
    p=root/name
    require(not p.is_symlink() and p.is_file() and p.resolve().parent==root.resolve(),'MISSING_OR_UNSAFE_RAW')
    require(0<p.stat().st_size<=cap,'RAW_SIZE')
    raw=p.read_bytes(); require(0<len(raw)<=cap,'RAW_SIZE')
    return raw

def evaluate(stream, root, *, trusted_stream_sha256):
    require(type(stream) is bytes and 0<len(stream)<=MAX_STREAM,'STREAM_SIZE')
    require(ident(trusted_stream_sha256,HEX64) and digest(stream)==trusted_stream_sha256,'STREAM_DIGEST')
    require(stream.endswith(b'\n'),'TRUNCATED_STREAM')
    lines=stream.splitlines()
    require(len(lines)==21 and lines[0]==('BROWSER_VERSION='+VERSION).encode(),'STREAM_COUNT_OR_VERSION')
    run=None; seen=set(); expected_names=set()
    for b in range(4):
        start=1+b*5; wrapper=parse(lines[start]); require(shape(wrapper,'plan'),'PLAN_SHAPE')
        plan=wrapper['plan']; require(type(plan) is list and len(plan)==4,'PLAN_COUNT')
        snapshots={}
        for i,j in enumerate((0,1,3,2)):
            arm=ARMS[(b+j)%4]; s=plan[i]
            require(shape(s,'run trial block arm'),'SCOPE_SHAPE')
            require(ident(s['run'],HEX32) and ident(s['trial'],HEX32) and type(s['block']) is int and s['block']==b and s['arm']==arm,'SCOPE_VALUE')
            if run is None: run=s['run']
            require(s['run']==run and s['trial'] not in seen,'OCCURRENCE_REPLAY'); seen.add(s['trial'])
            row=parse(lines[start+i+1]); require(shape(row,'observation witness'),'ROW_SHAPE')
            o,w=row['observation'],row['witness']
            require(shape(o,'scope before after native_events elapsed_ms') and shape(w,'scope effects rejected'),'RECORD_SHAPE')
            for record in (o,w):
                ss=record['scope']; require(shape(ss,'run trial block arm') and type(ss['block']) is int and ss==s,'FOREIGN_SCOPE')
            require(w['effects']==[{'target':'a','operation':'save'}] and type(w['rejected']) is int and w['rejected']==0,'EFFECT')
            require(type(o['elapsed_ms']) is int and o['elapsed_ms']>=0,'ELAPSED')
            e=o['native_events']
            if arm=='native-observation':
                require(type(e) is list and len(e)==3 and type(e[0]) is list and len(e[0])==3,'EVENT_SHAPE')
                rid=e[0][1]; require(type(rid) is str and 0<len(rid)<=128,'EVENT_ID')
                require(e[0]==['request',rid,'POST'] and type(e[1]) is list and len(e[1])==4 and e[1][:2]==['response',rid] and type(e[1][2]) in (int,float) and e[1][2]==200 and e[1][3] is True and e[2]==['finished',rid],'EVENT_SEQUENCE')
            else: require(e==[],'UNEXPECTED_EVENTS')
            for stage in ('before','after'):
                x=o[stage]; require(shape(x,'dom ax pixels runtime_marker') and type(x['runtime_marker']) is bool,'SNAPSHOT_SHAPE')
                require(x['runtime_marker']==(arm=='runtime-positive-control'),'RUNTIME_CONTROL')
                for kind,ext in [('dom','html'),('ax','txt'),('pixels','png')]:
                    name=f"{run}-{s['trial']}-{stage}-{kind}.{ext}"; expected_names.add(name)
                    raw=read_file(root,name,MAX_RAW)
                    require(ident(x[kind],HEX64) and digest(raw)==x[kind],'SNAPSHOT_DIGEST')
                    if kind=='pixels': require(raw.startswith(b'\x89PNG\r\n\x1a\n'),'PNG_SIGNATURE')
                snapshots[arm,stage]=x
        for stage in ('before','after'):
            a,n,c,d=(snapshots[arm,stage] for arm in ARMS)
            require(a==n and a['dom']==c['dom'] and a['dom']!=d['dom'],'DIFFERENTIAL')
    require({p.name for p in root.iterdir()}==expected_names,'RAW_INVENTORY')
    return {'classification':'PASS','oracle_verified':True,'native_browser_version':VERSION,'trial_count':len(seen),'block_count':4,'raw_snapshot_count':len(expected_names),'stream_sha256':trusted_stream_sha256,'run_scope':run}

def main():
    p=argparse.ArgumentParser(); p.add_argument('--stream',type=Path,required=True); p.add_argument('--raw',type=Path,required=True); p.add_argument('--sha256',required=True); a=p.parse_args()
    try:
        require(a.stream.is_file() and not a.stream.is_symlink() and 0<a.stream.stat().st_size<=MAX_STREAM,'STREAM_SIZE')
        print(json.dumps(evaluate(a.stream.read_bytes(),a.raw,trusted_stream_sha256=a.sha256),sort_keys=True)); return 0
    except (Denied,OSError) as exc:
        print('BROWSERPARITY_STREAM_DENIED:'+str(exc)); return 2
if __name__=='__main__': raise SystemExit(main())
