#!/usr/bin/env python3
"""Public-only synthetic peripheral composition; no hardware fidelity claim."""
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

def require(c, label):
    if not c: raise ValueError(label)

def recv(f):
    b=f.readline(65537); require(b and len(b)<=65536,'qmp framing'); x=json.loads(b); require(isinstance(x,dict),'qmp object'); return x

def qmp(f, command, identity, reset=False):
    f.write((json.dumps({'execute':command,'id':identity})+'\n').encode());reply=event=False
    for _ in range(32):
        x=recv(f)
        if x.get('id')==identity:
            require('return' in x and 'error' not in x,'qmp reply'); reply=True
        if x.get('event')=='RESET': event=True
        if reply and (event or not reset): return event
    raise ValueError('qmp event missing')

class QTest:
    def __init__(self,f): self.f=f; self.trace=[]
    def ask(self,s):
        self.f.write((s+'\n').encode()); x=self.f.readline(512).decode().strip();self.trace.append([s,x]);require(x=='OK' or x.startswith(('OK ','FAIL ')),'qtest framing');return x
    def read(self,a,n):
        p=self.ask(f'read {a:#x} {n}').split();require(len(p)==2 and p[0]=='OK','qtest read');return int(p[1],16)
    def write(self,a,n,v): require(self.ask(f'write {a:#x} {n} 0x{v:0{n*2}x}')=='OK','qtest raw write')
    def readl(self,a):
        p=self.ask(f'readl {a:#x}').split();require(len(p)==2 and p[0]=='OK','qtest readl');return int(p[1],16)
    def writel(self,a,v): require(self.ask(f'writel {a:#x} {v:#x}')=='OK','qtest writel')


def asc_onfi(q,m,serial,log,proc,mod):
    a=0x1e000000;n=0x1e001000
    def clk(): return q.read(a,4)
    def pending(): return q.read(a+0xf8,4)
    def mask(): return q.read(a+0xf4,4)
    def status(): return q.read(a+0x48,4)
    def tx(v): q.write(a+0x23,1,v)
    def nand(off,v): q.write(n+off,1,v)
    r={}
    r['initial']=[clk(),status(),mask(),pending()];require(r['initial']==[256,0x01000000,0,0],'initial')
    q.write(a+0xf4,4,1);tx(65);mod.wait_for(lambda:serial.exists() and serial.read_bytes()==b'A',proc)
    r['txLatch']=[mask(),pending()];require(r['txLatch']==[1,1],'tx latch')
    q.write(a+0xf8,4,1);require(pending()==0,'w1c')
    q.write(a,4,0);r['gated']=[clk(),status(),pending()];require(r['gated']==[2,0,0],'clock gate')
    tx(88);q.write(a,4,257);require(clk()==2 and pending()==0 and serial.read_bytes()==b'A','denied write/state')
    nand(0,0xec);nand(1,0);r['onfiWhileGated']=q.read(n+2,1);require(r['onfiWhileGated']==79,'separate onfi')
    r['resetEvent']=qmp(m,'system_reset','joint',True)
    r['postReset']=[clk(),status(),mask(),pending()];require(r['postReset']==[256,0x01000000,0,0],'asc reset')
    r['onfiPostReset']=q.read(n+2,1);require(r['onfiPostReset']==0,'onfi stale data')
    nand(0,0x90);nand(1,0x20);r['onfiFresh']=bytes(q.read(n+2,1) for _ in range(4)).hex();require(r['onfiFresh']=='4f4e4649','onfi recovery')
    tx(66);mod.wait_for(lambda:serial.read_bytes()==b'AB',proc);r['serialHex']=serial.read_bytes().hex();require(pending()==1,'latch rearm')
    r['transactions']=q.trace;return r


def eip(q,m,serial,log,proc,mod,profile):
    r={};r['initial']=[q.readl(mod.VERSION),q.readl(mod.OPTIONS),q.readl(mod.CLOCK_STATE)];require(r['initial']==[mod.VERSION_VALUE,0,0],'initial')
    q.writel(mod.CLOCK_ON,1);r['beforeReset']=q.readl(mod.CLOCK_STATE);require(r['beforeReset']==1,'clock on')
    q.writel(mod.CLOCK_ON,0);require(q.readl(mod.CLOCK_STATE)==1,'denial should preserve clock')
    r['resetEvent']=qmp(m,'system_reset','clock',True);r['afterReset']=[q.readl(mod.VERSION),q.readl(mod.OPTIONS),q.readl(mod.CLOCK_STATE)]
    expect=1 if profile=='eip97-baseline' else 0;require(r['afterReset']==[mod.VERSION_VALUE,0,expect],'reset differential')
    q.writel(mod.CLOCK_ON,1);require(q.readl(mod.CLOCK_STATE)==1,'restart on');q.writel(mod.CLOCK_OFF,1);require(q.readl(mod.CLOCK_STATE)==0,'restart off')
    r['transactions']=q.trace;return r


def run(qemu,profile,mod):
    r={};
    with tempfile.TemporaryDirectory(prefix='r203-peripheral-') as td:
        p=Path(td);bios=p/'zero.bin';bios.write_bytes(bytes(4096));serial=p/'serial';log=p/'guest.log';qs=p/'q.sock';ms=p/'m.sock';err=p/'stderr'
        args=mod.command(qemu,p,bios,serial,log) if profile=='asc-onfi' else mod.command(qemu,bios,serial,log)
        with err.open('wb') as f:
            proc=subprocess.Popen(args+['-accel','qtest','-S','-qtest',f'unix:{qs},server=on,wait=off','-qmp',f'unix:{ms},server=on,wait=off'],stdout=subprocess.DEVNULL,stderr=f)
            try:
                mod.wait_for(lambda:qs.exists() and ms.exists(),proc)
                with socket.socket(socket.AF_UNIX) as q,socket.socket(socket.AF_UNIX) as m:
                    q.settimeout(8);m.settimeout(8);q.connect(str(qs));m.connect(str(ms))
                    with q.makefile('rwb',buffering=0) as fq,m.makefile('rwb',buffering=0) as fm:
                        require('QMP' in recv(fm),'greeting');qmp(fm,'qmp_capabilities','caps')
                        r=asc_onfi(QTest(fq),fm,serial,log,proc,mod) if profile=='asc-onfi' else eip(QTest(fq),fm,serial,log,proc,mod,profile)
                        r['alive']=proc.poll() is None
            except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.SubprocessError) as ex: r['failureClass']=type(ex).__name__;r['failureDetail']=str(ex)[:100]
            finally: mod.stop(proc);r['retired']=proc.poll() is not None
        notes=log.read_text(errors='replace') if log.exists() else '';r['stderrSha256']=mod.sha(err)
        if profile=='asc-onfi': r['denials']=[notes.count('CRE_ASC_REFUSED_WRITE'),notes.count('CRE_ONFI_REFUSED_READ')];expected=[2,1]
        else: r['denials']=[notes.count('CRE_EIP97_V1 REFUSED_WRITE'),notes.count('CRE_EIP97_V1 REFUSED_READ')];expected=[1,0]
        r['pass']=not r.get('failureClass') and r.get('resetEvent') is True and r.get('alive') is True and r['retired'] is True and r['denials']==expected
    return r


def main():
    qemu=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]);profile=sys.argv[3];source=sys.argv[4]
    result={'scope':'SYNTHETIC_LAB_COMPOSITION','profile':profile,'sourceSha':source,'physicalParity':False,'targetBoardBoot':False,'actualIRQDelivery':False,'mutationAuthority':'NONE','qualification':'HOLD'}
    if profile=='asc-onfi':
        mod=load('asc_qual',ROOT/'cre_asc_lab/qualify.py');
        with tempfile.TemporaryDirectory() as d:
            a=mod.qtest(qemu,Path(d)); b=mod.tcg(qemu,Path(d)); result['ascInherited']=[a,b]
        inherited=all(a.get(k) is True for k in ('initialStatus','postWriteStatus','afterDenialStatus','exactSerial','launcherRetired')) and a.get('deniedWrites')==2 and a.get('deniedReads')==1 and all(b.get(k) is True for k in ('exactSerial','guestAliveAfterEffect','launcherRetired')) and b.get('unexpectedRejections')==0
    else:
        mod=load('eip_qual',ROOT/'cre_fritz_eip97_lab/qualify.py')
        with tempfile.TemporaryDirectory() as d:
            a=mod.qtest(qemu,Path(d));b=mod.tcg(qemu,Path(d));result['eipInherited']=[a,b]
        inherited=a.get('pass') is True and b.get('pass') is True
    result['qemuSha256']=mod.sha(qemu);result['inheritedPassed']=inherited;result['native']=run(qemu,profile,mod)
    if inherited and result['native']['pass']:
        result['qualification']='EXPECTED_BASELINE_FAILURE' if profile=='eip97-baseline' else 'PASS_SCOPED_SYNTHETIC'
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(result['qualification']);return 2 if result['qualification']=='HOLD' else 0

if __name__=='__main__': raise SystemExit(main())
