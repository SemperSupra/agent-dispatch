#!/usr/bin/env python3
"""A11-A bounded actual QEMU Hexagon CPU direct-IRQ vector/handler qualification.
No Quest firmware, L2VIC, physical IRQ, DSP accelerator coupling, or DMA claim.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time

CPU = os.environ.get('CPU', 'v68')
OUT = Path('out').resolve()
OUT.mkdir(exist_ok=True)
QEMU = Path('qemu/build/qemu-system-hexagon').resolve()
ENTRY = 0x610000
EVB = 0x610100
IRQ = 2
VECTOR = EVB + ((0x10 + IRQ) << 2)
READY = 0xABC12345
FIRED = 0x51A8F00D
MAILBOX = 0x200000

def need(ok, message):
    if not ok:
        raise RuntimeError(message)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def compile_guest(name, gie, ie):
    asm = OUT/(name+'.s')
    ld = OUT/(name+'.ld')
    obj = OUT/(name+'.o')
    elf = OUT/(name+'.elf')
    # One direct CPU source IRQ2 maps to exception index HEX_EVENT_INT0+2 (0x12).
    # All code and the exception-vector bytes live in the same loaded RX segment.
    asm.write_text(f"""
    .text
    .global _start
    _start:
        r0 = ##{EVB:#x}
        evb = r0
        r0 = ##{gie:#x}
        syscfg = r0
        r0 = ##{ie:#x}
        ssr = r0
        r3 = ##{MAILBOX:#x}
        r0 = ##{READY:#x}
        memw(r3+#0) = r0
    busy:
        jump busy
    .org 0x148
    irq2_handler:
        r3 = ##{MAILBOX:#x}
        r0 = ##{FIRED:#x}
        memw(r3+#4) = r0
    handled:
        jump handled
    """)
    ld.write_text(f"""ENTRY(_start)
PHDRS {{ text PT_LOAD FLAGS(5); }}
SECTIONS {{ . = {ENTRY:#x}; .text : {{ *(.text*) }} :text
/DISCARD/ : {{ *(.comment) *(.note*) }}
}}
""")
    subprocess.run(['clang-18','--target=hexagon','-mcpu=hexagonv68','-c',str(asm),'-o',str(obj)],check=True)
    subprocess.run(['ld.lld-18','-static','-T',str(ld),'-o',str(elf),str(obj)],check=True)
    with (OUT/(name+'.headers')).open('w') as f:
        subprocess.run(['llvm-readelf-18','-h','-l',str(elf)],stdout=f,check=True)
    with (OUT/(name+'.disasm')).open('w') as f:
        subprocess.run(['llvm-objdump-18','-d',str(elf)],stdout=f,check=True)
    raw = elf.read_bytes()
    need(raw[:7]==b'\x7fELF\x01\x01\x01', 'ELF32 little-endian v1')
    kind,machine,version=struct.unpack_from('<HHI',raw,16)
    need((kind,machine,version)==(2,164,1),'HEXAGON ET_EXEC version')
    entry,phoff=struct.unpack_from('<II',raw,24)
    hs,ents,count=struct.unpack_from('<HHH',raw,40)
    need((hs,ents,count)==(52,32,1) and phoff>=52 and phoff+ents<=len(raw),
         'program header bounds')
    typ,off,va,pa,fs,ms,flags,align=struct.unpack_from('<IIIIIIII',raw,phoff)
    need(typ==1 and va==pa==entry==ENTRY and flags==5 and
         0 < fs <= ms < 0x10000 and off+fs <= len(raw),'one explicit RX load')
    need(entry<=VECTOR<entry+fs,'actual IRQ2 vector bytes lie inside loaded file extent')
    need((VECTOR-ENTRY)%4==0,'aligned vector')
    return elf

@contextlib.contextmanager
def instance(name, elf):
    with tempfile.TemporaryDirectory(prefix='quest3-a11a-') as td0:
        td=Path(td0)
        qp=td/'qmp'
        tp=td/'qtest'
        trace=OUT/(name+'.trace')
        args=[str(QEMU),'-machine','virt','-cpu',CPU,'-smp','1','-m','64M',
              '-nodefaults','-display','none','-monitor','none','-serial','none',
              '-S','-qmp',f'unix:{qp},server=on,wait=off',
              '-qtest',f'unix:{tp},server=on,wait=off',
              '-d','in_asm,int','-D',str(trace),'-kernel',str(elf)]
        (OUT/(name+'.args.json')).write_text(json.dumps(args,indent=2))
        with (OUT/(name+'.stderr')).open('w') as stderr, \
             (OUT/(name+'.qmp.jsonl')).open('w') as logfile:
            proc=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=stderr)
            def record(x):
                logfile.write(json.dumps(x,sort_keys=True)+'\n');logfile.flush()
            try:
                for _ in range(250):
                    if qp.exists() and tp.exists(): break
                    need(proc.poll() is None,'early QEMU exit '+name)
                    time.sleep(.025)
                need(qp.exists() and tp.exists(),'missing QMP/QTest')
                with socket.socket(socket.AF_UNIX) as q, socket.socket(socket.AF_UNIX) as t:
                    q.settimeout(8);t.settimeout(8)
                    q.connect(str(qp));t.connect(str(tp))
                    qfile=q.makefile('rb');tfile=t.makefile('rb')
                    need('QMP' in json.loads(qfile.readline()),'QMP greeting')
                    index=0
                    def cmd(op, kw=None):
                        nonlocal index
                        index+=1
                        request={'execute':op,'id':index}
                        if kw is not None: request['arguments']=kw
                        q.sendall((json.dumps(request)+'\n').encode())
                        while True:
                            chunk=qfile.readline()
                            need(chunk,'QMP EOF')
                            response=json.loads(chunk)
                            if 'event' in response:
                                record({'event':response})
                                continue
                            record({'tx':request,'rx':response})
                            need(response.get('id')==index and 'return' in response
                                 and 'error' not in response,'QMP '+str(response))
                            return response['return']
                    def paused():
                        need(not cmd('query-status')['running'],'QEMU not paused')
                    def qtest(raw):
                        paused()
                        t.sendall((raw+'\n').encode())
                        response=tfile.readline().decode().strip()
                        record({'qtest':raw,'rx':response})
                        need(response=='OK','QTest '+response)
                    def snap(kind):
                        paused()
                        file=OUT/(name+'.'+kind+'.bin')
                        cmd('pmemsave',{'val':MAILBOX,'size':8,'filename':str(file)})
                        payload=file.read_bytes()
                        need(len(payload)==8,'memory snapshot size')
                        return struct.unpack('<II',payload)
                    def tick(period=0.075):
                        cmd('cont')
                        time.sleep(period)
                        cmd('stop')
                        paused()
                    cmd('qmp_capabilities');paused()
                    cpus=cmd('query-cpus-fast')
                    need(len(cpus)==1 and cpus[0].get('cpu-index')==0,'CPU identity')
                    cpu_path=cpus[0]['qom-path']
                    yield qtest,snap,tick,cpu_path
                    cmd('quit')
                proc.wait(timeout=5)
                need(proc.returncode==0,'QEMU exit status '+str(proc.returncode))
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

def main():
    need(CPU in ('v68','v69','v73'),'unexpected CPU')
    need(QEMU.is_file(),'pinned built QEMU executable absent')
    (OUT/('qemu-sha-'+CPU+'.txt')).write_text(sha(QEMU)+'\n')
    cases = [
        ('enabled-assert', 0x10,0x40000,'assert',True),
        ('gie-disabled-assert',0,0x40000,'assert',False),
        ('ie-disabled-assert',0x10,0,'assert',False),
        ('enabled-deassert-only',0x10,0x40000,'lower',False),
        ('enabled-no-injection',0x10,0x40000,'none',False),
    ]
    rows=[]
    for short,gie,ie,action,should_fire in cases:
        name=CPU+'-'+short
        elf=compile_guest(name,gie,ie)
        with instance(name,elf) as (qt,snap,tick,path):
            qt('write 0x200000 8 0x0000000000000000')
            need(snap('preboot') == (0,0),'initial memory')
            ready=False
            for _ in range(12):
                tick()
                before=snap('ready')
                if before[0]==READY:
                    ready=True
                    break
            need(ready and before[1]==0,'guest readiness without unsolicited handler')
            if action != 'none':
                qt(f'set_irq_in {path} unnamed-gpio-in {IRQ} {int(action=="assert")}')
            for _ in range(12 if should_fire else 3):
                tick()
                after=snap('post'+str(_))
                if should_fire and after[1]==FIRED:
                    break
            need(after[0]==READY,'readiness marker corrupted')
            need((after[1]==FIRED)==should_fire,
                 'unexpected vectored marker: '+str((name,after)))
        trace=(OUT/(name+'.trace')).read_text(errors='replace')
        assert_hook='hexagon_cpu_set_irq: irq 2, level 1'
        seen_hook=assert_hook in trace
        seen_handled='int 2 handled_' in trace
        seen_pc=bool(re.search(r'\b0x0*610148\b',trace,re.IGNORECASE))
        if action=='assert':
            need(seen_hook,'missing actual CPU assert trace')
        else:
            need(not seen_hook,'unsolicited CPU assert trace')
        need(seen_handled==should_fire,'actual IRQ accept trace mismatch')
        if should_fire:
            need(seen_pc,'actual vector PC trace missing')
        row={'case':short,'cpu':CPU,'action':action,'gie':gie,'ie':ie,
             'irq':IRQ,'evb':EVB,'vector_pc':VECTOR,
             'qom_path':path,'compiled_guest_sha256':sha(elf),
             'guest_ready':True,'handler_marker':after[1]==FIRED,
             'cpu_gpio_assert_trace':seen_hook,'irq_handled_trace':seen_handled,
             'vector_pc_trace':seen_pc,'accepted':should_fire}
        rows.append(row)
        (OUT/('results-'+CPU+'.json')).write_text(json.dumps(rows,indent=2,sort_keys=True)+'\n')
    need(len(rows)==5 and sum(r['accepted'] for r in rows)==1,
         'positive/negative cohort')
    print(json.dumps({'cpu':CPU,'cases':len(rows),'handler_positive':1,
                      'negative_controls':4,'vector_pc':hex(VECTOR),
                      'source':'qemu/qemu@4fc49f46dc95d4a27de2509e7fceb2931e91faeb',
                      'scope':'synthetic QEMU direct CPU IRQ2 only; no L2VIC, board, physical, DMA, FastRPC'},
                     sort_keys=True))

if __name__=='__main__':
    main()
