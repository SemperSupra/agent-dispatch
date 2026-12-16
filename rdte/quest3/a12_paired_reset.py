#!/usr/bin/env python3
"""Public synthetic two-guest mailbox experiment, derived from AD #1475 and #1549.

The ARM and Hexagon QEMUs share a file. The DSP deliberately republishes
an incomplete transaction after restart. Only the generation differentiates
the response identity because the sequence is reused. No hardware claim.
"""
import contextlib,hashlib,json,pathlib,socket,struct,subprocess,sys,tempfile,time
O=pathlib.Path('out').resolve()
ARM=pathlib.Path('qemu/build/qemu-system-aarch64').resolve()
DSP=pathlib.Path('qemu/build/qemu-system-hexagon').resolve()
OFFSET=0x200000
SIZE=64*1024*1024
N=80
def need(c,m):
    if not c: raise RuntimeError(m)
def words(b): return list(struct.unpack('<'+'I'*(len(b)//4),b))
def pack(w): return struct.pack('<'+'I'*len(w),*w)
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def compile_guest(name,side,code):
    base=0x40410000 if side=='arm' else 0x610000
    s=O/(name+'.s');obj=O/(name+'.o');elf=O/(name+'.elf');ld=O/(name+'.ld')
    s.write_text('.text\n.global _start\n_start:\n'+code+'\n')
    ld.write_text(f'ENTRY(_start)\nPHDRS {{ text PT_LOAD FLAGS(5); }}\nSECTIONS {{ . = {base:#x}; .text : {{ *(.text*) *(.rodata*) }} :text /DISCARD/ : {{ *(.comment) *(.note*) }} }}\n')
    cc=['clang-18','--target=aarch64-linux-gnu'] if side=='arm' else ['clang-18','--target=hexagon','-mcpu=hexagonv68']
    subprocess.run(cc+['-c',str(s),'-o',str(obj)],check=True)
    subprocess.run(['ld.lld-18','-static','-T',str(ld),'-o',str(elf),str(obj)],check=True)
    for tool,opts,suffix in [('llvm-readelf-18',['-l','-h'],'.headers'),('llvm-objdump-18',['-d'],'.disasm')]:
        with (O/(name+suffix)).open('w') as f: subprocess.run([tool,*opts,str(elf)],stdout=f,check=True)
    raw=elf.read_bytes()
    need(raw[:4]==b'\x7fELF' and raw[5]==1,'ELF magic/endian')
    if side=='arm':
        need(raw[4]==2,'ELF64')
        entry,phoff=struct.unpack_from('<QQ',raw,24)
        ents,count=struct.unpack_from('<HH',raw,54)
        ph=[struct.unpack_from('<IIQQQQQQ',raw,phoff+i*ents) for i in range(count)]
        loads=[(x[4],x[6],x[1]) for x in ph if x[0]==1]
    else:
        need(raw[4]==1,'ELF32')
        entry,phoff=struct.unpack_from('<II',raw,24)
        ents,count=struct.unpack_from('<HH',raw,42)
        ph=[struct.unpack_from('<IIIIIIII',raw,phoff+i*ents) for i in range(count)]
        loads=[(x[3],x[5],x[6]) for x in ph if x[0]==1]
    need(struct.unpack_from('<HHI',raw,16)==(2,183 if side=='arm' else 164,1),'ELF type/machine')
    need(len(loads)==1 and loads[0][0]==base and 0<loads[0][1]<0x10000 and loads[0][2]==5 and entry==base,'ELF explicit layout')
    relative=base-(0x40000000 if side=='arm' else 0)
    need(relative>=0x100000 and relative+loads[0][1]<SIZE and not(relative<OFFSET+N and relative+loads[0][1]>OFFSET),'ELF/mailbox bounds')
    (O/(name+'.identity.json')).write_text(json.dumps({'entry':entry,'loads':loads,'offset':relative,'sha256':digest(elf)}))
    return elf

@contextlib.contextmanager
def vm(td,label,side,cpu,backing,elf):
    exe,base=(ARM,0x40000000) if side=='arm' else (DSP,0)
    qp=td/(side+'.qmp');tp=td/(side+'.qt')
    trace=O/(label+'.trace')
    args=[str(exe),'-machine','virt,memory-backend=ram','-cpu',cpu,'-smp','1','-m','64M','-nodefaults','-nic','none','-display','none','-monitor','none','-serial','none','-S','-qmp',f'unix:{qp},server=on,wait=off','-qtest',f'unix:{tp},server=on,wait=off','-d','in_asm','-D',str(trace)]
    args+=['-object',f'memory-backend-file,id=ram,size=64M,mem-path={backing},share=on']
    if side=='arm': args+=['-device',f'loader,file={elf},cpu-num=0']
    else: args+=['-kernel',str(elf)]
    (O/(label+'.args.json')).write_text(json.dumps(args))
    with (O/(label+'.stderr')).open('w') as err,(O/(label+'.jsonl')).open('w') as log:
        proc=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=err)
        def rec(x): log.write(json.dumps(x)+'\n');log.flush()
        try:
            for _ in range(250):
                if qp.exists() and tp.exists(): break
                need(proc.poll() is None,'startup '+label);time.sleep(.025)
            with socket.socket(socket.AF_UNIX) as q,socket.socket(socket.AF_UNIX) as t:
                q.settimeout(4);t.settimeout(4);q.connect(str(qp));t.connect(str(tp));qf=q.makefile('rb');tf=t.makefile('rb')
                greeting=json.loads(qf.readline());need('QMP' in greeting,'greeting');rec({'greeting':greeting})
                index=0;events=[]
                def cmd(name,kwargs=None):
                    nonlocal index
                    index+=1;x={'execute':name,'id':index}
                    if kwargs is not None:x['arguments']=kwargs
                    q.sendall((json.dumps(x)+'\n').encode())
                    while True:
                        raw=qf.readline();need(raw,'QMP EOF')
                        r=json.loads(raw)
                        if 'event' in r:events.append(r['event']);rec({'event':r});continue
                        rec({'tx':x,'rx':r});need(r.get('id')==index and 'return' in r and 'error' not in r,str(r));return r['return']
                def paused():need(not cmd('query-status')['running'],'unpaused '+label)
                def qt(x):
                    paused();t.sendall((x+'\n').encode());r=tf.readline().decode().strip();rec({'qtest_tx':x,'qtest_rx':r});need(r=='OK','QTest '+r)
                def snap(name):
                    paused();f=O/(label+'.'+name+'.bin')
                    cmd('pmemsave',{'val':base+OFFSET,'size':N,'filename':str(f)})
                    b=f.read_bytes();need(len(b)==N,'snapshot length');return words(b)
                cmd('qmp_capabilities');paused()
                yield cmd,qt,snap,events
                cmd('quit')
            proc.wait(timeout=5);need(proc.returncode==0,'QEMU exit');rec({'exit':proc.returncode})
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
def backing(p):
    with p.open('wb') as f:f.truncate(SIZE)
    return p
def run_one(v,seconds=.06):
    v[0]('cont');time.sleep(seconds);v[0]('stop')

# Byte offsets: 0 request(epoch, seq, a, b), 16 DSP boots, 20 staged
# (epoch, seq, sum), 32 reply(epoch, seq, sum), 44 AP(epoch, refusals,
# accepted epoch, result, fault, late epoch, late sum), 72 two guards.
AP_CODE = """
    ldr x20, =0x40200000
    mov w10, #1
    str w10, [x20, #44]
    mov w11, #7
    str w11, [x20, #4]
    mov w0, #9
    mov w1, #23
    stp w0, w1, [x20, #8]
    dmb sy
    str w10, [x20]
boot_wait:
    ldr w2, [x20, #16]
    cmp w2, #2
    b.lo boot_wait
    b.ne fault
    add w10, w10, #1
    str w10, [x20, #44]
late_wait:
    ldr w3, [x20, #32]
    cbz w3, late_wait
    dmb sy
    ldp w4, w5, [x20, #36]
    cmp w4, w11
    b.ne fault
    cmp w3, w10
    b.hs fault
    str w3, [x20, #64]
    str w5, [x20, #68]
    mov w6, #1
    str w6, [x20, #48]
    mov w0, #100
    mov w1, #21
    stp w0, w1, [x20, #8]
    dmb sy
    str w10, [x20]
fresh_wait:
    ldr w3, [x20, #32]
    cmp w3, w10
    b.lo fresh_wait
    b.ne fault
    dmb sy
    ldp w4, w5, [x20, #36]
    cmp w4, w11
    b.ne fault
    add w6, w0, w1
    cmp w5, w6
    b.ne fault
    str w5, [x20, #56]
    dmb sy
    str w3, [x20, #52]
done:
    b done
fault:
    mov w7, #1
    str w7, [x20, #60]
    b done
"""
DSP_CODE = """
    r3 = ##0x200000
    r8 = memw(r3+#16)
    r8 = add(r8,#1)
    memw(r3+#16) = r8
    p0 = cmp.eq(r8,#2)
    if (p0) jump restart
first:
    r4 = memw(r3+#0)
    p0 = cmp.eq(r4,#1)
    if (!p0) jump first
    r5 = memw(r3+#4)
    r1 = memw(r3+#8)
    r2 = memw(r3+#12)
    r0 = add(r1,r2)
    memw(r3+#28) = r0
    memw(r3+#24) = r5
    memw(r3+#20) = r4
held:
    jump held
restart:
    r4 = memw(r3+#20)
    r5 = memw(r3+#24)
    r0 = memw(r3+#28)
    memw(r3+#40) = r0
    memw(r3+#36) = r5
    memw(r3+#32) = r4
fresh:
    r4 = memw(r3+#0)
    p0 = cmp.eq(r4,#2)
    if (!p0) jump fresh
    r5 = memw(r3+#4)
    r1 = memw(r3+#8)
    r2 = memw(r3+#12)
    r0 = add(r1,r2)
    memw(r3+#40) = r0
    memw(r3+#36) = r5
    memw(r3+#32) = r4
finished:
    jump finished
"""

GUARDS = [0xA55A3CC3, 0x5AA5C33C]
EMPTY = [0] * 18 + GUARDS
IN_FLIGHT = [1,7,9,23, 1,1,7,32, 0,0,0, 1,0,0,0,0,0,0] + GUARDS
LATE = [1,7,9,23, 2,1,7,32, 1,7,32, 1,0,0,0,0,0,0] + GUARDS
REFUSED = [2,7,100,21, 2,1,7,32, 1,7,32, 2,1,0,0,0,1,32] + GUARDS
ACCEPTED = [2,7,100,21, 2,1,7,32, 2,7,121, 2,1,2,121,0,1,32] + GUARDS
EXPECTED = {
    "initial":EMPTY, "staged":IN_FLIGHT, "no-reset":IN_FLIGHT,
    "reset-paused":IN_FLIGHT, "late":LATE, "refused":REFUSED,
    "accepted":ACCEPTED, "repeat":ACCEPTED,
}

def validate(stage, arm, dsp, host):
    need(arm == dsp == host == EXPECTED[stage],
         f"snapshot {stage} differs: {arm}, {dsp}, {host}")

def controls():
    count = 0
    for stage, expected in EXPECTED.items():
        validate(stage, expected,expected,expected)
        for i in range(len(expected)):
            bad = expected.copy()
            bad[i] ^= 1
            for triple in [(bad,bad,bad), (bad,expected,expected),
                           (expected,bad,expected), (expected,expected,bad)]:
                try:
                    validate(stage, *triple)
                except RuntimeError:
                    count += 1
                else:
                    raise RuntimeError(f"mutation escaped at {stage}/{i}")
    print(json.dumps({"snapshot_controls": len(EXPECTED), "mutation_refusals": count}))
    return count

def exercise(cpu, arm_elf, dsp_elf):
    with tempfile.TemporaryDirectory(prefix="a12-") as tmp:
        td = pathlib.Path(tmp)
        ram = backing(td/"ram")
        observed = {}
        with vm(td,cpu+"-arm","arm","cortex-a57",ram,arm_elf) as ap, \
             vm(td,cpu+"-dsp","dsp",cpu,ram,dsp_elf) as dsp:
            def snapshot(stage):
                av = ap[2](stage)
                dv = dsp[2](stage)
                with ram.open("rb") as f:
                    f.seek(OFFSET)
                    b = f.read(N)
                (O / f"{cpu}-host.{stage}.bin").write_bytes(b)
                host = words(b)
                validate(stage, av, dv, host)
                observed[stage] = host

            def together():
                dsp[0]("cont")
                ap[0]("cont")
                time.sleep(.15)
                ap[0]("stop")
                dsp[0]("stop")

            # Sole QTest write, while both CPUs are paused, before execution.
            ap[1](f"write 0x40200000 {N} 0x"+pack(EMPTY).hex())
            snapshot("initial")
            together()
            snapshot("staged")
            together()
            snapshot("no-reset")
            dsp[0]("system_reset")
            if dsp[0]("query-status")["running"]:
                dsp[0]("stop")
            snapshot("reset-paused")
            need(dsp[3].count("RESET") == 1, "missing or repeated DSP reset")
            run_one(dsp,.15)
            snapshot("late")
            run_one(ap,.15)
            snapshot("refused")
            together()
            snapshot("accepted")
            together()
            snapshot("repeat")
        need(ap[3].count("RESET")==0 and dsp[3].count("RESET")==1, "reset ownership")
        for side, v in (("arm",ap), ("dsp",dsp)):
            need(v[3].count("SHUTDOWN")==1, side+" shutdown")
            need((O/f"{cpu}-{side}.trace").stat().st_size>0, side+" guest trace")
        return {"cpu":cpu, "snapshots":observed, "arm_events":ap[3], "dsp_events":dsp[3]}

def main():
    O.mkdir(exist_ok=True)
    count = controls()
    ae = compile_guest("arm","arm",AP_CODE)
    de = compile_guest("dsp","dsp",DSP_CODE)
    if sys.argv[1:] == ["--controls"]:
        return
    need(len(sys.argv)==1,"unknown option")
    for cpu in ("v68","v73"):
        result = exercise(cpu,ae,de)
        result["scope"] = "synthetic QEMU shared file and guest generation fence"
        result["negative_snapshot_controls"] = count
        result["sha256"] = {p.name:digest(p) for p in (ARM,DSP,ae,de)}
        (O/f"{cpu}-receipt.json").write_text(json.dumps(result, indent=2)+"\n")
        print(json.dumps({"cpu":cpu,"views":3,"phases":len(EXPECTED),
                          "refused_epoch":1,"accepted_epoch":2,"sum":121}))

if __name__ == "__main__":
    main()
