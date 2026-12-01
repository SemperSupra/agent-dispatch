import json,os,pathlib,re,socket,subprocess,time
e=pathlib.Path("evidence");rows={}
for variant in ("full","no_trigger","no_gic","masked","no_car","default_off","no_mc_enable","no_mc_mask","no_fifo","unsupported"):
    sock=pathlib.Path("qmp.sock").resolve();sock.unlink(missing_ok=True)
    a="full.bin" if variant in ("no_car","default_off") else variant+".bin"
    b="no-car.bin" if variant=="no_car" else "bpmp.bin"
    argv=["./qemu","-M","tegrax1","-m","1024","-audio","driver=none","-nodefaults","-display","none","-serial","none","-monitor","none","-S","-device","loader,file="+a+",addr=0x80010000,force-raw=on","-bootloader",b,"-qmp","unix:"+str(sock)+",server=on,wait=off"]
    if variant!="default_off":argv += ["-global","driver=tegra.gpu,property=cre-r70-empty-runlist,value=on"]
    r={"argv":argv,"samples":[],"qmp":[],"pass":False}
    with (e/(variant+"-stderr.txt")).open("wb") as err:
        p=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=err,start_new_session=True)
        try:
            for _ in range(250):
                if sock.exists():break
                if p.poll() is not None:raise RuntimeError("startup exit "+str(p.returncode))
                time.sleep(.02)
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(8);s.connect(str(sock));f=s.makefile("rwb")
                def recv():
                    raw=f.readline()
                    if not raw:raise EOFError("QMP closed")
                    z=json.loads(raw);r["qmp"].append({"recv":z});return z
                def cmd(op,args=None):
                    ident="q"+str(len(r["qmp"]));v={"execute":op,"id":ident}
                    if args is not None:v["arguments"]=args
                    r["qmp"].append({"send":v});f.write((json.dumps(v)+"\n").encode());f.flush()
                    while True:
                        z=recv()
                        if z.get("id")==ident:
                            assert "return" in z,z
                            return z["return"]
                        assert "event" in z,z
                assert "QMP" in recv()
                cmd("qmp_capabilities")
                assert cmd("query-status")["running"] is False
                queue=["/machine"];seen=set();found=[]
                while queue and len(seen)<1500:
                    path=queue.pop(0)
                    if path in seen:continue
                    seen.add(path)
                    for prop in cmd("qom-list",{"path":path}):
                        typ=prop["type"]
                        if typ.startswith("child<") and typ.endswith(">"):
                            child=path.rstrip("/")+"/"+prop["name"]
                            if typ=="child<tegra.gpu>":found.append(child)
                            queue.append(child)
                    if found:break
                assert len(found)==1,found
                r["property"]=cmd("qom-get",{"path":found[0],"property":"cre-r70-empty-runlist"})
                assert r["property"] is (variant!="default_off"),r
                cmd("cont")
                for delay in (.15,.2,.3,.7,1.0,1.0):
                    time.sleep(delay)
                    raw=cmd("human-monitor-command",{"command-line":"xp /34wx 0x8000a300"})
                    w=[]
                    for line in raw.splitlines():
                        if ":" in line:w.extend(int(v,16) for v in re.findall(r"0x([0-9a-fA-F]{1,8})\b",line.split(":",1)[1]))
                    assert len(w)==34,raw
                    r["samples"].append({"raw":raw,"words":w})
                cmd("stop")
                assert cmd("query-status")["running"] is False
                cmd("quit")
            r["exit"]=p.wait(timeout=5)
            w=r["samples"][-1]["words"]
            r.update(entered=w[0]==0x47505549,el3=w[1],el1=w[2],boot0=w[3],status_before=w[4],status_triggered=w[5],pending_before=w[6],armed=w[7]==0x41524d44,irq_count=w[8],iar=w[9],partial_clear=w[10],final_clear=w[11],enabled_bank=w[12],group_bank=w[13],status_after=w[14],pending_after=w[15],active_after=w[16],completed=w[17]==0x444f4e45,elr=w[18]|(w[19]<<32),spsr=w[20]|(w[21]<<32),exception=w[26],mc_before=w[27],fifo_before=w[28],engine_before=w[29],fifo_after_runlist_ack=w[30],mc_after_runlist_ack=w[31],fifo_after_fifo_ack=w[32],mc_after_fifo_ack=w[33])
            if variant=="no_car":ok=not r["entered"] and not r["completed"]
            else:
                ok=r["entered"] and r["el3"]==12 and r["el1"]==4 and r["boot0"]==0x12b000a1 and r["armed"] and not r["exception"] and r["status_before"]==0
                ok=ok and r["status_triggered"]==(0 if variant in ("no_trigger","default_off","unsupported") else 1)
                ok=ok and r["engine_before"]==(0x100000 if variant=="unsupported" else 0)
                ok=ok and bool(r["group_bank"]&0x20000000)
                ok=ok and bool(r["enabled_bank"]&0x20000000)==(variant!="no_gic")
                if variant=="full":
                    ok=ok and r["completed"] and r["irq_count"]==1 and r["iar"]==189 and r["partial_clear"]==1 and r["final_clear"]==0 and r["status_after"]==0 and not (r["pending_after"]&0x20000000) and not (r["active_after"]&0x20000000) and 0x80010000<=r["elr"]<0x80011000 and not (r["spsr"]&0x80)
                    ok=ok and bool(r["pending_before"]&0x20000000) and r["mc_before"]==0x100 and r["fifo_before"]==0x40000000 and r["fifo_after_runlist_ack"]==0x40000000 and r["mc_after_runlist_ack"]==0x100 and r["fifo_after_fifo_ack"]==0 and r["mc_after_fifo_ack"]==0
                else:
                    ok=ok and not r["completed"] and r["irq_count"]==0
                    if variant in ("no_trigger","default_off","unsupported"):
                        ok=ok and r["mc_before"]==0 and r["fifo_before"]==0
                    if variant=="no_fifo":
                        ok=ok and r["fifo_before"]==0x40000000 and r["mc_before"]==0
                    if variant in ("no_mc_enable","no_mc_mask"):
                        ok=ok and r["fifo_before"]==0x40000000 and r["mc_before"]==0x100
            r["pass"]=bool(ok and r["exit"]==0)
        except Exception as x:r["error"]=repr(x)
        finally:
            if p.poll() is None:p.terminate()
            try:p.wait(timeout=4)
            except subprocess.TimeoutExpired:p.kill();p.wait()
            sock.unlink(missing_ok=True)
    rows[variant]=r
    print("R71",variant,json.dumps({k:v for k,v in r.items() if k not in ("argv","samples","qmp")},sort_keys=True),flush=True)
receipt={"schema":"cre.gpu.r71.native-empty-runlist-stall-vector/1","candidate_binary_sha256":"5b6759a3de1ab5b3d157996a4c368de6674ab8890852c42ca12786696dd257ac","profiles":rows,"actual_cpu_irq":rows["full"]["pass"],"stock_firmware":False,"linux_driver":False,"physical_equivalence":False}
(e/"r71-receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
raise SystemExit(0 if all(r["pass"] for r in rows.values()) else 1)
