#!/usr/bin/env python3
"""Synthetic three-node federation. Real network namespaces and processes; not vendor protocol."""
import hashlib, json, os, pathlib, select, socket, subprocess, sys, tempfile, time
SCRIPT=str(pathlib.Path(__file__).resolve())
PORT=29317
MASTER="192.0.2.1"
MEMBERS=("192.0.2.2","192.0.2.3")

def run(*args,**kw):
    return subprocess.run(args,check=True,text=True,capture_output=True,timeout=10,**kw).stdout.strip()

def member(ip, statefile):
    p=pathlib.Path(statefile)
    state=json.loads(p.read_text()) if p.exists() else {"revision":0,"value":""}
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind((ip,PORT))
        print("READY",flush=True)
        while True:
            data,addr=s.recvfrom(1024)
            if addr[0]!=MASTER: continue
            try:
                msg=json.loads(data)
                if msg.get("op")=="read" and set(msg)=={"op"}: status="READ"
                elif set(msg)=={"op","revision","value"} and msg["op"]=="set" and type(msg["revision"]) is int and 0<msg["revision"]<100 and isinstance(msg["value"],str) and len(msg["value"])<=32:
                    rev,val=msg["revision"],msg["value"]
                    if rev<state["revision"]: status="STALE"
                    elif rev==state["revision"]: status="DUPLICATE" if val==state["value"] else "CONFLICT"
                    else:
                        state={"revision":rev,"value":val}
                        tmp=p.with_suffix(".tmp")
                        with tmp.open("w") as f:
                            json.dump(state,f,sort_keys=True); f.flush(); os.fsync(f.fileno())
                        os.replace(tmp,p)
                        status="APPLIED"
                else: status="REFUSED"
            except (ValueError,TypeError,AttributeError): status="REFUSED"
            s.sendto(json.dumps({"status":status,**state},sort_keys=True).encode(),addr)

def sender(ip,msg):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind((MASTER,0)); s.settimeout(1.0)
        s.sendto(msg.encode(),(ip,PORT))
        try:
            raw,addr=s.recvfrom(1024)
            if addr!=(ip,PORT): raise RuntimeError("unexpected source")
            print(raw.decode())
        except (socket.timeout,OSError):
            print('{"status":"TIMEOUT"}')

def experiment(root, repetition):
    suffix=str(repetition)
    nss=["fdm"+suffix,"fda"+suffix,"fdb"+suffix]
    br="fdbri"+suffix
    procs={}
    checks=[]
    def record(name,expected,actual):
        checks.append({"control":name,"expected":expected,"actual":actual,"pass":expected==actual})
    def start(index):
        ip=MEMBERS[index-1]
        p=subprocess.Popen(["ip","netns","exec",nss[index],sys.executable,SCRIPT,"member",ip,str(root/("state-"+str(index)+".json"))],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        procs[index]=p
        if not select.select([p.stdout],[],[],5)[0] or p.stdout.readline().strip()!="READY":
            raise RuntimeError("member readiness")
    def stop(index):
        p=procs.pop(index)
        p.terminate()
        try: p.communicate(timeout=3)
        except subprocess.TimeoutExpired: p.kill();p.communicate(timeout=3)
    def ask(index, revision=None,value=None):
        msg={"op":"read"} if revision is None else {"op":"set","revision":revision,"value":value}
        return json.loads(run("ip","netns","exec",nss[0],sys.executable,SCRIPT,"send",MEMBERS[index-1],json.dumps(msg)))
    def expect(name,index,expected,revision=None,value=None):
        record(name,expected,ask(index,revision,value))
    def response(status,rev,val): return {"status":status,"revision":rev,"value":val}
    try:
        run("ip","link","add",br,"type","bridge")
        run("ip","link","set",br,"up")
        for i,ns in enumerate(nss):
            a="fdh"+suffix+str(i); b="fdg"+suffix+str(i)
            run("ip","netns","add",ns)
            run("ip","link","add",a,"type","veth","peer","name",b)
            run("ip","link","set",a,"master",br)
            run("ip","link","set",a,"up")
            run("ip","link","set",b,"netns",ns)
            run("ip","-n",ns,"link","set",b,"name","eth0")
            run("ip","-n",ns,"addr","add","192.0.2."+str(i+1)+"/24","dev","eth0")
            run("ip","-n",ns,"link","set","eth0","up")
            run("ip","-n",ns,"link","set","lo","up")
            record("no-default-route-"+str(i),"",run("ip","-n",ns,"route","show","default"))
        # No external uplink or gateway on the bridge.
        record("bridge-member-count",3,len(run("ip","-o","link","show","master",br).splitlines()))
        start(1);start(2)
        record("independent-member-processes",True,procs[1].pid!=procs[2].pid)
        expect("initial-a",1,response("READ",0,""))
        expect("initial-b",2,response("READ",0,""))
        expect("apply-a",1,response("APPLIED",1,"alpha"),1,"alpha")
        expect("apply-b",2,response("APPLIED",1,"alpha"),1,"alpha")
        expect("duplicate",1,response("DUPLICATE",1,"alpha"),1,"alpha")
        expect("conflict",1,response("CONFLICT",1,"alpha"),1,"other")
        expect("newer",1,response("APPLIED",3,"gamma"),3,"gamma")
        expect("reordered",1,response("STALE",3,"gamma"),2,"beta")
        expect("independent-state-b",2,response("READ",1,"alpha"))
        stop(1);start(1)
        expect("restart-persistence",1,response("READ",3,"gamma"))
        expect("restart-replay",1,response("DUPLICATE",3,"gamma"),3,"gamma")
        run("ip","-n",nss[2],"link","set","eth0","down")
        expect("partition-timeout",2,{"status":"TIMEOUT"},3,"gamma")
        expect("unpartitioned-peer",1,response("READ",3,"gamma"))
        run("ip","-n",nss[2],"link","set","eth0","up")
        time.sleep(0.25)
        expect("partition-no-state-change",2,response("READ",1,"alpha"))
        expect("explicit-replay-convergence",2,response("APPLIED",3,"gamma"),3,"gamma")
        expect("converged-a",1,response("READ",3,"gamma"))
        expect("converged-b",2,response("READ",3,"gamma"))
    finally:
        for i in list(procs): stop(i)
        for ns in nss: subprocess.run(["ip","netns","del",ns],capture_output=True,timeout=10)
        subprocess.run(["ip","link","del",br],capture_output=True,timeout=10)
    return checks

def main():
    rows=[]; error=None
    try:
        for i in range(2):
            with tempfile.TemporaryDirectory(prefix="federation-") as p:
                rows.append(experiment(pathlib.Path(p),i))
    except Exception as e:
        error=type(e).__name__
        print("EXPERIMENT_BLOCKED",error)
    stable=len(rows)==2 and rows[0]==rows[1]
    result=dict(schema="public.synthetic-federation/v1",repetitions=rows,repeatable=stable,
        executedChecks=sum(len(r) for r in rows),passedChecks=sum(c["pass"] for r in rows for c in r),
        error=error,scope="LINUX_NETWORK_NAMESPACES_SYNTHETIC_UDP_PROTOCOL",
        nativeFirmware=False,actualCREInstances=False,physicalInteroperability=False)
    result["qualification"]="PASS" if stable and result["executedChecks"]==44 and result["passedChecks"]==44 else "NOT_QUALIFIED"
    pathlib.Path(sys.argv[1]).write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("SYNTHETIC_FEDERATION",result["qualification"],result["passedChecks"],result["executedChecks"],"repeatable",stable)
    return 0 if result["qualification"]=="PASS" else 2

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="member": member(*sys.argv[2:])
    elif len(sys.argv)>1 and sys.argv[1]=="send": sender(*sys.argv[2:])
    else: raise SystemExit(main())
