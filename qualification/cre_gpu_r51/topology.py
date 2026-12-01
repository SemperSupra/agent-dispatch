#!/usr/bin/env python3
"""Read only actual matched FDT and paused native QEMU topology."""
import collections,hashlib,json,os,pathlib,re,socket,struct,subprocess,sys,time
root=pathlib.Path(os.environ["GITHUB_WORKSPACE"])
t=pathlib.Path(os.environ["RUNNER_TEMP"])/"r51";e=t/"evidence"
sys.path.insert(0,str(root/"qualification/cre_gpu_r07/bpmp_boot"))
from qmp_probe import qmp_command
b=(root/"original/payload/board.dtb").read_bytes()
digest=hashlib.sha256(b).hexdigest()
assert digest=="15824aaf873c1fa7c5bf76bad0b18c277af79a2b7377344af4d179863b35adcd"
hdr=struct.unpack_from(">10I",b)
assert hdr[0]==0xd00dfeed and hdr[1]==len(b)
off,strings=hdr[2],hdr[3];end=off+hdr[9];send=strings+hdr[8]
assert 40<=off<end<=len(b) and 40<=strings<send<=len(b)
stack=[];nodes={};terminated=False
def cstr(pos,limit):
    z=b.find(b"\0",pos,limit)
    assert z>=pos
    return b[pos:z].decode(),z+1
while off+4<=end:
    tag=struct.unpack_from(">I",b,off)[0];off+=4
    if tag==1:
        n,off=cstr(off,end);off=(off+3)&~3;stack.append(n)
        key="/".join(stack) or "/";assert key not in nodes;nodes[key]={}
    elif tag==2:assert stack;stack.pop()
    elif tag==3:
        assert stack and off+8<=end
        size,name=struct.unpack_from(">II",b,off);off+=8
        assert off+size<=end and name<hdr[8]
        n,_=cstr(strings+name,send)
        nodes["/".join(stack) or "/"][n]=b[off:off+size];off=(off+size+3)&~3
    elif tag==4:continue
    elif tag==9:
        assert not stack;terminated=True;break
    else:raise ValueError("invalid FDT token")
assert terminated and len(nodes)<10000
def st(v):return v.rstrip(b"\0").decode(errors="replace").split("\0") if v else []
def words(v):
    assert len(v)%4==0
    return list(struct.unpack(">"+str(len(v)//4)+"I",v))
def enabled(path):
    while path:
        status=st(nodes.get(path,{}).get("status",b"okay\0"))
        if status[0] not in ("okay","ok"):return False
        path=path.rsplit("/",1)[0]
    return True
bases={0x7000c000:1,0x7000c400:2,0x7000c500:3,0x7000c700:4,0x7000d000:5,0x7000d100:6}
board=(t/"board.c").read_text()
model=[]
for m in re.finditer(r'i2c_slave_create_simple\(tegra_i2c_get_bus\(tegra_idc([1-6])_dev\),\s*"([^"]+)",\s*(0x[0-9a-fA-F]+)\)',board):
    model.append({"controller":int(m[1]),"address":int(m[3],16),"model":m[2]})
for m in re.finditer(r'tegra_init_pmic\(tegra_i2c_get_bus\(tegra_idc([1-6])_dev\),\s*(0x[0-9a-fA-F]+),\s*pmic_version\)',board):
    model.append({"controller":int(m[1]),"address":int(m[2],16),"model":"max77xpmic"})
assert len(model)>=10 and len({(x["controller"],x["address"]) for x in model})==len(model)
lookup={(x["controller"],x["address"]):x["model"] for x in model}
controllers=[];clients=[]
for path,props in nodes.items():
    comp=st(props.get("compatible",b""));reg=words(props.get("reg",b""))
    if not any(re.match(r"nvidia,tegra\d+-i2c$",c) for c in comp) or not reg:continue
    base=(reg[0]<<32)|reg[1] if len(reg)>=4 else reg[0]
    if base not in bases:continue
    index=bases[base]
    controllers.append({"node":path,"controller":index,"address":hex(base),"enabled":enabled(path),"compatible":comp})
    for n,p in nodes.items():
        if n.rsplit("/",1)[0]!=path:continue
        r=words(p.get("reg",b""))
        if len(r)!=1 or not 0<=r[0]<128:continue
        compat=st(p.get("compatible",b""))
        if not compat:continue
        clients.append({"controller":index,"node":n,"address":r[0],"compatible":compat,"enabled":enabled(n),"source_declared_model_at_same_bus_address":lookup.get((index,r[0]))})
assert len(controllers)==6 and clients
sock=t/"native.sock"
cmd=[str(root/"replay/tegra-qemu-system-aarch64"),"-M","tegrax1","-m","2048","-S","-audio","driver=none","-nodefaults","-display","none","-serial","none","-monitor","none","-qmp",f"unix:{sock},server=on,wait=off"]
with (e/"native-stderr.txt").open("wb") as err:
    child=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=err,start_new_session=True)
    try:
        until=time.monotonic()+12
        while not sock.exists() and child.poll() is None and time.monotonic()<until:time.sleep(.06)
        assert sock.exists()
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(8);conn.connect(str(sock));stream=conn.makefile("rwb",buffering=0)
            assert "QMP" in json.loads(stream.readline())
            qmp_command(stream,{"execute":"qmp_capabilities"})
            assert qmp_command(stream,{"execute":"query-status"})["running"] is False
            tree=qmp_command(stream,{"execute":"human-monitor-command","arguments":{"command-line":"info qtree"}})
            assert isinstance(tree,str) and 0<len(tree)<2*1024*1024
            stream.close()
    finally:
        if child.poll() is None:child.terminate()
        try:child.wait(timeout=4)
        except subprocess.TimeoutExpired:child.kill();child.wait(timeout=4)
(e/"native-qtree.txt").write_text(tree)
qtree_models=collections.Counter()
for l in tree.splitlines():
    m=re.match(r"\s*dev:\s*([^,\s]+)",l)
    if m:qtree_models[m[1]]+=1
# Actual provider model instances, not bus-address attribution from qtree.
native_counts={k:qtree_models[k] for k in sorted({x["model"] for x in model}|{"tegra-i2c"})}
assert native_counts["tegra-i2c"]>=6 and sum(native_counts.values())>=16
for k,n in collections.Counter(x["model"] for x in model).items():assert native_counts[k]>=n,(k,n,native_counts[k])
r={"schema":"cre.gpu.r51.native-i2c-client-crosswalk/1","original_board_dtb_sha256":digest,"controllers":controllers,"original_direct_clients":clients,"source_declared_model_clients":model,"native_model_instance_counts":native_counts,"enabled_original_clients_without_source_bus_address_match":[x for x in clients if x["enabled"] and not x["source_declared_model_at_same_bus_address"]],"same_address_not_device_semantic_qualification":True,"native_qtree_bus_address_attribution":False,"nested_mux_clients_enumerated":False,"guest_executed":False,"mmio_access":False,"driver_initialized":False}
(e/"receipt.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print("NATIVE_I2C_CLIENT_CROSSWALK",json.dumps(r,sort_keys=True))
