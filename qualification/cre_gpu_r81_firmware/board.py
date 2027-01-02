#!/usr/bin/env python3
"""Read-only reversing benchmark on retained open-source firmware binaries.
BL target candidates are heuristic, not general function-boundary recovery.
"""
import hashlib
import io
import json
import pathlib
import struct
import subprocess
import sys
import zipfile

PINS=[
 ("nano-uboot",2856163,"e9469c967408c41305b15e99a426bb80cb2e2bf897a387d97a28048105208b62",
  "nano/u-boot.bin","nano/u-boot.elf","ffee852b39ab6b6b17490f07fba73480f99aca5a775aca036cab95042b751ca1","f265fb8db3a70d9e601b9ad9e02dce1519417f5944288f19c6166026b9e61f44"),
 ("tfa-v27",301829,"9e5a08c61b4d4349ba6b8808bad58a98d5cfca4e211ddb3cf3875e2d71f22703",
  "payload/bl31.bin","payload/bl31.elf","f33518076d631a8170640a6c0d746ffb01ea5405977cccd83d19eadfcab1adbe","2ac5cb3eadde0688c1f60ed08631208c0f3a0782d2e41583f5a12a52c7ce8b86"),
 ("tfa-v28",294505,"910abada6d37d567a314ff53a08a961947e65cad7d8ed58bf877be95c9318b8e",
  "payload/bl31.bin","payload/bl31.elf","8f1feefefddb8e1f88de83543141e2c5bba836d84a545afbf1046ed56bd262e3","14a6c80469175f76c4ed4ec4bd01cedde316014cbabfab2d5c78b5d4bceac624"),
]
def need(ok,message):
    if not ok: raise ValueError(message)
def sha(x): return hashlib.sha256(x).hexdigest()
def bounded(x,o,n):
    need(0<=o<=len(x) and 0<=n<=len(x)-o,"ELF extent")
    return x[o:o+n]
def name(strings,off):
    need(0<=off<len(strings),"name extent")
    end=strings.find(b"\0",off);need(end>=off,"name termination")
    return strings[off:end].decode("utf-8")
def inspect(raw,elf):
    need(len(elf)>=64,"header")
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",elf)
    ident,kind,machine,ver,entry,po,so,flags,ehsize,pe,pn,se,sn,ss=h
    need(ident[:7]==b"\x7fELF\x02\x01\x01" and kind==2 and machine==183 and ver==1,"AArch64 executable")
    need(ehsize==64 and pe==56 and se==64 and 0<pn<128 and 0<ss<sn<256,"tables")
    bounded(elf,po,pn*pe);bounded(elf,so,sn*se)
    ps=[struct.unpack_from("<IIQQQQQQ",elf,po+pe*i) for i in range(pn)]
    loads=[p for p in ps if p[0]==1]
    need(loads and all(p[3]==p[4] and p[5]<=p[6] for p in loads),"flat raw VMA/LMA")
    base=min(p[4] for p in loads)
    sections=[struct.unpack_from("<IIQQQQIIQQ",elf,so+se*i) for i in range(sn)]
    st=bounded(elf,sections[ss][4],sections[ss][5])
    code={}
    for i,s in enumerate(sections):
        if s[2]&4 and s[5]:
            need(s[1]==1 and s[3]%4==0 and s[5]%4==0,"executable section shape")
            data=bounded(elf,s[4],s[5]);off=s[3]-base
            need(bounded(raw,off,s[5])==data,"raw/ELF executable bytes differ")
            code[i]=(name(st,s[0]),s[3],data)
    need(code and any(a<=entry<a+len(data) for _,a,data in code.values()),"entry")
    symbols=[]
    for s in sections:
        if s[1]!=2: continue
        need(s[9]==24 and s[5]%24==0 and s[6]<sn,"symbol table")
        strings=bounded(elf,sections[s[6]][4],sections[s[6]][5])
        table=bounded(elf,s[4],s[5])
        for off in range(0,len(table),24):
            no,info,other,idx,addr,size=struct.unpack_from("<IBBHQQ",table,off)
            if info&15!=2 or idx not in code or size==0: continue
            _,start,section=code[idx]
            need(addr>=start and size<=len(section)-(addr-start),"function range")
            symbols.append((name(strings,no),addr,size,sha(bounded(raw,addr-base,size))))
    need(symbols,"no function oracle")
    return base,entry,code,symbols

def bl_target(word,pc):
    if word>>26!=0b100101: return None
    imm=word&0x3ffffff
    if imm&0x2000000:imm-=0x4000000
    return pc+imm*4

def candidates(raw,base,ranges=None):
    targets=set(); total=0; in_range=0
    for i in range(0,len(raw)-3,4):
        pc=base+i
        if ranges and not any(a<=pc<b for a,b in ranges):continue
        target=bl_target(struct.unpack_from("<I",raw,i)[0],pc)
        if target is None:continue
        total+=1
        if base<=target<base+len(raw) and target%4==0:
            in_range+=1;targets.add(target)
    return total,in_range,targets

def refuse(fn):
    try:fn()
    except (ValueError,struct.error,UnicodeError):return True
    raise ValueError("negative accepted")

def main(root,files):
    root=pathlib.Path(root);root.mkdir(exist_ok=True,parents=True)
    results=[];symbols_by={}
    need(bl_target(0x94000001,0x1000)==0x1004 and bl_target(0x97ffffff,0x1000)==0xffc
         and bl_target(0xd65f03c0,0x1000) is None,"BL sign oracle")
    for p,path in zip(PINS,files,strict=True):
        label,size,digest,bn,en,bpin,epin=p
        zraw=pathlib.Path(path).read_bytes()
        need(len(zraw)==size and sha(zraw)==digest,"archive identity "+label)
        with zipfile.ZipFile(io.BytesIO(zraw)) as z:
            need(len(set(z.namelist()))==len(z.namelist()) and z.testzip() is None,"archive CRC")
            need(sum(i.file_size for i in z.infolist())<32*1024*1024,"bounded archive")
            raw,elf=z.read(bn),z.read(en)
        need(sha(raw)==bpin and sha(elf)==epin,"binary/ELF identity")
        base,entry,code,symbols=inspect(raw,elf)
        # Scan the entire raw image without section/symbol hints, using only
        # the known load base. Separately compare code-section-filtered scan.
        ranges=[(a,a+len(data)) for _,a,data in code.values()]
        all_starts={a for _,a,_,_ in symbols}
        rows={}
        for profile,regions in (("raw_image",None),("ELF_executable_sections",ranges)):
            total,in_range,targets=candidates(raw,base,regions)
            hit=targets&all_starts
            rows[profile]={"bl_pattern_words":total,"in_image_branch_sites":in_range,
              "unique_in_image_targets":len(targets),"exact_function_start_matches":len(hit),
              "unmatched_target_candidates":len(targets-hit),
              "symbol_start_coverage":len(hit)/len(all_starts)}
        # A separate readelf tool census checks defined sized executable FUNC
        # entries (not the same as the number of unique entry addresses).
        efile=root/(label+".elf");efile.write_bytes(elf)
        output=subprocess.check_output(["readelf","-Ws",str(efile)],text=True,timeout=10)
        import re
        count=0
        for line in output.splitlines():
            m=re.match(r"^\s*\d+:\s+[0-9a-fA-F]+\s+(\d+)\s+FUNC\s+\S+\s+\S+\s+(\d+)\s+",line)
            if m and int(m[1])>0 and int(m[2]) in code:count+=1
        need(count==len(symbols),"independent ELF symbol census")
        # No raw firmware or full symbol table in new receipt. Original
        # exact public source artifact remains the ground truth.
        efile.unlink()
        mutant=bytearray(raw);off=next(iter(code.values()))[1]-base;mutant[off]^=1
        bad=bytearray(elf);struct.pack_into("<H",bad,18,62)
        controls={"raw_code_byte_mutation":refuse(lambda:inspect(bytes(mutant),elf)),
                  "wrong_machine":refuse(lambda:inspect(raw,bytes(bad))),
                  "truncated_elf":refuse(lambda:inspect(raw,elf[:31])),
                  "wrong_archive_pin":sha(zraw+b"\0")!=digest}
        need(all(controls.values()),"control")
        result={"label":label,"archive_sha256":digest,"binary_sha256":bpin,"elf_sha256":epin,
                "binary_bytes":len(raw),"load_base":hex(base),"entry":hex(entry),
                "executable_sections":[{"name":n,"address":hex(a),"bytes":len(d)} for n,a,d in code.values()],
                "defined_sized_exec_func_symbols":len(symbols),"unique_function_starts":len(all_starts),
                "profiles":rows,"controls":controls}
        results.append(result)
        # Unique-name function bytes only; aliases/duplicate names not inferred.
        by={}
        for n,a,size,digest in symbols:by.setdefault(n,[]).append((a,size,digest))
        symbols_by[label]={n:v[0] for n,v in by.items() if len(v)==1}
    a,b=symbols_by["tfa-v27"],symbols_by["tfa-v28"]
    same_names=sorted(a.keys()&b.keys())
    wanted=("plat_sip_handler","tegra_sip_handler","bl31_main","bl31_plat_arch_setup","psci_setup")
    selected=[]
    for n in wanted:
        need(n in a and n in b,"selected source symbol missing")
        selected.append({"name":n,"v27_bytes":a[n][1],"v28_bytes":b[n][1],
                         "v27_sha256":a[n][2],"v28_sha256":b[n][2],"raw_bytes_equal":a[n][2]==b[n][2]})
    out={"classification":"PASS","scope":"retained source-built open firmware static binary census",
         "specimens":results,"tfa_unique_names_common":len(same_names),
         "tfa_common_function_raw_bytes_equal":sum(a[n][2]==b[n][2] for n in same_names),
         "tfa_selected_function_differential":selected,
         "full_function_boundary_recovery":False,"semantic_equivalence":"NOT_TESTED",
         "vendor_blob_bytes":0,"firmware_executed":False}
    (root/"result.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
    print("R81_BOARD",json.dumps(out,sort_keys=True))
if __name__=="__main__":main(sys.argv[1],sys.argv[2:])
