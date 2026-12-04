#!/usr/bin/env python3
"""Read-only public firmware component census. No vendor executable is run."""
import hashlib,json,os,pathlib,re,struct,subprocess,sys,tarfile,tempfile,unittest
P=pathlib.Path
TARGETS={
 "7590":("8.25","https://avm.ottertel.de/fritzbox/fritzbox-7590/deutschland/fritz.os/FRITZ.Box_7590-08.25.image",42393600,"267ef427337d2141736ad6ed5d9389722a6a1234dd590bb7d4ebf11a00616c0d","ARCHIVE_CANDIDATE"),
 "3000":("8.25","https://download.avm.de/fritzwlan/fritzrepeater-3000/deutschland/fritz.os/FRITZ.Repeater_3000-08.25.image",23848960,"f328a54817619f9bfc569f45ab13ad914d27c112292d2f726bdf392d72cef79a","VENDOR_HTTPS"),
}
MAX_FILE=32*1024*1024
MAX_SCAN=512*1024*1024
MAX_ENTRIES=30000
MAX_CANDIDATES=64
MARKERS={
 "mesh":(b"meshd",b"mesh_config",b"meshconfig",b"mesh_topology",b"meshtopology"),
 "discovery":(b"lldp",b"topology"),
 "steering":(b"steering",b"802.11k",b"802.11v",b"802.11r",b"11k_friendly",b"11v_friendly"),
 "standards":(b"1905.1",b"ieee1905",b"easymesh",b"802.11s",b"multi-ap",b"multi_ap"),
 "configuration":(b"config_sync",b"configuration_sync",b"mesh_config",b"meshd_config"),
}
KNOWN={"meshd","meshd_config","ctlmgr","avmipcd","supervisor","svctl","libcmapi","libwebsrv"}
SAFE_NAME=re.compile(r"^[A-Za-z0-9_.+-]{1,100}$")
NAME_HINT=re.compile(r"mesh|lldp|1905|steer|topolog",re.I)

def digest(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def elf(data):
    if len(data)<20 or data[:4]!=b"\x7fELF" or data[4] not in (1,2) or data[5] not in (1,2):return None
    endian="<" if data[5]==1 else ">"
    return {"class":32 if data[4]==1 else 64,"endian":"little" if data[5]==1 else "big","machine":struct.unpack_from(endian+"H",data,18)[0]}
def tags(data):
    d=data.lower()
    return sorted(k for k,words in MARKERS.items() if any(w in d for w in words))
def name_hint(name):
    stem=name.split(".so",1)[0]
    return bool(SAFE_NAME.fullmatch(name) and (stem in KNOWN or NAME_HINT.search(name)))
def squash_offsets(b):
    # SquashFS 4 little-endian superblock only; no automatic alternative format.
    start=0;offsets=[]
    while True:
        off=b.find(b"hsqs",start)
        if off<0:break
        start=off+4
        if off+96>len(b):continue
        major,minor=struct.unpack_from("<HH",b,off+28)
        used,=struct.unpack_from("<Q",b,off+40)
        block,=struct.unpack_from("<I",b,off+12)
        if major==4 and minor==0 and 96<=used<=len(b)-off and block in (4096,8192,16384,32768,65536,131072,262144,524288,1048576):
            offsets.append((off,used))
            if len(offsets)>8:raise ValueError("filesystem candidate budget")
    return offsets
def extract(image,tmp):
    roots=[]
    with tarfile.open(image,"r:*") as archive:
        members=archive.getmembers()
        if len(members)>512:raise ValueError("tar entry budget")
        total=0
        for m in members:
            if not m.isfile():continue
            if m.size<0 or m.size>80*1024*1024:raise ValueError("tar member budget")
            total+=m.size
            if total>96*1024*1024:raise ValueError("tar total budget")
            f=archive.extractfile(m)
            if f is None:continue
            b=f.read(m.size+1)
            if len(b)!=m.size:raise ValueError("member size")
            for off,used in squash_offsets(b):
                if len(roots)>=4:raise ValueError("root budget")
                disk=tmp/("fs-"+str(len(roots))+".sqfs")
                disk.write_bytes(b[off:off+used])
                root=tmp/("root-"+str(len(roots)))
                p=subprocess.run(["unsquashfs","-no-xattrs","-processors","2","-d",str(root),str(disk)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90)
                disk.unlink()
                if p.returncode!=0:raise ValueError("root extraction refused")
                roots.append(root)
    if not roots:raise ValueError("no admitted squashfs v4")
    return roots
def scan(roots):
    from collections import Counter
    counts=Counter();classes=Counter();marker_counts=Counter();records=[]
    total=0;entries=0;skips=0
    for root in roots:
        for folder,dirs,files in os.walk(root,followlinks=False):
            dirs[:]=sorted(x for x in dirs if not (P(folder)/x).is_symlink())
            for name in sorted(files):
                entries+=1
                if entries>MAX_ENTRIES:raise ValueError("entry budget")
                p=P(folder)/name
                if p.is_symlink() or not p.is_file():continue
                size=p.stat().st_size
                with p.open("rb") as f:header=elf(f.read(20))
                if not header:continue
                counts["elf"]+=1
                classes[str(header["machine"])+":"+str(header["class"])+":"+header["endian"]]+=1
                if size>MAX_FILE or total+size>MAX_SCAN:
                    skips+=1;continue
                b=p.read_bytes()
                if len(b)!=size:raise ValueError("read drift")
                total+=len(b)
                found=tags(b)
                marker_counts.update(found)
                # Retain exact identity for named components and strong multi-category
                # leads only; no raw strings, disassembly, symbols, offsets or payloads.
                if (name_hint(name) or ("mesh" in found and len(found)>=2)) and SAFE_NAME.fullmatch(name):
                    records.append({"name":name,"sha256":hashlib.sha256(b).hexdigest(),
                                    "bytes":size,"abi":header,"markerCategories":found,
                                    "nameHint":name_hint(name)})
    records.sort(key=lambda r:(not r["nameHint"],-len(r["markerCategories"]),r["name"],r["sha256"]))
    return {"rootCount":len(roots),"entries":entries,"elfCount":counts["elf"],
            "elfAbiCounts":dict(classes),"scannedElfBytes":total,"skippedElfCount":skips,
            "markerFileCounts":dict(marker_counts),"candidateCount":len(records),
            "retainedCandidates":records[:MAX_CANDIDATES],
            "candidateListTruncated":len(records)>MAX_CANDIDATES,
            "knownNameHintsObserved":sorted({r["name"] for r in records if r["nameHint"]})[:MAX_CANDIDATES]}
def main(target,out,donor):
    version,url,size,pin,source=TARGETS[target]
    report={"schema":"public.firmware-component-census/v1","device":target,"version":version,
            "sourceClass":source,"imagePin":pin,"expectedBytes":size,"status":"NOT_QUALIFIED",
            "binaryExecution":False,"protocolRecovered":False,"signatureVerified":False,"privateCustody":False}
    stage="admission"
    try:
        if os.geteuid()==0:raise ValueError("unprivileged census required")
        sys.path.insert(0,str(donor/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        with tempfile.TemporaryDirectory(prefix="firmware-census-") as d:
            root=P(d);image=root/"image"
            stage="acquisition"
            exact=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
            report["observedIdentity"]=exact
            stage="extraction"
            roots=extract(image,root)
            stage="census"
            report.update(scan(roots))
            if report["elfCount"]<1 or digest(image)!=pin:raise ValueError("identity or ELF evidence")
            report["status"]="PASS_STATIC_CENSUS"
    except Exception as e:
        report["failureStage"]=stage;report["errorClass"]=type(e).__name__
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("CENSUS",target,report["status"],"elf",report.get("elfCount",0),"candidate",report.get("candidateCount",0),"skip",report.get("skippedElfCount",0),"error",report.get("errorClass","NONE"),flush=True)
    for r in report.get("retainedCandidates",[]):
        print("COMPONENT",target,r["name"],r["abi"]["machine"],",".join(r["markerCategories"]),r["sha256"],flush=True)
    return 0 if report["status"]=="PASS_STATIC_CENSUS" else 2
class Controls(unittest.TestCase):
    def header(self,machine=8,encoding=2):
        b=bytearray(20);b[:6]=b"\x7fELF"+bytes((1,encoding))
        struct.pack_into("<H" if encoding==1 else ">H",b,18,machine)
        return bytes(b)
    def test_big(self):self.assertEqual(elf(self.header()),{"class":32,"endian":"big","machine":8})
    def test_little(self):self.assertEqual(elf(self.header(40,1)),{"class":32,"endian":"little","machine":40})
    def test_invalid(self):
        for b in (b"",b"not an elf",self.header()[:19],self.header()[:5]+b"\0"+self.header()[6:]):self.assertIsNone(elf(b))
    def test_markers_are_categories(self):self.assertEqual(tags(b"IEEE1905 MeshD_CONFIG"),["configuration","mesh","standards"])
    def test_names(self):
        self.assertTrue(name_hint("meshd_config"));self.assertTrue(name_hint("libmesh.so.1"));self.assertFalse(name_hint("../meshd"));self.assertFalse(name_hint("random"))
    def test_squash_bounds(self):
        b=bytearray(128);b[:4]=b"hsqs";struct.pack_into("<I",b,12,4096);struct.pack_into("<HH",b,28,4,0);struct.pack_into("<Q",b,40,128)
        self.assertEqual(squash_offsets(b),[(0,128)])
        struct.pack_into("<Q",b,40,129);self.assertEqual(squash_offsets(b),[])
    def test_scan_not_payload(self):
        with tempfile.TemporaryDirectory() as d:
            p=P(d);(p/"meshd").write_bytes(self.header()+b"meshd_config topology PRIVATE_SENTINEL")
            (p/"other").write_bytes(b"meshd_config");(p/"alias").symlink_to(p/"meshd")
            r=scan([p]);self.assertEqual(r["elfCount"],1);self.assertEqual(r["candidateCount"],1)
            self.assertNotIn("PRIVATE_SENTINEL",json.dumps(r));self.assertEqual(r["retainedCandidates"][0]["sha256"],digest(p/"meshd"))
if __name__=="__main__":
    if sys.argv[1]=="selftest":unittest.main(argv=[sys.argv[0]],verbosity=2)
    else:raise SystemExit(main(sys.argv[1],P(sys.argv[2]),P(sys.argv[3])))
