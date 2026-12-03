#!/usr/bin/env python3
"""Compare two exact public retained ELF builds without launching or rebuilding."""
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import subprocess
import sys
import tempfile

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def bounded(raw, offset, size):
    need(0 <= offset <= len(raw) and 0 <= size <= len(raw) - offset, "ELF range")
    return raw[offset:offset+size]

def elf(raw):
    need(len(raw) >= 64, "short ELF header")
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    ident, etype, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = h
    need(ident[:7] == b"\x7fELF\x02\x01\x01" and machine == 62 and version == 1
         and etype in (2,3) and ehsize == 64, "unsupported ELF identity")
    need(phentsize == 56 and shentsize == 64 and 0 < phnum <= 128 and
         1 < shnum <= 256 and 0 < shstrndx < shnum, "unsupported header table")
    bounded(raw, phoff, phnum * phentsize)
    bounded(raw, shoff, shnum * shentsize)
    sh = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i*shentsize) for i in range(shnum)]
    need(sh[shstrndx][1] == 3, "section-name table type")
    strings = bounded(raw, sh[shstrndx][4], sh[shstrndx][5])
    sections = {}
    for i, x in enumerate(sh):
        nameoff, kind, fl, address, offset, size, link, info, alignment, entsize = x
        need(nameoff < len(strings), "section name offset")
        end = strings.find(b"\0",nameoff)
        need(end >= nameoff, "unterminated name")
        name = strings[nameoff:end].decode("ascii") or "<null>"
        need(name not in sections, "duplicate section name")
        data = None if kind == 8 else bounded(raw, offset, size)
        sections[name] = {"index": i, "type":kind, "flags":fl, "address":address,
                          "offset":offset, "size":size, "link":link, "info":info,
                          "alignment":alignment, "entry_size":entsize,
                          "sha256":None if data is None else sha(data)}
    segments = []
    for i in range(phnum):
        kind, fl, offset, va, pa, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ",raw,phoff+i*phentsize)
        need(kind != 1 or filesz <= memsz, "invalid load sizes")
        data = bounded(raw,offset,filesz)
        segments.append({"type":kind,"flags":fl,"offset":offset,"vaddr":va,"paddr":pa,
                         "filesz":filesz,"memsz":memsz,"align":align,"sha256":sha(data)})
    return {"header":{"type":etype,"machine":machine,"entry":entry,"phoff":phoff,"shoff":shoff,
                      "flags":flags,"phnum":phnum,"shnum":shnum,"shstrndx":shstrndx},
            "sections":sections,"segments":segments}

def shape(x):
    return {k:v for k,v in x.items() if k != "sha256"}

def compare(a,b):
    ea,eb=elf(a),elf(b)
    rows=[]
    for name in sorted(set(ea["sections"])|set(eb["sections"])):
        x=ea["sections"].get(name)
        y=eb["sections"].get(name)
        if x == y:
            continue
        row={"name":name,"first":x,"second":y,
             "layout_equal":x is not None and y is not None and shape(x)==shape(y),
             "content_equal":x is not None and y is not None and x["sha256"]==y["sha256"],
             "allocated":bool(((x or {}).get("flags",0)|(y or {}).get("flags",0))&2),
             "executable":bool(((x or {}).get("flags",0)|(y or {}).get("flags",0))&4)}
        if row["layout_equal"] and x["sha256"] is not None and not row["content_equal"]:
            u=bounded(a,x["offset"],x["size"])
            v=bounded(b,y["offset"],y["size"])
            row["different_bytes"]=sum(p!=q for p,q in zip(u,v))
        rows.append(row)
    seg=[]
    for i in range(max(len(ea["segments"]),len(eb["segments"]))):
        x=ea["segments"][i] if i<len(ea["segments"]) else None
        y=eb["segments"][i] if i<len(eb["segments"]) else None
        if x!=y:
            seg.append({"index":i,"first":x,"second":y,
                        "load":(x or {}).get("type")==1 or (y or {}).get("type")==1,
                        "executable":bool(((x or {}).get("flags",0)|(y or {}).get("flags",0))&1)})
    return {"header_equal":ea["header"]==eb["header"],"header_first":ea["header"],
            "header_second":eb["header"],"changed_sections":rows,"changed_segments":seg,
            "allocated_content_changes": [r["name"] for r in rows if r["allocated"] and not r["content_equal"]],
            "executable_content_changes": [r["name"] for r in rows if r["executable"] and not r["content_equal"]],
            "same_size":len(a)==len(b),"different_bytes":sum(x!=y for x,y in zip(a,b)) if len(a)==len(b) else None}

def readelf_counts(raw, parsed):
    with tempfile.TemporaryDirectory(prefix="cre-r76-elf-") as directory:
        file=pathlib.Path(directory)/"candidate.elf"
        file.write_bytes(raw)  # never executable, static inspection only
        out=subprocess.check_output(["readelf","-hW",str(file)],text=True,timeout=10)
        for label,key in (("Number of program headers","phnum"),("Number of section headers","shnum")):
            m=re.search(re.escape(label)+r":\s*(\d+)",out)
            need(m and int(m[1])==parsed["header"][key],"independent readelf count")
    return True

def reject(fn):
    try:
        fn()
    except (ValueError,struct.error,UnicodeError):
        return True
    raise ValueError("invalid ELF accepted")

def main(first,second,checker):
    spec=importlib.util.spec_from_file_location("pinned_archive_checker",checker)
    v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
    members=[v.archive(pathlib.Path(f).read_bytes(),p,v.BUILD_NAMES) for f,p in zip((first,second),v.BUILD_PINS)]
    builds=[v.build(m,p) for m,p in zip(members,v.BUILD_PINS)]
    a,b=[m["tegra-qemu-system-aarch64"] for m in members]
    ea,eb=elf(a),elf(b)
    diff=compare(a,b)
    need(diff["different_bytes"] is None or diff["different_bytes"]>0,"distinct executable expected")
    need(diff["changed_sections"] or diff["changed_segments"] or not diff["header_equal"],"unattributed difference")
    manifests={}
    for name in ("candidate.diff","candidate-source-sha256.txt","donor-revision.txt","submodules.txt",
                 "build-environment.txt","elf-dynamic.txt","elf-versions.txt","elf-program-headers.txt",
                 "unstripped-sha256.txt","source-cases.txt"):
        u,w=(m[name] for m in members)
        manifests[name]={"equal":u==w,"first_sha256":sha(u),"second_sha256":sha(w)}
    text=ea["sections"][".text"]
    need(text["size"]>0 and text["flags"]&4,"text section")
    mutated=bytearray(a);mutated[text["offset"]]^=1
    test=compare(a,bytes(mutated))
    need(test["different_bytes"]==1 and test["executable_content_changes"]==[".text"],"text mutation oracle")
    bad=bytearray(a);struct.pack_into("<Q",bad,40,len(a)+1)
    controls={"truncated_header":reject(lambda:elf(a[:32])),
              "invalid_section_table":reject(lambda:elf(bad)),
              "executable_single_byte_detected":True,
              "self_comparison_clean":not compare(a,a)["changed_sections"]}
    need(all(controls.values()),"control failed")
    out={"classification":"PASS","scope":"static retained ELF comparison only",
         "builds":builds,"readelf_header_counts_agree":[readelf_counts(a,ea),readelf_counts(b,eb)],
         "diff":diff,"manifest_comparison":manifests,"controls":controls,
         "cause":"UNKNOWN","semantic_equivalence":"NOT_TESTED","candidate_launched":False}
    print(json.dumps(out,sort_keys=True,indent=2))

if __name__=="__main__":
    if len(sys.argv)!=4:
        raise SystemExit("usage: compare.py FIRST.zip FINAL.zip PINNED_CHECKER.py")
    main(*sys.argv[1:])
