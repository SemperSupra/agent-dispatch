#!/usr/bin/env python3
"""Independent source-known verification of native Ghidra 12.2 exporter results.

Accepts exact synthetic ELF digest, function entry-to-half-open RVA matches and
disjoint intervals. This is not a QEMU/Ghidra debugger bridge or firmware oracle.
"""
import argparse
import copy
import hashlib
import json
import pathlib
import re
import subprocess

REQUIRED = ("cre_entry", "cre_probe", "cre_transform", "main")
SCHEMA = "cre.ghidra.source-ranges/1"


def need(ok, what):
    if not ok:
        raise ValueError(what)


def strict_pairs(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate JSON key " + key)
        out[key] = value
    return out


def load(raw):
    return json.loads(raw, object_pairs_hook=strict_pairs,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))


def validate(record, digest, symbols):
    need(type(record) is dict and record.get("schema") == SCHEMA, "schema")
    need(record.get("artifact_sha256") == digest, "original ELF SHA256")
    need(type(record.get("image_base")) is int and 0 <= record["image_base"] < 2**64,
         "image base")
    need(record.get("scope") ==
         "public synthetic static function intervals, not dynamic QEMU execution",
         "source scope")
    functions = record.get("functions")
    need(type(functions) is list and 4 <= len(functions) <= 10000,
         "function inventory cardinality")
    found, intervals, seen = {}, [], set()
    base = record["image_base"]
    for fn in functions:
        need(type(fn) is dict, "malformed function")
        name, entry, ranges = fn.get("name"), fn.get("entry_rva"), fn.get("ranges")
        need(type(name) is str and name, "unnamed function")
        need((name, entry) not in seen, "duplicate exact function identity")
        seen.add((name, entry))
        need(type(entry) is int and entry >= 0, "function entry")
        need(type(ranges) is list and ranges and len(ranges) <= 1000,
             "function ranges")
        inside = False
        for rr in ranges:
            need(type(rr) is dict, "range record")
            start, end = rr.get("start_rva"), rr.get("end_exclusive_rva")
            need(type(start) is int and type(end) is int and 0 <= start < end <= 2**64,
                 "invalid half-open interval")
            inside = inside or start <= entry < end
            intervals.append((start, end, name))
        need(inside, "entry not covered by Ghidra function body")
        found.setdefault(name, []).append(entry)
    intervals.sort()
    for prev, cur in zip(intervals, intervals[1:]):
        need(prev[1] <= cur[0], "overlapping static function ranges")
    for sym in REQUIRED:
        need(sym in found and len(found[sym]) == 1 and sym in symbols,
             "missing/ambiguous source-known function "+sym)
        need(found[sym][0] + base == symbols[sym], "nm/Ghidra entry differs for "+sym)
    return {"functions": len(functions), "covered_symbols": len(REQUIRED),
            "intervals": len(intervals), "source_sha256": digest,
            "scope": "STATIC_GHIDRA_ONLY"}


def nm_symbols(exe):
    raw = subprocess.check_output(["nm", "-n", "--defined-only", str(exe)], text=True)
    symbols = {}
    for line in raw.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in ("T", "t", "W"):
            symbols[p[2]] = int(p[0], 16)
    return symbols


def synthetic():
    return {"schema": SCHEMA, "artifact_sha256": "a"*64,
            "scope": "public synthetic static function intervals, not dynamic QEMU execution",
            "image_base": 0x400000,
            "functions": [{"name": n, "entry_rva": 0x1000+i*0x20,
                           "ranges": [{"start_rva": 0x1000+i*0x20,
                                       "end_exclusive_rva": 0x1010+i*0x20}]}
                          for i, n in enumerate(REQUIRED)]}


def selftest():
    src = synthetic()
    # Native Ghidra imports both PLT and external function stubs with the
    # same display name (e.g. printf), but at distinct nonoverlapping RVAs.
    src["functions"].extend([{"name":"printf","entry_rva":r,
        "ranges":[{"start_rva":r,"end_exclusive_rva":r+8}]}
        for r in (0x2000,0x5000)])
    symbols = {n: 0x400000 + 0x1000+i*0x20 for i,n in enumerate(REQUIRED)}
    verdict = validate(src, "a"*64, symbols)
    need(verdict["covered_symbols"] == 4, "positive selftest")
    mutations = []
    m=copy.deepcopy(src);m["artifact_sha256"]="b"*64;mutations.append(("wrong digest", m))
    m=copy.deepcopy(src);m["schema"]="invalid";mutations.append(("schema", m))
    m=copy.deepcopy(src);m["image_base"]+=1;mutations.append(("base mismatch", m))
    m=copy.deepcopy(src);m["functions"].pop(0);mutations.append(("missing function", m))
    m=copy.deepcopy(src);m["functions"][1]["name"]=m["functions"][0]["name"];mutations.append(("duplicate name", m))
    m=copy.deepcopy(src);m["functions"][1]["ranges"][0]["start_rva"]=m["functions"][0]["ranges"][0]["start_rva"];mutations.append(("overlap", m))
    m=copy.deepcopy(src);m["functions"][0]["entry_rva"]+=0x100;mutations.append(("entry outside range", m))
    m=copy.deepcopy(src);m["functions"][0]["ranges"][0]["end_exclusive_rva"]=0;mutations.append(("inverted range", m))
    m=copy.deepcopy(src);m["functions"][0]["entry_rva"]+=1;mutations.append(("entry mismatch", m))
    m=copy.deepcopy(src);m["scope"]="NATIVE_GHIDRA_QEMU";mutations.append(("false scope",m))
    m=copy.deepcopy(src);m["functions"].append(copy.deepcopy(m["functions"][-1]));mutations.append(("duplicate exact function identity",m))
    refused = 0
    for name, bad in mutations:
        try:
            validate(bad, "a"*64, symbols)
        except ValueError:
            refused += 1
        else:
            raise RuntimeError("mutation accepted: "+name)
    need(refused == len(mutations), "mutation count")
    for raw in ('{"schema":1,"schema":2}', '{"x":NaN}'):
        try:
            load(raw)
        except ValueError:
            refused += 1
        else:
            raise RuntimeError("bad JSON accepted")
    need(refused == 13, "invalid JSON count")
    print(json.dumps({"result":"PASS","valid":1,"refused_mutations":refused,
                      "scope":"synthetic reference oracle ONLY"},sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("selftest", "verify"))
    parser.add_argument("--binary")
    parser.add_argument("--export")
    parser.add_argument("--out")
    args = parser.parse_args()
    if args.mode == "selftest":
        selftest()
        return
    need(args.binary and args.export and args.out, "all file args required")
    exe = pathlib.Path(args.binary)
    exported = pathlib.Path(args.export)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    result = validate(load(exported.read_text()), digest, nm_symbols(exe))
    result.update({"result":"EXECUTED_PASSED","producer":"independent Python+nm verifier"})
    out = pathlib.Path(args.out)
    out.write_text(json.dumps(result,sort_keys=True,indent=2))
    print(json.dumps(result,sort_keys=True))


if __name__ == "__main__":
    main()
