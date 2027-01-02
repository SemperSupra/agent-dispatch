#!/usr/bin/env python3
"""B04A3: actual public AArch64 glibc PIE vs malformed-interpreter QEMU-user.

NOT Android Bionic/NDK runtime, Meta firmware, full-system QEMU or Quest OS.
"""
import argparse
import copy
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

GUEST = r'''#include <sys/auxv.h>
#include <stdio.h>
int main(void) {
  unsigned long page = getauxval(AT_PAGESZ);
  if (!page) return 7;
  printf("B04A3:GLIBC:DYNAMIC:PAGE=%lu\n", page);
  return 0;
}
'''
SCHEMA = "quest3.b04a3.arm64_glibc_pie/1"
MARKER = re.compile(r"^B04A3:GLIBC:DYNAMIC:PAGE=([0-9]+)\n$")
BAD_LINKER = "/b04a3/nonexistent-ld-linux-aarch64.so.1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def valid_sha(v):
    return isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v) is not None


def require_observation(record):
    if record.get("schema") != SCHEMA or record.get("comparison") != "glibc_not_bionic":
        raise ValueError("unapproved producer/scope schema")
    if not valid_sha(record.get("source_sha256")):
        raise ValueError("missing source identity")
    v = record.get("dynamic", {})
    n = record.get("malformed_interp", {})
    if not valid_sha(v.get("sha256")) or not valid_sha(n.get("sha256")):
        raise ValueError("original ELF byte identity absent")
    if v["sha256"] == n["sha256"]:
        raise ValueError("mutation negative source was not modified")
    if v.get("elf_type") != "DYN" or v.get("interpreter") != "/lib/ld-linux-aarch64.so.1":
        raise ValueError("not a real glibc AArch64 dynamic PIE")
    if v.get("returncode") != 0 or MARKER.fullmatch(v.get("stdout", "")) is None:
        raise ValueError("no actual positive guest runtime stdout")
    if int(MARKER.fullmatch(v["stdout"]).group(1)) < 1024:
        raise ValueError("implausible guest AT_PAGESZ")
    if n.get("interpreter") != BAD_LINKER or n.get("returncode") in (None, 0) or n.get("stdout"):
        raise ValueError("negative PT_INTERP was not refused at runtime")
    return True


def selftest():
    v = {
        "schema": SCHEMA, "comparison": "glibc_not_bionic", "source_sha256": "a" * 64,
        "dynamic": {"sha256": "b" * 64, "elf_type": "DYN",
                    "interpreter": "/lib/ld-linux-aarch64.so.1",
                    "returncode": 0, "stdout": "B04A3:GLIBC:DYNAMIC:PAGE=4096\n"},
        "malformed_interp": {"sha256": "c" * 64, "interpreter": BAD_LINKER,
                             "returncode": 255, "stdout": ""},
    }
    assert require_observation(v)
    changes = [
        ("schema", "not-admitted"), ("comparison", "bionic"),
        ("source_sha256", "bad"), ("dynamic.sha256", "bad"),
        ("dynamic.elf_type", "EXEC"), ("dynamic.interpreter", BAD_LINKER),
        ("dynamic.returncode", 139), ("dynamic.stdout", ""),
        ("dynamic.stdout", "B04A3:GLIBC:DYNAMIC:PAGE=0\n"),
        ("malformed_interp.sha256", "b" * 64),
        ("malformed_interp.interpreter", "/lib/ld-linux-aarch64.so.1"),
        ("malformed_interp.returncode", 0),
        ("malformed_interp.stdout", "B04A3:GLIBC:DYNAMIC:PAGE=4096\n"),
    ]
    refused = 0
    for field, value in changes:
        tampered = copy.deepcopy(v)
        node = tampered
        bits = field.split(".")
        for bit in bits[:-1]:
            node = node[bit]
        node[bits[-1]] = value
        try:
            require_observation(tampered)
        except (ValueError, KeyError, TypeError):
            refused += 1
    assert refused == len(changes), (refused, len(changes))
    print(json.dumps({"result": "PASS", "positive": 1,
                      "mutation_refusals": refused, "scope": "offline typed oracle"},
                     sort_keys=True))


def command(args, out, tag, timeout=40, check=True):
    p = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    (out / (tag + ".stdout")).write_text(p.stdout)
    (out / (tag + ".stderr")).write_text(p.stderr)
    (out / (tag + ".exit")).write_text(str(p.returncode) + "\n")
    if check and p.returncode:
        raise RuntimeError(tag + " original process failed: " +
                           str(p.returncode) + " " + p.stderr[-500:])
    return p


def metadata(path, out, tag):
    h = command(["readelf", "-W", "-h", str(path)], out, tag + "-elf-header").stdout
    p = command(["readelf", "-W", "-l", str(path)], out, tag + "-elf-phdr").stdout
    kind = re.search(r"Type:\s+(DYN|EXEC)\b", h)
    machine = re.search(r"Machine:\s+(AArch64)", h)
    interp = re.search(r"\[Requesting program interpreter:\s+([^\]]+)\]", p)
    if not machine or not kind:
        raise ValueError("not ARM64 ELF with decoded type")
    return {"sha256": sha(path.read_bytes()), "bytes": path.stat().st_size,
            "elf_type": kind.group(1),
            "interpreter": interp.group(1) if interp else None}


def native(out):
    out.mkdir(parents=True, exist_ok=True)
    state = {"schema": SCHEMA, "comparison": "glibc_not_bionic",
             "result": "NOT_EXECUTED", "bionic_status": "NOT_TESTED",
             "product_qualification": "NOT_QUALIFIED",
             "limits": ["not Android/Bionic", "not original Meta/Horizon",
                        "not full-system native guest", "not original B04A1 fault resolution"]}
    def persist():
        (out / "manifest.json").write_text(json.dumps(state, sort_keys=True, indent=2) + "\n")
    persist()
    try:
        src = out / "guest.c"
        src.write_text(GUEST)
        state["source_sha256"] = sha(src.read_bytes())
        dyn = out / "glibc_dynamic_pie"
        sta = out / "glibc_static_pie"
        for tag, args in [
            ("compile-dynamic", ["aarch64-linux-gnu-gcc", "-O2", "-Wall", "-Wextra", "-Werror",
                                 "-fPIE", "-pie", str(src), "-o", str(dyn)]),
            ("compile-static", ["aarch64-linux-gnu-gcc", "-O2", "-Wall", "-Wextra", "-Werror",
                                "-static-pie", str(src), "-o", str(sta)])]:
            command(args, out, tag, timeout=90)
        d = metadata(dyn, out, "dynamic")
        s = metadata(sta, out, "static")
        if d["elf_type"] != "DYN" or d["interpreter"] != "/lib/ld-linux-aarch64.so.1":
            raise ValueError("GNU dynamic PIE has unexpected interpreter/type")
        if s["elf_type"] != "DYN" or s["interpreter"] is not None:
            raise ValueError("static PIE is not expected ET_DYN/no-interpreter comparator")
        runner = ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu", "-strace"]
        positive = command(runner + [str(dyn)], out, "qemu-dynamic", check=False)
        d.update(returncode=positive.returncode, stdout=positive.stdout)
        if positive.returncode != 0 or MARKER.fullmatch(positive.stdout) is None:
            raise RuntimeError("actual glibc dynamic guest startup not observed")
        static = command(runner + [str(sta)], out, "qemu-static-pie", check=False)
        s.update(returncode=static.returncode, stdout=static.stdout,
                 result="EXECUTED_PASSED" if static.returncode == 0 and
                 MARKER.fullmatch(static.stdout) else "EXECUTED_FAILED")
        state["dynamic"] = d
        state["static_pie"] = s
        persist()
        mutated = out / "glibc_missing_interp"
        shutil.copyfile(dyn, mutated)
        command(["patchelf", "--set-interpreter", BAD_LINKER, str(mutated)],
                out, "set-negative-interp")
        n = metadata(mutated, out, "negative")
        neg = command(runner + [str(mutated)], out, "qemu-invalid-interp", check=False)
        n.update(returncode=neg.returncode, stdout=neg.stdout)
        state["malformed_interp"] = n
        require_observation(state)
        state["result"] = "EXECUTED_PASSED"
        persist()
        print(json.dumps({"result": state["result"], "dynamic": "EXECUTED_PASSED",
                          "static_pie": s["result"], "bad_interp": "EXPECTED_REFUSAL",
                          "scope": state["comparison"]}, sort_keys=True), flush=True)
    except Exception as exc:
        state["result"] = "NOT_ACCEPTED"
        state["first_failure"] = type(exc).__name__ + ": " + str(exc)
        persist()
        print(json.dumps({"result": "NOT_ACCEPTED", "first_failure": state["first_failure"]},
                         sort_keys=True), file=sys.stderr)
        raise


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["selftest", "native"])
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("out/b04a3"))
    a = ap.parse_args()
    selftest() if a.mode == "selftest" else native(a.out.resolve())
