#!/usr/bin/env python3
"""Quest 3 VP-GH1: public synthetic ARM64 QEMU executed-TB / Ghidra correlation.

Standalone public experiment, NOT Horizon OS execution or a CRE control plane.
It reuses the already-owned, exact-pinned public Ghidra function exporter.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

TARGET = "quest3_vpgh1_target"
EXPORT_BLOB_SHA1 = "c1a21f15f265ad07dd054652a54c4b18f2374e71"
MAX_TRACE = 16 * 1024 * 1024
MAX_EXPORT = 2 * 1024 * 1024

# QEMU linux-user -d exec,nochain logs each executed TB; not each instruction.
# The second slash-delimited field is the *guest* virtual PC, not host TB ptr.
TB_RE = re.compile(
    r"^Trace [0-9]+: [^\n]*?\[([a-fA-F0-9]+)/([a-fA-F0-9]+)/"
    r"([a-fA-F0-9]+)/([a-fA-F0-9]+)\]"
)
SYM_RE = re.compile(
    r"^([0-9a-fA-F]{8,16})\s+([0-9a-fA-F]{1,16})\s+[Tt]\s+"
    + TARGET + r"$"
)
FIXTURE = r"""
#include <stdio.h>
__attribute__((noinline, used))
int quest3_vpgh1_target(int value) {
    volatile int sum = 3;
    for (int i = 0; i < 8; ++i) sum += value + i;
    return sum;
}
int main(void) {
    if (quest3_vpgh1_target(7) != 87) return 31;
    if (puts("VPGH1:RUN:PASS") < 0) return 32;
    return 0;
}
"""


class Rejected(ValueError):
    """Refuse an incomplete, ambiguous or contradictory observation."""


def must(ok, why):
    if not ok:
        raise Rejected(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def parse_symbol(text):
    found = [m for line in text.splitlines() if (m := SYM_RE.fullmatch(line.strip()))]
    must(len(found) == 1, "expected exactly one native nm target symbol")
    pc, length = (int(found[0].group(k), 16) for k in (1, 2))
    must(pc > 0 and 0 < length <= 4096, "invalid target native symbol extent")
    return pc, length


def parse_export(raw, symbol, size):
    must(isinstance(raw, dict) and set(raw) ==
         {"schema", "image_base", "executable_format", "functions"},
         "unexpected Ghidra export envelope")
    must(raw["schema"] == "ghidra-function-ranges/v1",
         "unexpected Ghidra source schema")
    must(isinstance(raw["image_base"], str) and
         raw["image_base"].isdigit(), "nondecimal image base")
    must(isinstance(raw["executable_format"], str) and
         "ELF" in raw["executable_format"], "not Ghidra ELF")
    functions = raw["functions"]
    must(isinstance(functions, list) and 0 < len(functions) <= 1024,
         "Ghidra function count invalid")
    found = [f for f in functions if isinstance(f, dict) and
             f.get("name") == TARGET]
    must(len(found) == 1, "target function absent or ambiguous")
    function = found[0]
    must(set(function) == {"name", "entry", "ranges"} and
         isinstance(function["entry"], str) and function["entry"].isdigit(),
         "malformed Ghidra function")
    entry = int(function["entry"])
    must(entry == symbol, "Ghidra entry differs from native symbol")
    base = int(raw["image_base"])
    must(0 <= base <= symbol < symbol + size <= 2**64 - 1,
         "invalid module address relationship")
    ranges = function["ranges"]
    must(isinstance(ranges, list) and 0 < len(ranges) <= 32,
         "invalid Ghidra body set")
    previous = -1
    entry_covered = False
    for interval in ranges:
        must(isinstance(interval, dict) and set(interval) ==
             {"start", "end_exclusive"}, "bad Ghidra interval")
        must(all(isinstance(interval[k], str) and interval[k].isdigit()
                 for k in ("start", "end_exclusive")), "nondecimal interval")
        start, end = int(interval["start"]), int(interval["end_exclusive"])
        must(symbol <= start < end <= symbol + size and start >= previous,
             "overlapping, unsorted or out-of-symbol Ghidra interval")
        previous = end
        entry_covered |= start <= entry < end
    must(entry_covered, "Ghidra body excludes native function entry")
    return {"rva": entry - base, "entry": entry, "interval_count": len(ranges)}


def parse_tb_trace(raw, expected_pc):
    must(isinstance(raw, str) and len(raw.encode()) <= MAX_TRACE,
         "invalid or unbounded trace")
    pcs = []
    for line in raw.splitlines():
        if line.startswith("Trace "):
            match = TB_RE.match(line)
            must(match is not None, "malformed executed-TB record")
            pcs.append(int(match.group(2), 16))
    must(pcs, "no executed TB events")
    must(expected_pc in pcs, "target entry TB never executed")
    return {"tb_events": len(pcs),
            "unique_tb_entry_pcs": len(set(pcs)),
            "target_entry_tb_events": pcs.count(expected_pc)}


def run(args):
    tools = ("aarch64-linux-gnu-gcc", "aarch64-linux-gnu-nm",
             "aarch64-linux-gnu-readelf", "qemu-aarch64")
    for tool in tools:
        must(shutil.which(tool), "missing tool: " + tool)
    analyze = args.ghidra_home.resolve() / "support" / "analyzeHeadless"
    script = args.ghidra_script.resolve()
    must(analyze.is_file() and script.is_file(), "missing pinned Ghidra headless input")
    must(git_blob(script.read_bytes()) == EXPORT_BLOB_SHA1,
         "Ghidra exporter differs from pinned public #493 blob")
    out = args.out.resolve()
    must(not out.exists(), "refuse to overwrite existing output directory")
    out.mkdir(parents=True, mode=0o700)
    try:
        with tempfile.TemporaryDirectory(prefix="vpgh1-public-") as work:
            scratch = Path(work)
            source = scratch / "synthetic.c"
            binary = scratch / "synthetic-arm64"
            source.write_text(FIXTURE, encoding="utf-8")
            compile_args = [
                "aarch64-linux-gnu-gcc", "-O0", "-g", "-fno-pie", "-no-pie",
                "-fno-inline", "-Wall", "-Wextra", "-Werror",
                "-Wl,--build-id=none", str(source), "-o", str(binary),
            ]
            subprocess.run(compile_args, check=True, capture_output=True, timeout=60)
            nm_text = subprocess.run(
                ["aarch64-linux-gnu-nm", "-n", "-S", "--defined-only", str(binary)],
                check=True, capture_output=True, text=True, timeout=20).stdout
            symbol, size = parse_symbol(nm_text)
            elf = subprocess.run(
                ["aarch64-linux-gnu-readelf", "-h", str(binary)],
                check=True, capture_output=True, text=True, timeout=20).stdout
            must("ELF64" in elf and "AArch64" in elf and "EXEC" in elf,
                 "not an ARM64 ET_EXEC fixture")
            # Public synthetic original bytes enable independent module identity replay.
            # Never extend this publication path to proprietary firmware or guest images.
            (out / "synthetic-arm64.elf").write_bytes(binary.read_bytes())
            (out / "nm.txt").write_text(nm_text, encoding="utf-8")
            trace = out / "qemu-executed-tbs.log"
            qemu = subprocess.run(
                ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu",
                 "-d", "exec,nochain", "-D", str(trace), str(binary)],
                capture_output=True, text=True, timeout=40)
            must(qemu.returncode == 0 and
                 qemu.stdout.strip() == "VPGH1:RUN:PASS",
                 "QEMU guest effect absent or process failed")
            must(trace.is_file() and trace.stat().st_size <= MAX_TRACE,
                 "missing or excessive QEMU TB trace")
            trace_raw = trace.read_text(encoding="utf-8")
            executed = parse_tb_trace(trace_raw, symbol)
            (out / "guest-stdout.txt").write_text(qemu.stdout, encoding="utf-8")
            project = scratch / "ghidra-projects"
            project.mkdir(mode=0o700)
            ghidra = out / "ghidra-export.json"
            gh = subprocess.run(
                [str(analyze), str(project), "vpgh1", "-import", str(binary),
                 "-scriptPath", str(script.parent),
                 "-postScript", script.name, str(ghidra),
                 "-max-cpu", "2", "-analysisTimeoutPerFile", "180",
                 "-deleteProject"],
                capture_output=True, text=True, timeout=330)
            must(gh.returncode == 0 and ghidra.is_file() and
                 0 < ghidra.stat().st_size <= MAX_EXPORT,
                 "Ghidra headless did not export bounded metadata")
            static = parse_export(json.loads(ghidra.read_text()), symbol, size)
            result = {
                "schema": "quest3-vpgh1-qemu-ghidra/v1",
                "verdict": "EXECUTED_PASSED",
                "fixture": "public-generated-aarch64-et-exec",
                "scope": "qemu-linux-user-tcg-executed-TB-vs-ghidra-static-entry",
                "source_sha256": sha(FIXTURE.encode()),
                "elf_sha256": sha(binary.read_bytes()),
                "nm_original_sha256": sha((out / "nm.txt").read_bytes()),
                "ghidra_export_sha256": sha(ghidra.read_bytes()),
                "ghidra_exporter_git_blob_sha1": EXPORT_BLOB_SHA1,
                "qemu_raw_trace_sha256": sha(trace.read_bytes()),
                "entry_rva": static["rva"],
                "static_entry_va": static["entry"],
                "static_nm_symbol_size": size,
                "ghidra_intervals": static["interval_count"],
                **executed,
                "limits": [
                    "no-quest-firmware", "no-full-system-qemu", "no-android",
                    "no-physical-hardware", "no-MMIO-IRQ-DMA",
                    "no-OS-or-compositor", "no-live-ghidra-debugger-connection",
                    "TB-execution-is-not-per-instruction-execution",
                    "static-body-membership-is-not-causal-attribution",
                ],
            }
            (out / "receipt.json").write_text(
                json.dumps(result, indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
            print("VP-GH1 QEMU EXECUTED-TB/GHIDRA CORRELATION PASS")
            print(json.dumps({k: result[k] for k in (
                "elf_sha256", "entry_rva", "tb_events", "target_entry_tb_events")}))
    except Exception:
        (out / "NOT_ACCEPTED.txt").write_text(
            "VP-GH1 native acceptance incomplete; inspect logs and failing step.\n",
            encoding="utf-8")
        raise


def selftest():
    good_nm = "00000000004006ac 0000000000000040 T " + TARGET
    symbol, size = parse_symbol(good_nm)
    good_export = {
        "schema": "ghidra-function-ranges/v1",
        "image_base": "4194304",
        "executable_format": "Executable and Linking Format (ELF)",
        "functions": [{"name": TARGET, "entry": str(symbol), "ranges": [
            {"start": str(symbol), "end_exclusive": str(symbol + 36)}]}],
    }
    assert parse_export(good_export, symbol, size)["entry"] == symbol
    trace = "IN:\n0x4006ac: fake translation\n" + (
        "Trace 0: 0x7ff000 [00000000/00000000004006ac/00000000/00000000]\n")
    assert parse_tb_trace(trace, symbol)["target_entry_tb_events"] == 1
    cases = []
    for mut in (
        lambda x: x.update(schema="other"),
        lambda x: x.update(executable_format="Portable Executable"),
        lambda x: x.update(image_base="0x400000"),
        lambda x: x["functions"][0].update(entry=str(symbol + 4)),
        lambda x: x["functions"][0]["ranges"][0].update(start=str(symbol + 4)),
        lambda x: x["functions"][0]["ranges"][0].update(end_exclusive=str(symbol + size + 1)),
        lambda x: x["functions"].append(x["functions"][0]),
        lambda x: x.update(raw_binary="FORBIDDEN"),
        lambda x: x["functions"][0]["ranges"].append(
            {"start": str(symbol + 2), "end_exclusive": str(symbol + 8)}),
    ):
        candidate = json.loads(json.dumps(good_export))
        mut(candidate)
        cases.append(lambda x=candidate: parse_export(x, symbol, size))
    cases += [
        lambda: parse_symbol(good_nm + "\n" + good_nm),
        lambda: parse_symbol("00000000004006ac T " + TARGET),
        lambda: parse_tb_trace("IN:\n0x4006ac: fake translation\n", symbol),
        lambda: parse_tb_trace(trace, symbol + 4),
        lambda: parse_tb_trace("Trace 0: malformed\n", symbol),
    ]
    for i, fn in enumerate(cases, 1):
        try:
            fn()
        except Rejected:
            continue
        raise AssertionError("adversarial case incorrectly accepted " + str(i))
    print("VP-GH1 HOST ORACLE 1 POSITIVE / " + str(len(cases)) +
          " NEGATIVES: PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("selftest")
    native = sub.add_parser("run")
    native.add_argument("--ghidra-home", required=True, type=Path)
    native.add_argument("--ghidra-script", required=True, type=Path)
    native.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "selftest":
        selftest()
    else:
        run(args)


if __name__ == "__main__":
    main()
