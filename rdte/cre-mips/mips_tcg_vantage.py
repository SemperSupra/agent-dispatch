#!/usr/bin/env python3
"""Public synthetic MIPS/QEMU: executed-PC, TB and successful-memory evidence.

Independent native ELF source, nm, TCG plugin, GDB and wrong-binding controls.
No external target input, original firmware, privileged host debugger or network.
Only a bounded derived JSON receipt may leave ephemeral 0700 scratch.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

SCHEMA = "cre.public.mips-tcg-cross-vantage/1"
PLUGIN_SCHEMA = "cre.public.mips-tcg-memory/1"
HEADER_BLOB = "4daab6efd291214fab935ee3d44fad95f28152ee"
PLUGIN_KEYS = frozenset({
    "schema", "scope", "translated_tbs", "translated_insns",
    "executed_tbs", "executed_insns", "entry_executions",
    "successful_word_loads", "successful_word_stores",
})
COUNTER_KEYS = PLUGIN_KEYS - {"schema", "scope"}
SOURCE = """.set noreorder
.text
.globl _start
.type _start, @function
_start:
    lui $t0,%hi(probe_word)
    addiu $t0,$t0,%lo(probe_word)
    addiu $t1,$zero,7
    sw $t1,0($t0)
    lw $t2,0($t0)
    nop
    addu $a0,$t2,$zero
    addiu $v0,$zero,4001
    syscall
.size _start,.-_start
.data
.balign 4
.globl probe_word
.type probe_word,@object
probe_word:
    .word 0
.size probe_word,4
"""
FINAL = re.compile(r"(?m)^CRE_MIPS_TCG_FINAL:(\{[^\n]*\})$")
GDB_ENTRY = re.compile(r"(?m)^CRE_MIPS_GDB_ENTRY=(0x[0-9a-fA-F]+)$")
ROOT = Path(__file__).resolve().parent
HEADER = ROOT.parent / "quest3/vendor/qemu-8.2.2/qemu-plugin.h"
PLUGIN_SRC = ROOT / "mips_tcg_plugin.c"


class Refusal(ValueError):
    """No untrusted trace, guest path or payload in refusal data."""


def need(condition: bool, code: str) -> None:
    if not condition:
        raise Refusal(code)


def git_blob(data: bytes) -> str:
    return hashlib.sha1(("blob %d\0" % len(data)).encode() + data).hexdigest()


def parse_plugin_log(blob: str) -> dict:
    need(type(blob) is str and len(blob) <= 65536, "PLUGIN_LOG_BUDGET")
    need(blob.count("CRE_MIPS_TCG_INSTALL:PASS") == 1, "PLUGIN_INSTALL_ORIGIN")
    matches = FINAL.findall(blob)
    need(len(matches) == 1, "PLUGIN_FINAL_COUNT")
    try:
        data = json.loads(matches[0])
    except ValueError as exc:
        raise Refusal("PLUGIN_JSON") from exc
    need(type(data) is dict and set(data) == PLUGIN_KEYS, "PLUGIN_FIELDS")
    need(data["schema"] == PLUGIN_SCHEMA and
         data["scope"] == "synthetic MIPS BE userspace TCG", "PLUGIN_SCOPE")
    for field in COUNTER_KEYS:
        need(type(data[field]) is int and 0 <= data[field] < 2**63,
             "PLUGIN_COUNTER")
    need(data["translated_tbs"] > 0 and data["translated_insns"] > 0,
         "TRANSLATION_ABSENT")
    need(data["executed_tbs"] > 0 and data["executed_insns"] >= 8,
         "EXECUTION_ABSENT")
    need(data["entry_executions"] == 1, "ENTRY_BINDING_ABSENT")
    need(data["successful_word_loads"] == 1 and
         data["successful_word_stores"] == 1, "MEMORY_EFFECT_ABSENT")
    # No comparison of TB translation vs execution cardinalities:
    # translated TBs can execute repeatedly, and prior to an exception
    # an instruction callback need not imply successful completion.
    return data


def parse_gdb_log(blob: str, expected_entry: int) -> bool:
    need(type(blob) is str and len(blob) <= 65536, "GDB_LOG_BUDGET")
    for error in ("Remote communication error", "Cannot access memory",
                  "Program received signal SIGSEGV", "SIGILL"):
        need(error not in blob, "GDB_REMOTE_FAILURE")
    matches = GDB_ENTRY.findall(blob)
    need(len(matches) == 1, "GDB_ENTRY_COUNT")
    need(int(matches[0], 16) == expected_entry, "GDB_PC_NOT_NM_ENTRY")
    return True


def symbols(nm: str) -> dict[str, int]:
    found = {}
    for line in nm.splitlines():
        p = line.split()
        if len(p) == 3 and p[2] in ("_start", "probe_word"):
            need(p[2] not in found, "DUPLICATE_ELF_SYMBOL")
            need((p[2] == "_start" and p[1] in ("T", "t")) or
                 (p[2] == "probe_word" and p[1] in ("D", "d")),
                 "SYMBOL_SECTION")
            try:
                found[p[2]] = int(p[0], 16)
            except ValueError as exc:
                raise Refusal("SYMBOL_NUMBER") from exc
    need(set(found) == {"_start", "probe_word"}, "SYMBOL_MISSING")
    need(0 < found["_start"] < 2**32 and
         0 < found["probe_word"] < 2**32 and
         found["probe_word"] % 4 == 0 and
         found["_start"] != found["probe_word"], "SYMBOL_RANGE")
    return found


def selftest() -> None:
    good = {
        "schema": PLUGIN_SCHEMA, "scope": "synthetic MIPS BE userspace TCG",
        "translated_tbs": 2, "translated_insns": 10,
        "executed_tbs": 2, "executed_insns": 10,
        "entry_executions": 1, "successful_word_loads": 1,
        "successful_word_stores": 1,
    }
    marker = "CRE_MIPS_TCG_INSTALL:PASS\n"
    text = marker + "CRE_MIPS_TCG_FINAL:" + json.dumps(good) + "\n"
    need(parse_plugin_log(text) == good, "GOOD_PLUGIN_FALSE_NEGATIVE")
    negatives = [
        text + "CRE_MIPS_TCG_FINAL:" + json.dumps(good) + "\n",
        text.replace("CRE_MIPS_TCG_INSTALL:PASS", "NOT_PLUGIN"),
        text.replace(PLUGIN_SCHEMA, "wrong"),
        text.replace("synthetic MIPS BE userspace TCG", "original firmware"),
        text.replace("CRE_MIPS_TCG_FINAL:", "NOT_EXECUTED:"),
    ]
    for field in COUNTER_KEYS:
        bad = dict(good)
        bad[field] = 0 if field not in ("successful_word_loads",
                                       "successful_word_stores",
                                       "entry_executions") else 2
        negatives.append(marker + "CRE_MIPS_TCG_FINAL:" + json.dumps(bad) + "\n")
    for field in ("successful_word_loads", "successful_word_stores",
                  "entry_executions"):
        bad = dict(good)
        bad[field] = 0
        negatives.append(marker + "CRE_MIPS_TCG_FINAL:" + json.dumps(bad) + "\n")
    for field, value in (("executed_tbs", True), ("translated_insns", -1)):
        bad = dict(good)
        bad[field] = value
        negatives.append(marker + "CRE_MIPS_TCG_FINAL:" + json.dumps(bad) + "\n")
    bad = dict(good)
    bad["unauthorizedClaim"] = True
    negatives.append(marker + "CRE_MIPS_TCG_FINAL:" + json.dumps(bad) + "\n")
    count = 0
    for test in negatives:
        try:
            parse_plugin_log(test)
        except (Refusal, ValueError):
            count += 1
        else:
            raise RuntimeError("unearned plugin evidence accepted")
    need(count == len(negatives), "NEGATIVE_ORACLE_COVERAGE")
    need(parse_gdb_log("CRE_MIPS_GDB_ENTRY=0x400100\n", 0x400100),
         "GDB_ORACLE_POSITIVE")
    for t in ("CRE_MIPS_GDB_ENTRY=0x400104\n",
              "CRE_MIPS_GDB_ENTRY=0x400100\nCRE_MIPS_GDB_ENTRY=0x400100\n",
              "Remote communication error\nCRE_MIPS_GDB_ENTRY=0x400100\n"):
        try:
            parse_gdb_log(t, 0x400100)
        except Refusal:
            continue
        raise RuntimeError("unearned GDB PC accepted")
    need(symbols("00400100 T _start\n00410000 D probe_word\n") ==
         {"_start": 0x400100, "probe_word": 0x410000},
         "STATIC_SYMBOL_ORACLE")
    print("CRE_MIPS_TCG_SYNTHETIC_CONTRACT_PASS refused=%d" % len(negatives))


def invoke(args: list[str], timeout: float = 15) -> subprocess.CompletedProcess:
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=timeout, check=True)


def native() -> dict:
    need(HEADER.is_file() and git_blob(HEADER.read_bytes()) == HEADER_BLOB,
         "PINNED_QEMU_PLUGIN_HEADER")
    need(PLUGIN_SRC.is_file(), "PLUGIN_SOURCE")
    with tempfile.TemporaryDirectory(prefix="cre-mips-tcg-") as directory:
        root = Path(directory)
        os.chmod(root, 0o700)
        need(stat.S_IMODE(root.stat().st_mode) == 0o700,
             "SCRATCH_DIRECTORY_MODE")
        asm, obj, elf = root / "probe.S", root / "probe.o", root / "probe"
        so, gdb = root / "libcre_mips_tcg.so", root / "entry.gdb"
        sock = root / "gdb.sock"
        asm.write_text(SOURCE, encoding="ascii")
        os.chmod(asm, 0o600)
        invoke(["mips-linux-gnu-as", "-32", "-march=mips32r2",
                "-o", str(obj), str(asm)])
        invoke(["mips-linux-gnu-ld", "-m", "elf32btsmip", "-e", "_start",
                "-o", str(elf), str(obj)])
        raw = elf.read_bytes()
        need(len(raw) < 65536 and raw[:6] == b"\x7fELF\x01\x02" and
             int.from_bytes(raw[18:20], "big") == 8,
             "SYNTHETIC_MIPS_ELF_ID")
        static = symbols(invoke(["mips-linux-gnu-nm", "-n", str(elf)]).stdout)
        invoke(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fPIC", "-shared", "-fvisibility=hidden",
                "-o", str(so), str(PLUGIN_SRC)])
        symbols_exported = invoke(["nm", "-D", str(so)]).stdout
        need("qemu_plugin_install" in symbols_exported and
             "qemu_plugin_version" in symbols_exported, "PLUGIN_ABI_EXPORT")
        spec = "file=%s,start=%#x,word=%#x" % (
            so, static["_start"], static["probe_word"])
        gdb.write_text("\n".join([
            "set pagination off", "set confirm off",
            "file " + str(elf),
            "target remote " + str(sock),
            'printf "CRE_MIPS_GDB_ENTRY=%#lx\\n", $pc',
            "continue", "quit", "",
        ]), encoding="ascii")
        os.chmod(gdb, 0o600)
        process = subprocess.Popen(
            ["qemu-mips", "-cpu", "24KEc", "-g", str(sock), str(elf)],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                 "LANG": "C", "LC_ALL": "C", "QEMU_PLUGIN": spec},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True)
        try:
            for _ in range(120):
                if sock.exists():
                    break
                if process.poll() is not None:
                    # Only this newly generated public fixture is present.
                    # Redact paths/addresses, bound host diagnostic; no guest trace.
                    host_error = process.stderr.read(1024).decode(
                        "utf-8", errors="replace")
                    host_error = re.sub(r"/tmp/[^\s:]+", "<SCRATCH>", host_error)
                    host_error = re.sub(r"0x[0-9a-fA-F]+", "<ADDR>", host_error)
                    host_error = re.sub(r"[^a-zA-Z0-9_.:<> =()-]+", " ",
                                        host_error).strip()[:220]
                    raise Refusal("QEMU_EARLY_EXIT:" +
                                  (host_error or "EMPTY_HOST_STDERR"))
                time.sleep(0.05)
            need(sock.exists() and stat.S_ISSOCK(sock.stat().st_mode),
                 "PRIVATE_UNIX_GDB_ABSENT")
            result = invoke(["gdb-multiarch", "-q", "--nx", "--batch",
                             "-x", str(gdb)], timeout=20)
            gdb_ok = parse_gdb_log(result.stdout + "\n" + result.stderr,
                                   static["_start"])
            stdout, stderr = process.communicate(timeout=5)
            need(process.returncode == 7, "QEMU_POSITIVE_EXIT")
            need(len(stdout) <= 1024, "UNEXPECTED_GUEST_OUTPUT")
            measurements = parse_plugin_log(stderr.decode("utf-8", errors="replace"))
        finally:
            if process.poll() is None:
                process.kill()
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                pass

        # A TCG translation and even a normal exit do not prove the
        # source-bound dynamic-PC or successful load/store predicates.
        bad_spec = "file=%s,start=%#x,word=%#x" % (
            so, static["_start"] + 0x200000, static["probe_word"])
        bad = subprocess.run(
            ["qemu-mips", "-cpu", "24KEc", str(elf)],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                 "LANG": "C", "LC_ALL": "C", "QEMU_PLUGIN": bad_spec},
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=10, check=False)
        need(bad.returncode == 7, "BAD_BINDING_CONTROL_DID_NOT_EXECUTE")
        try:
            parse_plugin_log(bad.stderr)
        except Refusal:
            binding_refused = True
        else:
            raise Refusal("BAD_ENTRY_BINDING_FALSE_ACCEPT")
        wrong = subprocess.run(["qemu-mipsel", "-cpu", "24KEc", str(elf)],
                               stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=10, check=False)
        need(wrong.returncode != 0, "WRONG_ENDIAN_NOT_REFUSED")
        need(elf.read_bytes() == raw, "SOURCE_ELF_MUTATED")
        return {
            "schema": SCHEMA, "status": "EXECUTED_PASSED",
            "claimCeiling": "NATIVE_PUBLIC_SYNTHETIC_MIPS_TCG_MEMORY_GDB_ONLY",
            "sourceKind": "NEW_SYNTHETIC_ASSEMBLY",
            "sourceSha256": hashlib.sha256(SOURCE.encode("ascii")).hexdigest(),
            "binarySha256": hashlib.sha256(raw).hexdigest(),
            "pluginSha256": hashlib.sha256(so.read_bytes()).hexdigest(),
            "headerGitBlob": HEADER_BLOB, "arch": "ELF32_BE_MIPS32R2",
            "cpuModel": "QEMU_24KEc_NOT_PHYSICAL_PARITY",
            "pluginTransport": "QEMU_PLUGIN_LINUX_USER_ENV",
            "staticOracle": "mips-linux-gnu-nm",
            "sameProcessGdbEntryMatchesStatic": gdb_ok,
            "tcg": measurements,
            "badEntryBindingRefused": binding_refused,
            "wrongEndianRefused": True,
            "qemuProcessRetired": process.poll() is not None,
            "privateUnixGdbSocket": True,
            "originalFritzBinaryExecuted": False,
            "creTraceRmiConnected": False,
            "nativeMeshMembership": False,
            "mutationAuthority": "NONE",
            "onlyBoundedDerivedReceipt": True,
        }


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("mode", choices=["selftest", "native"])
    arg.add_argument("--receipt", type=Path)
    opt = arg.parse_args()
    if opt.mode == "selftest":
        selftest()
        return 0
    if not opt.receipt:
        raise SystemExit("--receipt is required for native")
    opt.receipt.parent.mkdir(parents=True, exist_ok=True)
    try:
        data, code = native(), 0
        marker = "CRE_MIPS_TCG_CROSS_VANTAGE_NATIVE_PASS"
    except Exception as exc:
        data, code = {
            "schema": SCHEMA, "status": "EXECUTED_FAILED",
            "claimCeiling": "NONE", "errorClass": type(exc).__name__,
            "failureCode": str(exc) if isinstance(exc, Refusal) else "OTHER_FAILURE",
            "originalFritzBinaryExecuted": False,
            "mutationAuthority": "NONE",
        }, 2
        marker = "CRE_MIPS_TCG_NOT_QUALIFIED"
    with opt.receipt.open("x", encoding="ascii") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(marker)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
