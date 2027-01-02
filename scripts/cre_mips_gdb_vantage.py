#!/usr/bin/env python3
"""Source-generated MIPS QEMU/GDB cross-vantage and scoped register-actuator qualification.

Public-safe synthetic target only. Never accepts vendor firmware or external PIDs.
Full debugger transcripts and the generated ELF remain in a private temporary directory.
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

SCHEMA = "cre.public.mips-gdb-vantage/1"
SOURCE = """.set noreorder
.text
.globl _start
.type _start, @function
_start:
    addiu $a0, $zero, 1
    jal guarded
    nop
    addu $a0, $v0, $zero
    addiu $v0, $zero, 4001
    syscall
.size _start, .-_start
.globl guarded
.type guarded, @function
guarded:
    bne $a0, $zero, nonzero
    nop
    addiu $v0, $zero, 9
    jr $ra
    nop
nonzero:
    addiu $v0, $zero, 7
    jr $ra
    nop
.size guarded, .-guarded
"""
EXPECTED_EXITS = (7, 9)
MARKER = re.compile(r"^CRE_(ENTRY|GUARD|ARG)=([a-zA-Z0-9x]+)$", re.M)
SYMBOLS = frozenset(("_start", "guarded"))


class Refusal(ValueError):
    """Fail closed without echoing any target, path or debugger data."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise Refusal(code)


def parse_transcript(text: str, entry: int, guard: int) -> dict:
    require(isinstance(text, str) and len(text) <= 65536, "TRANSCRIPT_LIMIT")
    for error in ("Program received signal", "Remote communication error",
                  "Cannot access memory", "The program is not being run",
                  "warning: Could not", "SIGSEGV", "SIGILL"):
        require(error not in text, "DEBUGGER_ERROR")
    matches = MARKER.findall(text)
    require(len(matches) == 3, "MARKER_COUNT")
    values = {}
    for key, raw in matches:
        require(key not in values, "DUPLICATE_MARKER")
        try:
            values[key] = int(raw, 0)
        except ValueError as exc:
            raise Refusal("BAD_MARKER_NUMBER") from exc
    require(set(values) == {"ENTRY", "GUARD", "ARG"}, "MISSING_MARKER")
    require(values["ENTRY"] == entry, "ENTRY_PC_MISMATCH")
    require(values["GUARD"] == guard, "FUNCTION_PC_MISMATCH")
    require(values["ARG"] == 1, "INITIAL_REGISTER_MISMATCH")
    return {"entryMatchesStatic": True, "guardedEntryMatchesStatic": True,
            "initialRegisterMatchesSource": True}


def symbols_from_nm(text: str) -> dict[str, int]:
    symbols = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 3 or parts[2] not in SYMBOLS:
            continue
        require(parts[1] in ("t", "T") and parts[2] not in symbols, "SYMBOL_SHAPE")
        try:
            symbols[parts[2]] = int(parts[0], 16)
        except ValueError as exc:
            raise Refusal("SYMBOL_ADDRESS") from exc
    require(set(symbols) == SYMBOLS, "MISSING_SYMBOL")
    require(symbols["_start"] != symbols["guarded"], "SYMBOL_ALIAS")
    return symbols


def invoke(argv: list[str], timeout: float = 12.0) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=True)


def execute_case(root: Path, binary: Path, symbols: dict[str, int], change: bool) -> dict:
    socket_path = root / ("actuate.sock" if change else "observe.sock")
    debugger_file = root / ("actuate.gdb" if change else "observe.gdb")
    source = [
        "set pagination off", "set confirm off", "set verbose off",
        "file " + str(binary),
        "target remote " + str(socket_path),
        'printf "CRE_ENTRY=%#lx\\n", $pc',
        "break *0x%x" % symbols["guarded"],
        "continue",
        'printf "CRE_GUARD=%#lx\\n", $pc',
        'printf "CRE_ARG=%d\\n", $a0',
    ]
    if change:
        source.append("set $a0 = 0")
    source += ["continue", "quit"]
    debugger_file.write_text("\n".join(source) + "\n", encoding="ascii")
    os.chmod(debugger_file, 0o600)
    process = subprocess.Popen(
        ["qemu-mips-static", "-cpu", "24KEc", "-g", str(socket_path), str(binary)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        for _ in range(100):
            if socket_path.exists():
                break
            require(process.poll() is None, "QEMU_PREMATURE_EXIT")
            time.sleep(0.05)
        require(socket_path.exists() and stat.S_ISSOCK(socket_path.stat().st_mode),
                "PRIVATE_GDB_SOCKET_NOT_READY")
        # No TCP GDB listener; the socket is beneath a freshly created 0700 directory.
        result = invoke(["gdb-multiarch", "-q", "--nx", "--batch", "-x", str(debugger_file)], 15)
        observed = parse_transcript(result.stdout + "\n" + result.stderr,
                                    symbols["_start"], symbols["guarded"])
        code = process.wait(timeout=5)
        require(code == EXPECTED_EXITS[int(change)], "QEMU_EXIT_ORACLE")
        observed["exitCode"] = code
        observed["registerActuatorUsed"] = change
        return observed
    finally:
        if process.poll() is None:
            process.kill()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass


def execute() -> dict:
    with tempfile.TemporaryDirectory(prefix="cre-mips-gdb-") as directory:
        root = Path(directory)
        os.chmod(root, 0o700)
        require(stat.S_IMODE(root.stat().st_mode) == 0o700, "SCRATCH_PERMISSIONS")
        assembler = root / "witness.S"
        binary = root / "witness"
        obj = root / "witness.o"
        assembler.write_text(SOURCE, encoding="ascii")
        os.chmod(assembler, 0o600)
        invoke(["mips-linux-gnu-as", "-32", "-march=mips32r2", "-o", str(obj),
                str(assembler)])
        invoke(["mips-linux-gnu-ld", "-m", "elf32btsmip", "-e", "_start",
                "-o", str(binary), str(obj)])
        raw = binary.read_bytes()
        require(len(raw) < 65536 and raw[:6] == b"\x7fELF\x01\x02" and
                int.from_bytes(raw[18:20], "big") == 8, "SYNTHETIC_ELF_ID")
        static = symbols_from_nm(invoke(["mips-linux-gnu-nm", "-n", str(binary)]).stdout)
        baseline = execute_case(root, binary, static, False)
        actuated = execute_case(root, binary, static, True)
        require(baseline["exitCode"] == 7 and actuated["exitCode"] == 9,
                "INDEPENDENT_BRANCH_DIFF")
        return {
            "schema": SCHEMA,
            "claimCeiling": "NATIVE_PUBLIC_SYNTHETIC_MIPS_GDB_ONLY",
            "sourceKind": "INDEPENDENTLY_AUTHORED_ASSEMBLY",
            "sourceSha256": hashlib.sha256(SOURCE.encode("ascii")).hexdigest(),
            "binarySha256": hashlib.sha256(raw).hexdigest(),
            "arch": "ELF32_BIG_ENDIAN_MIPS32R2", "cpu": "24KEc",
            "emulator": "qemu-mips-static", "staticOracle": "mips-linux-gnu-nm",
            "debugger": "gdb-multiarch",
            "observed": baseline, "actuated": actuated,
            "sameBinaryAcrossIndependentRuns": True,
            "noTcpGdbSocket": True, "privateScratchDirectory": True,
            "qemuProcessRetired": True, "binaryAndTracesRetained": False,
            "ghidraHeadlessExecuted": False, "ghidraTraceRmiConnected": False,
            "originalFritzBinaryExecuted": False, "physicalMeshObserved": False,
            "externalTargetMutation": False, "mutationAuthority": "NONE",
        }


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--receipt", required=True, type=Path)
    opt = arg.parse_args()
    opt.receipt.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = execute()
        verdict = "CRE_MIPS_GDB_CROSS_VANTAGE_PASS"
        code = 0
    except Exception as exc:
        result = {"schema": SCHEMA, "claimCeiling": "NONE", "oracleSatisfied": False,
                  "failureClass": type(exc).__name__, "mutationAuthority": "NONE",
                  "originalFritzBinaryExecuted": False}
        verdict, code = "CRE_MIPS_GDB_NOT_QUALIFIED", 2
    with opt.receipt.open("x", encoding="ascii") as output:
        json.dump(result, output, sort_keys=True, indent=2)
        output.write("\n")
    print(verdict)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
