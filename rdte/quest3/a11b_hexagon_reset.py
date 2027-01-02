#!/usr/bin/env python3
"""A11-B public synthetic QEMU Hexagon reset/reincarnation fencing comparator.

Scope: QEMU Hexagon virt guest, QMP reset, host-issued challenge, observed guest ack.
Not physical Quest DSP restart, ARM/DSP shared DDR coherence, firmware or FastRPC.
"""
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

CPU = os.environ.get("CPU", "v68")
SOURCE_PIN = "4fc49f46dc95d4a27de2509e7fceb2931e91faeb"
QEMU = Path("qemu/build/qemu-system-hexagon").resolve()
OUT = Path("out").resolve()
ENTRY = 0x610000
MAILBOX = 0x200000
READY = 0xA11B2026
TOKENS = [0x10203040, 0x50607080, 0x90A0B0C0, 0xD0E0F000]
KINDS = ["fresh", "stale_without_reset", "warm_reset", "cold_restart"]

def require(condition, why):
    if not condition:
        raise RuntimeError(why)

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def compile_guest():
    OUT.mkdir(exist_ok=True)
    asm = OUT / "incarnation.s"
    link = OUT / "incarnation.ld"
    obj = OUT / "incarnation.o"
    elf = OUT / "incarnation.elf"
    asm.write_text(f"""
    .text
    .global _start
    _start:
        r3 = ##{MAILBOX:#x}
        r0 = memw(r3+#0)
        r1 = ##{READY:#x}
        memw(r3+#4) = r0
        memw(r3+#8) = r1
    busy:
        jump busy
    """)
    link.write_text(f"""ENTRY(_start)
PHDRS {{ text PT_LOAD FLAGS(5); }}
SECTIONS {{ . = {ENTRY:#x}; .text : {{ *(.text*) }} :text
/DISCARD/ : {{ *(.comment) *(.note*) }}
}}
""")
    subprocess.run(["clang-18", "--target=hexagon", "-mcpu=hexagonv68",
                    "-c", str(asm), "-o", str(obj)], check=True)
    subprocess.run(["ld.lld-18", "-static", "-T", str(link),
                    "-o", str(elf), str(obj)], check=True)
    with (OUT / "incarnation.headers").open("w") as f:
        subprocess.run(["llvm-readelf-18", "-h", "-l", str(elf)],
                       stdout=f, check=True)
    with (OUT / "incarnation.disasm").open("w") as f:
        subprocess.run(["llvm-objdump-18", "-d", str(elf)],
                       stdout=f, check=True)
    raw = elf.read_bytes()
    require(raw[:7] == b"\x7fELF\x01\x01\x01", "ELF32 little-endian")
    kind, machine, version = struct.unpack_from("<HHI", raw, 16)
    require((kind, machine, version) == (2, 164, 1), "Hexagon ET_EXEC")
    entry, phoff = struct.unpack_from("<II", raw, 24)
    hs, ents, count = struct.unpack_from("<HHH", raw, 40)
    require((hs, ents, count) == (52, 32, 1), "one ELF program header")
    require(phoff >= 52 and phoff + ents <= len(raw), "header within file")
    typ, off, va, pa, fs, ms, flags, alignment = struct.unpack_from(
        "<IIIIIIII", raw, phoff)
    require(typ == 1 and va == pa == entry == ENTRY and flags == 5,
            "single explicit RX load at entry")
    require(0 < fs <= ms < 0x10000 and off + fs <= len(raw),
            "load within source file")
    return elf

@contextlib.contextmanager
def instance(name, elf):
    with tempfile.TemporaryDirectory(prefix="quest3-a11b-") as directory:
        td = Path(directory)
        qp, tp = td / "qmp", td / "qtest"
        trace = OUT / (name + ".trace")
        argv = [str(QEMU), "-machine", "virt", "-cpu", CPU,
                "-smp", "1", "-m", "64M", "-nodefaults",
                "-display", "none", "-monitor", "none", "-serial", "none",
                "-S", "-qmp", f"unix:{qp},server=on,wait=off",
                "-qtest", f"unix:{tp},server=on,wait=off",
                "-d", "in_asm,int", "-D", str(trace),
                "-kernel", str(elf)]
        (OUT / (name + ".args.json")).write_text(json.dumps(argv, indent=2))
        with (OUT / (name + ".stderr")).open("w") as err, \
             (OUT / (name + ".qmp.jsonl")).open("w") as transcript:
            proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=err)
            events = []
            def record(value):
                transcript.write(json.dumps(value, sort_keys=True) + "\n")
                transcript.flush()
            try:
                for _ in range(250):
                    if qp.exists() and tp.exists():
                        break
                    require(proc.poll() is None, "QEMU exited before sockets: " + name)
                    time.sleep(0.025)
                require(qp.exists() and tp.exists(), "QMP/QTest not ready")
                with socket.socket(socket.AF_UNIX) as q, \
                     socket.socket(socket.AF_UNIX) as t:
                    q.settimeout(8)
                    t.settimeout(8)
                    q.connect(str(qp))
                    t.connect(str(tp))
                    qfile, tfile = q.makefile("rb"), t.makefile("rb")
                    greeting = json.loads(qfile.readline())
                    require("QMP" in greeting, "missing QMP greeting")
                    record({"greeting": greeting})
                    seq = 0
                    def cmd(op, args=None):
                        nonlocal seq
                        seq += 1
                        request = {"execute": op, "id": seq}
                        if args is not None:
                            request["arguments"] = args
                        q.sendall((json.dumps(request) + "\n").encode())
                        while True:
                            chunk = qfile.readline()
                            require(bool(chunk), "QMP EOF")
                            response = json.loads(chunk)
                            if "event" in response:
                                record({"event": response})
                                events.append(response["event"])
                                continue
                            record({"tx": request, "rx": response})
                            require(response.get("id") == seq and
                                    "return" in response and "error" not in response,
                                    "QMP correlated return: " + str(response))
                            return response["return"]
                    def paused():
                        require(not cmd("query-status")["running"], "expected paused QEMU")
                    def qtest(op):
                        paused()
                        t.sendall((op + "\n").encode())
                        result = tfile.readline().decode().strip()
                        record({"qtest": op, "rx": result})
                        require(result == "OK", "QTest " + result)
                    def put(token):
                        # 'write' is byte order; ELF and guest are little-endian.
                        payload = struct.pack("<III", token, 0, 0).hex()
                        qtest("write 0x200000 12 0x" + payload)
                    def snapshot(label):
                        paused()
                        output = OUT / (name + "." + label + ".bin")
                        cmd("pmemsave", {"val": MAILBOX, "size": 12,
                                         "filename": str(output)})
                        raw = output.read_bytes()
                        require(len(raw) == 12, "snapshot size")
                        return struct.unpack("<III", raw)
                    def tick():
                        cmd("cont")
                        time.sleep(0.075)
                        cmd("stop")
                        paused()
                    def reset():
                        paused()
                        cmd("system_reset")
                        if cmd("query-status")["running"]:
                            cmd("stop")
                        paused()
                        require("RESET" in events, "QMP RESET event absent")
                    cmd("qmp_capabilities")
                    paused()
                    cpus = cmd("query-cpus-fast")
                    require(len(cpus) == 1 and cpus[0].get("cpu-index") == 0,
                            "single Hexagon CPU")
                    yield {"put": put, "snapshot": snapshot, "tick": tick,
                           "reset": reset, "events": events}
                    cmd("quit")
                proc.wait(timeout=5)
                require(proc.returncode == 0, "QEMU unclean exit")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

def read_case(kind, token, observed):
    challenge, ack, marker = observed
    return {"case": kind, "challenge": token,
            "observed_challenge": challenge, "ack": ack,
            "ready_marker": marker, "accepted": (
                challenge == token and ack == token and marker == READY)}

def validate(receipt):
    require(set(receipt) == {"cpu", "source_pin", "qemu_sha256",
                             "guest_sha256", "cases", "reset_event",
                             "sessions_closed"}, "receipt keys")
    require(receipt["cpu"] in ("v68", "v73"), "CPU")
    require(receipt["source_pin"] == SOURCE_PIN, "QEMU source pin")
    require(bool(re.fullmatch(r"[a-f0-9]{64}", receipt["qemu_sha256"])),
            "QEMU binary hash")
    require(bool(re.fullmatch(r"[a-f0-9]{64}", receipt["guest_sha256"])),
            "guest hash")
    require(receipt["reset_event"] is True, "QMP RESET event")
    require(receipt["sessions_closed"] == [0, 0], "both QEMU retirements")
    cases = receipt["cases"]
    require(isinstance(cases, list) and len(cases) == 4, "four cases")
    for idx, row in enumerate(cases):
        require(set(row) == {"case", "challenge", "observed_challenge",
                            "ack", "ready_marker", "accepted"}, "case keys")
        require(row["case"] == KINDS[idx] and
                row["challenge"] == TOKENS[idx] and
                row["observed_challenge"] == TOKENS[idx], "fresh challenge")
        good = idx != 1
        require(row["ack"] == (TOKENS[idx] if good else 0), "ack/fence")
        require(row["ready_marker"] == (READY if good else 0), "guest marker")
        require(row["accepted"] is good, "acceptance disposition")
    return True

def negative_oracle(receipt):
    require(validate(receipt), "oracle positive")
    def mutate(apply):
        r = copy.deepcopy(receipt)
        apply(r)
        try:
            validate(r)
        except (RuntimeError, ValueError, TypeError, KeyError):
            return True
        return False
    cases = [
        lambda r: r.pop("source_pin"),
        lambda r: r.update(source_pin="mutable-main"),
        lambda r: r.update(qemu_sha256="0"),
        lambda r: r.update(guest_sha256="0"),
        lambda r: r.update(reset_event=False),
        lambda r: r.update(sessions_closed=[0]),
        lambda r: r["cases"].pop(),
        lambda r: r["cases"].append(r["cases"][-1]),
        lambda r: r["cases"][0].update(challenge=TOKENS[1]),
        lambda r: r["cases"][1].update(ack=TOKENS[1]),
        lambda r: r["cases"][1].update(accepted=True),
        lambda r: r["cases"][2].update(ready_marker=0),
        lambda r: r["cases"][3].update(observed_challenge=TOKENS[2]),
        lambda r: r["cases"][2].update(case="fresh"),
    ]
    require(all(mutate(op) for op in cases), "negative oracle mutation escaped")
    return len(cases)

def guard_only():
    fixture = {
        "cpu": "v68", "source_pin": SOURCE_PIN,
        "qemu_sha256": "a" * 64, "guest_sha256": "b" * 64,
        "reset_event": True, "sessions_closed": [0, 0],
        "cases": [read_case(n, t,
                  (t, t if i != 1 else 0, READY if i != 1 else 0))
                  for i, (n, t) in enumerate(zip(KINDS, TOKENS))],
    }
    count = negative_oracle(fixture)
    print(json.dumps({"scope": "synthetic oracle only, not QEMU evidence",
                      "positive": 1, "negative_refusals": count}))

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--guard":
        guard_only()
        return
    require(CPU in ("v68", "v73"), "unsupported CPU")
    require(QEMU.is_file(), "native source-pinned QEMU missing")
    elf = compile_guest()
    rows = []
    with instance(CPU + "-session1", elf) as s:
        s["put"](TOKENS[0])
        require(s["snapshot"]("before") == (TOKENS[0], 0, 0),
                "host initialized guest memory")
        s["tick"]()
        initial = s["snapshot"]("fresh")
        rows.append(read_case(KINDS[0], TOKENS[0], initial))
        require(rows[-1]["accepted"], "initial guest acknowledgment absent")
        s["put"](TOKENS[1])
        s["tick"]()
        stale = s["snapshot"]("no-reset")
        rows.append(read_case(KINDS[1], TOKENS[1], stale))
        require(not rows[-1]["accepted"] and stale == (TOKENS[1], 0, 0),
                "stale process incorrectly accepted a renewed generation")
        s["reset"]()
        s["put"](TOKENS[2])
        s["tick"]()
        warm = s["snapshot"]("warm-reset")
        rows.append(read_case(KINDS[2], TOKENS[2], warm))
        require(rows[-1]["accepted"], "reset guest did not re-ack fresh challenge")
        reset_event = "RESET" in s["events"]
    with instance(CPU + "-session2", elf) as s:
        s["put"](TOKENS[3])
        require(s["snapshot"]("new-before") == (TOKENS[3], 0, 0),
                "new process not initialized")
        s["tick"]()
        cold = s["snapshot"]("cold-restart")
        rows.append(read_case(KINDS[3], TOKENS[3], cold))
        require(rows[-1]["accepted"], "new QEMU session did not re-ack")
    receipt = {"cpu": CPU, "source_pin": SOURCE_PIN,
               "qemu_sha256": digest(QEMU), "guest_sha256": digest(elf),
               "reset_event": reset_event, "sessions_closed": [0, 0],
               "cases": rows}
    require(validate(receipt), "native receipt validation failed")
    refusals = negative_oracle(receipt)
    (OUT / ("a11b-" + CPU + "-receipt.json")).write_text(
        json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"cpu": CPU, "native_cases": len(rows),
                      "native_positive": 3, "stale_negative": 1,
                      "adversarial_receipt_refusals": refusals,
                      "warm_reset_event": True, "qemu_lifecycles": 2,
                      "scope": "synthetic Hexagon QEMU warm reset/cold restart only"},
                     sort_keys=True))

if __name__ == "__main__":
    main()
