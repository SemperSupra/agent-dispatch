#!/usr/bin/env python3
"""Bounded real GPL Jetson Nano U-Boot vs pinned Tegra X1 QEMU experiment.

A guest-memory load and AArch64 TCG translation-block at its ELF entry do NOT
establish working U-Boot, a real Jetson motherboard, or physical loadability.
Input binaries are existing source-built/public pinned artifacts only.
"""
import hashlib
import json
import pathlib
import re
import selectors
import struct
import subprocess
import sys
import time

OUT = pathlib.Path("out")
QEMU_SHA = "41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
UBOOT_SHA = "ffee852b39ab6b6b17490f07fba73480f99aca5a775aca036cab95042b751ca1"
UBOOT_SIZE = 739408
SOURCE_REV = "5508406582f6f7120dce0c4b3059819a41788db2"
QEMU_REV = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
MAF_QEMU = "sha256:57afd80d14edf8e75ce894b97ad9799103fc2c513228ac7e2e82a7c16bb4c636"
MAF_UBOOT = "sha256:d5b80436706879b6ad6214ef764e65663f07c617efa0376c33a7930e6efa5384"


def digest(path):
    h = hashlib.sha256()
    with pathlib.Path(path).open("rb") as fd:
        for chunk in iter(lambda: fd.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


def unique(root, filename):
    matches = [p for p in pathlib.Path(root).rglob(filename) if p.is_file()]
    if len(matches) != 1:
        raise ValueError("Expected one %s under %s, found %s" % (filename, root, len(matches)))
    return matches[0]


def elf_layout(path, raw_size):
    """Derive firmware load base/entry from the REAL AArch64 ELF, not SYS_LOAD_ADDR."""
    buf = path.read_bytes()
    if buf[:6] != b"\x7fELF\x02\x01" or len(buf) < 64:
        raise ValueError("Not ELF64 little endian")
    machine = struct.unpack_from("<H", buf, 18)[0]
    entry, phoff = struct.unpack_from("<QQ", buf, 24)
    phentsize, phnum = struct.unpack_from("<HH", buf, 54)
    if machine != 183 or phentsize < 56 or phnum == 0 or phnum > 128:
        raise ValueError("Unexpected AArch64 ELF program header")
    segments = []
    for i in range(phnum):
        pos = phoff + i * phentsize
        if pos + 56 > len(buf):
            raise ValueError("Truncated ELF program headers")
        ptype, flags, offset, vaddr, paddr, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ", buf, pos)
        if ptype == 1 and filesz:
            segments.append({"physical": paddr or vaddr, "bytes": filesz,
                             "flags": flags, "file_offset": offset})
    if not segments:
        raise ValueError("No file-backed ELF PT_LOAD segments")
    base = min(s["physical"] for s in segments)
    if not (0x80000000 <= base < 0xC0000000 and base <= entry < base + raw_size):
        raise ValueError("ELF load/entry out of modeled DRAM or raw firmware bounds: %#x %#x" % (base, entry))
    if max(s["physical"] + s["bytes"] for s in segments) > base + raw_size + 0x100000:
        raise ValueError("ELF segment layout exceeds plausible raw image extent")
    return {"elf_machine": "AArch64", "base": base, "entry": entry,
            "entry_offset": entry - base, "load_segment_count": len(segments),
            "elf_sha256": digest(path)}


def trace_contains_pc(contents, pc):
    for m in re.finditer(r"(?m)^\s*0x([0-9a-fA-F]+):", contents):
        if int(m.group(1), 16) == pc:
            return True
    return False


def arm(qemu, fw, layout, stopped):
    name = "stopped" if stopped else "running"
    trace = OUT / (name + "-tcg.txt")
    serial = OUT / (name + "-uart.txt")
    argv = [str(qemu), "-machine", "tegrax1", "-m", "1024",
            "-audio", "driver=none", "-nodefaults", "-display", "none",
            "-monitor", "none", "-serial", "file:" + str(serial),
            "-no-reboot", "-d", "in_asm", "-D", str(trace),
            "-dfilter", "0x%x+0x1000" % layout["entry"],
            "-global", "driver=tegra.evp,property=cpu-reset-vector,value=0x%x" % layout["entry"],
            "-device", "loader,file=%s,addr=0x%x,force-raw=true" % (fw, layout["base"]) ]
    if stopped:
        argv.append("-S")
    argv += ["-qtest", "stdio"]
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    response = None
    try:
        if proc.poll() is not None:
            raise RuntimeError("QEMU exited before QTest probe")
        proc.stdin.write("readl 0x%08x\n" % layout["base"])
        proc.stdin.flush()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=8):
                raise RuntimeError("QTest read timeout")
        response = proc.stdout.readline().strip()
        match = re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)", response)
        if not match:
            raise RuntimeError("QTest read rejected: " + repr(response))
        observed_word = int(match.group(1), 16)
        expected_word = struct.unpack_from("<I", fw.read_bytes(), 0)[0]
        if observed_word != expected_word:
            raise RuntimeError("Guest RAM first word does not match loaded GPL firmware")
        if not stopped:
            time.sleep(2)
    finally:
        previous_exit = proc.poll()
        if previous_exit is None:
            proc.terminate()
        try:
            _, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, stderr = proc.communicate(timeout=5)
    if not trace.exists():
        raise RuntimeError("Missing native QEMU TCG trace: " + stderr[-500:])
    if trace.stat().st_size > 8_000_000:
        raise RuntimeError("Unbounded entry-filtered translated-block trace: %d bytes" % trace.stat().st_size)
    log = trace.read_text(errors="replace")
    entry_seen = trace_contains_pc(log, layout["entry"])
    # Retain at most 64 KiB from the actual software trace; full trace is not
    # needed to prove the single accepted PC transition.
    (OUT / (name + "-tcg-excerpt.txt")).write_text(log[:65536])
    trace.unlink()
    uart = serial.read_bytes() if serial.exists() else b""
    if len(uart) > 65536:
        uart = uart[:65536]
        serial.write_bytes(uart)
    banner = b"U-Boot" in uart
    return {"arm": name, "qtest_response": response, "guest_first_word_verified": True,
            "tcg_entry_pc_translated": entry_seen, "uart_uboot_banner_observed": banner,
            "uart_observed_bytes": len(uart), "uart_sha256": digest(serial) if serial.exists() else None,
            "cpu_stopped": stopped, "cpu_running_requested": not stopped,
            "qemu_exit_before_cleanup": previous_exit, "qemu_exit_after_cleanup": proc.returncode,
            "stderr_tail": stderr[-1000:], "trace_excerpt_sha256": digest(OUT / (name + "-tcg-excerpt.txt")),
            "argv": argv}


def main():
    OUT.mkdir(exist_ok=True)
    record = {"schema": "cre.jfl.nano-open-uboot-virtual-execution/1", "pass": False,
              "fidelity": "F2_MODEL_TCG_ENTRY_PLUS_INDEPENDENT_GUEST_MEMORY_IF_OBSERVED",
              "physical_jetson_tested": False, "nvidia_proprietary_firmware_executed": False,
              "physical_boot_or_loadability_proven": False, "tegra_qemu_jetson_board_parity": False,
              "complete_uboot_boot_proven": False, "qemu_public_run": 46332654474,
              "uboot_public_run": 46336724282,
              "foundry": {"qemu_content_manifest": MAF_QEMU, "uboot_content_manifest": MAF_UBOOT,
                          "verified_existing_unapproved_candidates": True,
                          "new_adoption": False, "promoted": False, "oci_published": False}}
    try:
        qemu = unique("replay", "tegra-qemu-system-aarch64")
        fw = unique("firmware", "u-boot.bin")
        elf = unique("firmware", "u-boot.elf")
        manifest = json.loads(unique("firmware", "verdict.json").read_text())
        if (digest(qemu) != QEMU_SHA or digest(fw) != UBOOT_SHA or
                fw.stat().st_size != UBOOT_SIZE):
            raise RuntimeError("Pinned public QEMU or Nano GPL U-Boot artifact mismatch")
        if (manifest.get("board_family") != "nano" or manifest.get("source_commit") != SOURCE_REV or
                manifest.get("files", {}).get("u-boot.bin", {}).get("sha256") != UBOOT_SHA or
                manifest.get("files", {}).get("u-boot.elf", {}).get("sha256") != digest(elf)):
            raise RuntimeError("Missing/mismatched independent U-Boot build manifest")
        layout = elf_layout(elf, UBOOT_SIZE)
        qemu.chmod(qemu.stat().st_mode | 0o111)
        record.update({"qemu_sha256": QEMU_SHA, "qemu_source_revision": QEMU_REV,
                       "open_uboot_sha256": UBOOT_SHA, "open_uboot_source_revision": SOURCE_REV,
                       "sourcebuilt_uboot_elf": layout,
                       "wrong_image_rejected": hashlib.sha256(b"altered" + fw.read_bytes()).hexdigest() != UBOOT_SHA})
        stopped = arm(qemu, fw, layout, stopped=True)
        running = arm(qemu, fw, layout, stopped=False)
        record["arms"] = [stopped, running]
        record["pass"] = (record["wrong_image_rejected"] and
                          stopped["guest_first_word_verified"] and not stopped["tcg_entry_pc_translated"] and
                          running["guest_first_word_verified"] and running["tcg_entry_pc_translated"])
        record["verdict"] = ("ENTRY_TRANSLATED_BOOT_NOT_PROVEN" if record["pass"] else
                             "MODEL_ENTRY_OR_NEGATIVE_UNQUALIFIED")
        record["observed_uboot_banner"] = running["uart_uboot_banner_observed"]
    except Exception as exc:
        record["error"] = str(exc)
        record["verdict"] = "BLOCKED_OR_NATIVE_FAILED"
    (OUT / "verdict.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: record.get(key) for key in
                     ("pass", "verdict", "observed_uboot_banner", "error")}, indent=2))
    return 0 if record["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
