#!/usr/bin/env python3
"""Replay pinned public Tegra QEMU executable against explicit null audio backend.

No vendor binaries or physical hardware. This qualifies only a native
emulated UART register transport, NOT Jetson board/firmware parity.
"""
import hashlib
import json
import pathlib
import re
import selectors
import subprocess
import sys

QEMU = pathlib.Path("replay/tegra-qemu-system-aarch64")
OUT = pathlib.Path("out")
SOURCE = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
ARTIFACT = 15339185789
READS = ("readl 0x70006014", "writel 0x70006004 0x00000001",
         "readl 0x70006004")

def command(extra=()):
    return [str(QEMU), "-machine", "tegrax1", "-m", "1024",
            "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "none", *extra, "-S", "-qtest", "stdio"]

def probe(extra):
    cmd = command(extra)
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    replies = []
    snapshots = []
    exited_before_cleanup = None
    try:
        for request in READS:
            if proc.poll() is not None:
                raise RuntimeError(f"child exited before {request}: {proc.returncode}")
            proc.stdin.write(request + "\n")
            proc.stdin.flush()
            for _ in range(5):
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    if not sel.select(timeout=8):
                        raise RuntimeError(f"timeout after {request}; child={proc.poll()}")
                raw = proc.stdout.readline()
                snapshots.append({"request": request, "line": repr(raw)})
                if not raw:
                    raise RuntimeError(f"qtest EOF after {request}; child={proc.poll()}")
                if not raw.strip():
                    continue
                if not raw.strip().startswith("OK"):
                    raise RuntimeError(f"qtest non-OK: {raw[:100]!r}")
                replies.append({"request": request, "reply": raw.strip()})
                break
            else:
                raise RuntimeError(f"no substantive QTEST reply for {request}")
    except Exception as e:
        error = str(e)
    else:
        error = None
    finally:
        exited_before_cleanup = proc.poll()
        if exited_before_cleanup is None:
            proc.terminate()
        try:
            _, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, stderr = proc.communicate(timeout=5)
    return {
        "argv": cmd, "responses": replies, "lines": snapshots, "error": error,
        "exited_before_cleanup": exited_before_cleanup,
        "returncode_after_cleanup": proc.returncode,
        "stderr_tail": stderr[-1800:]
    }

def main():
    OUT.mkdir(exist_ok=True)
    source = pathlib.Path("replay/donor-commit.txt").read_text().strip()
    sha_declared = pathlib.Path("replay/executable-sha256.txt").read_text().split()[0]
    sha_actual = hashlib.sha256(QEMU.read_bytes()).hexdigest()
    if source != SOURCE or sha_actual != sha_declared:
        raise RuntimeError("Exact donor or executable digest mismatch")
    ver = subprocess.check_output([str(QEMU), "--version"], text=True).splitlines()[0]
    bare = probe(())
    with_audio = probe(("-audio", "driver=none"))
    audio_fault = (bare["exited_before_cleanup"] == 1 and
                   "no default audio driver available" in bare["stderr_tail"])
    success = (
        len(with_audio["responses"]) == 3 and with_audio["error"] is None and
        all(x["reply"].startswith("OK") for x in with_audio["responses"]) and
        re.search(r"0x[0-9a-fA-F]+", with_audio["responses"][0]["reply"]) and
        re.search(r"0x[0-9a-fA-F]+", with_audio["responses"][2]["reply"])
    )
    # Do not call a hardware-fidelity claim a success just because QEMU
    # accepts commands; only test native register mapping and transport.
    result = {
        "schema": "cre.jfl.tegra-uart-audio-replay/1",
        "source": "yellows8/tegra_qemu",
        "exact_donor_revision": source,
        "qualified_binary_from_artifact": ARTIFACT,
        "binary_sha256": sha_actual,
        "qemu_version": ver,
        "negative_headless_audio_fault_reproduced": audio_fault,
        "without_explicit_audio": bare,
        "with_none_audio": with_audio,
        "fidelity": "F1_QTEST_MMIO_TRANSPORT_ONLY" if success else "F0_MODEL_PRESENT_NATIVE_PROBE_FAILED",
        "firmware_execution": False,
        "physical_fidelity": False,
        "pass": success and audio_fault
    }
    (OUT / "verdict.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"schema": result["schema"], "source": source,
                      "audio_negative": audio_fault, "uart_response_count": len(with_audio["responses"]),
                      "positive_error": with_audio["error"], "stderr": with_audio["stderr_tail"],
                      "fidelity": result["fidelity"], "pass": result["pass"]}, indent=2))
    if not result["pass"]:
        sys.exit(1)

if __name__ == "__main__":
    main()
