#!/usr/bin/env python3
"""Native no-firmware Tegra X1 QEMU fork qualification on a disposable runner."""
import hashlib
import json
import pathlib
import re
import selectors
import subprocess
import sys

SOURCE = "yellows8/tegra_qemu"
REVISION = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
QEMU = pathlib.Path("donor/build/qemu-system-aarch64")
OUT = pathlib.Path("out")

def capture(*args, timeout=20):
    p = subprocess.run([str(x) for x in args], capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f"process exit {p.returncode}: " + p.stderr[-1200:])
    return p.stdout

def probe(mib):
    cmd = [str(QEMU), "-machine", "tegrax1", "-m", str(mib),
           "-nodefaults", "-display", "none", "-monitor", "none",
           "-serial", "none", "-audio", "driver=none", "-S", "-qtest", "stdio"]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    records, lines = [], []
    exited_before_cleanup = None
    try:
        for request in ("readl 0x70006014", "writel 0x70006004 0x00000001",
                        "readl 0x70006004"):
            if proc.poll() is not None:
                raise RuntimeError(f"tegrax1 process terminated before request: {proc.returncode}")
            proc.stdin.write(request + "\n")
            proc.stdin.flush()
            for attempt in range(8):
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    if not sel.select(timeout=12):
                        raise RuntimeError(f"qtest timeout command={request} child={proc.poll()}")
                raw = proc.stdout.readline()
                lines.append({"request": request, "line": repr(raw)})
                if raw == "":
                    raise RuntimeError(f"qtest EOF command={request} child_exit={proc.poll()}")
                response = raw.strip()
                if not response:
                    continue
                if not response.startswith("OK"):
                    raise RuntimeError(f"qtest non-OK command={request}: {response[:300]}")
                records.append({"command": request, "response": response})
                break
            else:
                raise RuntimeError("qtest produced only empty lines for " + request)
    finally:
        exited_before_cleanup = proc.poll()
        if exited_before_cleanup is None:
            proc.terminate()
        try:
            _, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate(timeout=5)
        (OUT / f"qemu-stderr-{mib}.txt").write_text(err[-16000:])
        (OUT / f"qtest-{mib}-trace.json").write_text(json.dumps({
            "command": cmd, "lines": lines,
            "exited_before_cleanup": exited_before_cleanup,
            "final_returncode": proc.returncode,
            "stderr_tail": err[-1000:]
        }, indent=2) + "\n")
    if len(records) != 3 or not re.search("0x[0-9a-fA-F]+", records[0]["response"]):
        raise RuntimeError("No real MMIO read response on T210 UART status register")
    return records

def main():
    OUT.mkdir(exist_ok=True)
    version = capture(QEMU, "--version").splitlines()[0]
    machines = capture(QEMU, "-machine", "help")
    candidates = [ln.strip() for ln in machines.splitlines() if "tegra" in ln.lower()]
    found = {"tegrax1": any(re.match(r"tegrax1\s", ln) for ln in candidates),
             "tegrax1plus": any(re.match(r"tegrax1plus\s", ln) for ln in candidates)}
    verdict = {
        "schema": "cre.jfl.native-tegra-qemu/1",
        "source": SOURCE, "revision": REVISION, "qemu_version": version,
        "machine_lines": candidates, "machine_presence": found,
        "fidelity": "F1_EXECUTED_MODEL_ONLY_NO_PHYSICAL_CORRELATION",
        "firmware_execution": False, "physical_firmware_loadability": False,
        "proprietary_firmware_or_secrets_loaded": False,
        "qtest": [], "error": None, "pass": False
    }
    try:
        if not all(found.values()):
            raise RuntimeError("Expected donor tegrax1 and tegrax1plus machine types absent")
        for mib in (1024, 4096):
            try:
                verdict["qtest"] = probe(mib)
                verdict["memory_mib"] = mib
                break
            except Exception as err:
                verdict.setdefault("attempts", []).append({"memory_mib": mib, "error": str(err)})
        if not verdict["qtest"]:
            raise RuntimeError("No Tegra X1 qtest MMIO proof under available memory sizes")
        verdict["pass"] = True
    except Exception as err:
        verdict["error"] = str(err)
    finally:
        (OUT / "verdict.json").write_text(json.dumps(verdict, indent=2) + "\n")
        print(json.dumps(verdict, indent=2))
    if not verdict["pass"]:
        sys.exit(1)

if __name__ == "__main__":
    main()
