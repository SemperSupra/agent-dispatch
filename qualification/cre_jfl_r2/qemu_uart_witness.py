#!/usr/bin/env python3
"""Public QEMU MMIO witness: generic ARM virt versus Tegra210 UART requirements.

This is deliberately a gap measurement, not a Jetson machine implementation.
"""
import json
import pathlib
import re
import selectors
import subprocess
import sys

OUT = pathlib.Path("out")
QEMU = "qemu-system-aarch64"

def run(*args, timeout=30):
    p = subprocess.run(list(args), text=True, capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"Command failed {args}: exit={p.returncode} stderr={p.stderr[:900]}")
    return p.stdout

def qtest_uarta():
    cmd = [QEMU, "-machine", "virt", "-m", "128M", "-cpu", "cortex-a57",
           "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "none",
           "-S", "-qtest", "stdio"]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    responses = []
    try:
        if proc.poll() is not None:
            raise RuntimeError("QEMU terminated before qtest")
        for request in ["readl 0x09000018", "writel 0x09000030 0x00000301",
                        "readl 0x09000030"]:
            proc.stdin.write(request + "\n")
            proc.stdin.flush()
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                if not sel.select(timeout=8):
                    raise RuntimeError("QTest response timeout for: " + request)
            response = proc.stdout.readline().strip()
            if not response.startswith("OK"):
                raise RuntimeError("QTest command rejected: " + response)
            responses.append({"request": request, "response": response})
    finally:
        proc.terminate()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=5)
    if len(responses) != 3 or not re.search(r"0x[0-9a-fA-F]+", responses[0]["response"]):
        raise RuntimeError("No positive PL011 MMIO response")
    return responses

def main():
    OUT.mkdir(exist_ok=True)
    version = run(QEMU, "--version").splitlines()[0]
    machine_list = run(QEMU, "-machine", "help")
    device_list = run(QEMU, "-device", "help")
    # Dump the native QEMU-generated DTB for actual machine—not an invented model.
    run(QEMU, "-machine", "virt,dumpdtb=out/virt.dtb",
        "-m", "128M", "-cpu", "cortex-a57",
        "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none")
    dts = run("dtc", "-I", "dtb", "-O", "dts", "out/virt.dtb")
    (OUT / "virt.dts").write_text(dts)
    positive = "arm,pl011" in dts
    negative = "nvidia,tegra210-uart" not in dts and "serial@70006000" not in dts
    if not (positive and negative):
        raise RuntimeError("QEMU ARM virt UART model distinction was not observed")
    io = qtest_uarta()
    verdict = {
        "schema": "cre.jfl.qemu-uart-gap/1",
        "qemu_version": version,
        "machine": "virt (generic AArch64)",
        "source": "native Ubuntu public GitHub Actions qemu-system-aarch64",
        "qtest_mmio": io,
        "native_pl011": positive,
        "native_tegra210_uart": not negative,
        "serial_mm_donor_listed": "serial-mm" in device_list,
        "tegra_named_machine_lines": [ln.strip() for ln in machine_list.splitlines() if re.search(r"(?i)(?<![A-Za-z])tegra(?:[0-9]|x[0-9])", ln)],
        "tegra210_machine_named": bool(re.search(r"(?i)tegra(?:210|x1)", machine_list)),
        "fidelity": "F0_MODEL_GAP_WITH_NATIVE_QTEST_WITNESS",
        "tegra210_qemu_model_verified": False,
        "physical_firmware_executed": False,
        "negative_control_absent_tegra_uart": negative,
        "pass": positive and negative and len(io) == 3,
        "next": "Model Tegra210 8250 UART with regshift=2 and SoC-specific clocks/IRQ/DMA; map to real MMIO address on an explicit Tegra210 test machine, not generic virt."
    }
    (OUT / "verdict.json").write_text(json.dumps(verdict, indent=2) + "\n")
    print(json.dumps(verdict, indent=2))
    if not verdict["pass"]:
        sys.exit(1)

if __name__ == "__main__":
    main()
