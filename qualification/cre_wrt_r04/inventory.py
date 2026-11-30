#!/usr/bin/env python3
"""Reproducible source-derived virtual-motherboard inventory; no target effects."""
import hashlib
import base64
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import urllib.error
import urllib.request

TAG = "v6.12"
BASE = f"https://raw.githubusercontent.com/torvalds/linux/{TAG}/"
TOP = "arch/arm/boot/dts/marvell/armada-385-linksys-rango.dts"
ROOT = Path(os.getenv("CRE_BOARD_WORK", "/tmp/cre-wrt-r04"))
SOURCE = ROOT / "linux"
EVIDENCE = ROOT / "evidence"
SOURCE.mkdir(parents=True, exist_ok=True)
EVIDENCE.mkdir(parents=True, exist_ok=True)
MAX_SOURCE_FILES = 60
included = {}
pattern = re.compile(r'^\s*(?:#include\s+[<"]([^>"]+)[>"]|/include/\s+"([^"]+)")', re.M)
results = {"schema": "cre-virtual-motherboard-source-v1", "board": "linksys,rango",
           "kernel_ref": TAG, "source_root": BASE, "firmware_run": False,
           "qemu_board_emulated": False, "native_cre_runtime_connected": False,
           "devices": [], "source_files": [], "verdict": "NOT_RUN"}

def fetch(path):
    if len(included) >= MAX_SOURCE_FILES:
        raise ValueError("source file limit exceeded")
    if path in included:
        return
    if path.startswith("/") or ".." in PurePosixPath(path).parts or not path.startswith(("arch/arm/boot/dts/", "include/dt-bindings/")):
        raise ValueError(f"rejected include path {path}")
    url = BASE + path
    api = f"https://api.github.com/repos/torvalds/linux/contents/{path}?ref={TAG}"
    headers = {"User-Agent": "CRE-WRT-public-board-inventory", "Accept": "application/vnd.github+json"}
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    with urllib.request.urlopen(urllib.request.Request(api, headers=headers), timeout=35) as r:
        response = json.loads(r.read(900000))
    if response.get("encoding") != "base64" or not isinstance(response.get("content"), str):
        raise ValueError("source API did not return base64 content")
    data = base64.b64decode(response["content"], validate=False)
    if len(data) > 512000:
        raise ValueError("oversized source")
    dest = SOURCE / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    included[path] = hashlib.sha256(data).hexdigest()
    if path.endswith((".dts", ".dtsi", ".h")):
        text = data.decode("utf-8")
        for m in pattern.finditer(text):
            name = m.group(1) or m.group(2)
            if name.startswith("dt-bindings/"):
                child = "include/" + name
            else:
                child = str(PurePosixPath(path).parent / name)
            # Normalize harmless relative paths strictly.
            parts = []
            for p in child.split("/"):
                if p == "..":
                    if not parts: raise ValueError("out-of-root include")
                    parts.pop()
                elif p not in (".", ""):
                    parts.append(p)
            fetch("/".join(parts))

def tool(command, check=True):
    return subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=90, check=check)

def prop(node, key, as_type=None):
    cmd = ["fdtget"]
    if as_type:
        cmd += ["-t", as_type]
    cmd += [str(ROOT / "board.dtb"), node, key]
    proc = tool(cmd, check=False)
    return proc.stdout.strip() if proc.returncode == 0 else None

def list_nodes(parent):
    proc = tool(["fdtget", "-l", str(ROOT / "board.dtb"), parent], check=False)
    if proc.returncode:
        return []
    return [x for x in proc.stdout.splitlines() if x.strip()]

def walk(node, parent_status="okay"):
    status = prop(node, "status")
    effective = "disabled" if status == "disabled" or parent_status == "disabled" else (status or "okay")
    compatible = prop(node, "compatible") or ""
    if compatible:
        compatibles = compatible.split()
        # Categorize using source compatibility strings. These are class hints,
        # NOT claims of an existing QEMU implementation.
        signals = " ".join(compatibles)
        categories = {
            "ethernet": ("ethernet", "mv643", "mv88e6", "switch", "mdio"),
            "serial": ("uart", "serial", "ns16550"),
            "gpio": ("gpio",),
            "i2c": ("i2c", "pca963", "tmp421", "pca95", "lm75"),
            "storage": ("nand", "sata", "ahci", "mtd"),
            "bus": ("pcie", "pci", "sdhci", "sdio", "usb", "xhci", "ehci"),
            "time_irq": ("timer", "watchdog", "rtc", "interrupt"),
            "clock_reset": ("clock", "reset", "pinctrl"),
            "crypto_dma": ("crypto", "cesa", "xor", "dma"),
        }
        kind = next((cat for cat, needles in categories.items() if any(n in signals.lower() for n in needles)), "other")
        entry = {"path": node, "compatible": compatibles, "status_effective": effective,
                 "class_hint": kind, "reg_cells_hex": prop(node, "reg", "x"),
                 "interrupt_cells_hex": prop(node, "interrupts", "x"),
                 "clocks_cells_hex": prop(node, "clocks", "x"),
                 "qemu_model_verified": False,
                 "fidelity": "F0_SOURCE_INVENTORY_ONLY"}
        results["devices"].append(entry)
    for child in list_nodes(node):
        walk(("/" if node == "/" else node + "/") + child, effective)

try:
    fetch(TOP)
    pre = tool(["cpp", "-nostdinc", "-undef", "-D__DTS__", "-x", "assembler-with-cpp",
                "-I", str(SOURCE / "arch/arm/boot/dts/marvell"),
                "-I", str(SOURCE / "include"), str(SOURCE / TOP)])
    (ROOT / "board.preprocessed.dts").write_text(pre.stdout)
    build = tool(["dtc", "-I", "dts", "-O", "dtb", "-o", str(ROOT / "board.dtb"), str(ROOT / "board.preprocessed.dts")], check=False)
    results["dtc_warnings_tail"] = build.stderr[-1600:]
    if build.returncode:
        raise RuntimeError(f"dtc exit {build.returncode}: {build.stderr[-900:]}")
    results["dtb_sha256"] = hashlib.sha256((ROOT / "board.dtb").read_bytes()).hexdigest()
    results["source_files"] = [{"path": p, "sha256": h} for p,h in sorted(included.items())]
    walk("/")
    results["counts"] = {"total_compatible_nodes": len(results["devices"]),
                         "enabled": sum(d["status_effective"] != "disabled" for d in results["devices"]),
                         "disabled": sum(d["status_effective"] == "disabled" for d in results["devices"])}
    results["verdict"] = "PASS_SOURCE_DTB_INVENTORY_ONLY" if results["counts"]["total_compatible_nodes"] > 30 else "FAIL_TOO_FEW_NODES"
except Exception as e:
    results["verdict"] = "FAIL_SOURCE_OR_COMPILE"
    results["error"] = {"type": type(e).__name__, "detail": str(e)[:1800]}
finally:
    (EVIDENCE / "virtual-motherboard.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"verdict": results["verdict"], "counts": results.get("counts"), "source_count": len(included), "error": results.get("error")}))
sys.exit(0 if results["verdict"] == "PASS_SOURCE_DTB_INVENTORY_ONLY" else 1)
