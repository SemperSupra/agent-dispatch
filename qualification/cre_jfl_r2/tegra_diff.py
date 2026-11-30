#!/usr/bin/env python3
"""Bounded, public-source-only Tegra210 DTB inventory and TX1/Nano comparison."""
import hashlib
import json
import pathlib
import subprocess
import sys

TX1 = "tegra210-p2371-2180"
NANO = "tegra210-p3450-0000"
PROPS = ("compatible", "status", "reg", "reg-shift", "interrupts", "clocks", "resets", "dmas")

def fdt(dtb, *args):
    return subprocess.run(["fdtget", *args], capture_output=True, text=True, check=False)

def prop(dtb, node, key):
    r = fdt(dtb, str(dtb), node, key)
    return r.stdout.strip() if r.returncode == 0 else None

def walk(dtb, node="/"):
    values = {k: prop(dtb, node, k) for k in PROPS}
    if values["compatible"]:
        yield {"path": node, "compatible": values["compatible"].split(),
               "local_status": values["status"] or "unspecified",
               "raw_reg_cells": values["reg"],
               "raw_irq_cells": values["interrupts"],
               "reg_shift": values["reg-shift"],
               "has_clocks": values["clocks"] is not None,
               "has_resets": values["resets"] is not None,
               "has_dmas": values["dmas"] is not None}
    listing = fdt(dtb, "-l", str(dtb), node)
    if listing.returncode != 0:
        raise RuntimeError("Unable to enumerate " + node + ": " + listing.stderr)
    for child in listing.stdout.splitlines():
        yield from walk(dtb, node.rstrip("/") + "/" + child)

def main(directory):
    directory = pathlib.Path(directory)
    boards = {}
    for dtb in sorted(directory.glob("tegra210-*.dtb")):
        boards[dtb.stem] = {
            "sha256": hashlib.sha256(dtb.read_bytes()).hexdigest(),
            "nodes": list(walk(dtb))
        }
    if TX1 not in boards or NANO not in boards:
        raise RuntimeError("Required TX1/Nano reference boards absent")
    if len(boards) != 6:
        raise RuntimeError("Expected six Linux v6.12 Tegra210 board DTBs")
    left = {n["path"]: n for n in boards[TX1]["nodes"]}
    right = {n["path"]: n for n in boards[NANO]["nodes"]}
    shared = sorted(
        p for p in left.keys() & right.keys()
        if left[p]["compatible"] == right[p]["compatible"]
    )
    tx1_only = sorted(left.keys() - right.keys())
    nano_only = sorted(right.keys() - left.keys())
    uart = {}
    for board, nodes in [(TX1, left), (NANO, right)]:
        uart[board] = [
            n for n in nodes.values()
            if "nvidia,tegra210-uart" in n["compatible"]
        ]
        if not uart[board]:
            raise RuntimeError("No Tegra210 UART compatible on " + board)
    missing = fdt(directory / (TX1 + ".dtb"),
                  str(directory / (TX1 + ".dtb")), "/no-such-controller@0", "compatible")
    if missing.returncode == 0:
        raise RuntimeError("Absent-node negative control unexpectedly succeeded")
    result = {
        "schema": "cre.jfl.t210.board-diff/1",
        "fidelity": "F0_DTB_DESCRIPTION_ONLY",
        "linux_source_tag": "v6.12",
        "linux_source_commit": "adc218676eef25575469234709c2d87185ca223a",
        "target_boards": {"tx1": TX1, "nano": NANO},
        "board_nodes": {k: len(v["nodes"]) for k, v in boards.items()},
        "matching_path_and_compatible": shared,
        "tx1_only_paths": tx1_only,
        "nano_only_paths": nano_only,
        "uart_candidates": uart,
        "negative_control": True,
        "qemu_model_verified": False,
        "physical_board_observed": False,
        "firmware_executed": False,
        "caveat": "DTB reports configuration only; no inferred MMIO semantics, register emulation, physical board behavior or GPU firmware capability."
    }
    out = directory / "tx1-nano-diff.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({
        "schema": result["schema"],
        "shared_paths_same_compatible": len(shared),
        "tx1_only": len(tx1_only),
        "nano_only": len(nano_only),
        "uart_count": {k: len(v) for k, v in uart.items()},
        "negative_control": True,
        "fidelity": result["fidelity"]
    }, sort_keys=True))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: tegra_diff.py <compiled-dtb-directory>")
    main(sys.argv[1])
