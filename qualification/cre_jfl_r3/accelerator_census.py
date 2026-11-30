#!/usr/bin/env python3
"""Public-source-only SoC accelerator/device-interface DTB evidence.

No guessed register semantics; disabled nodes are retained; F0 source data only.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import re
import subprocess
import sys

SOCS = ("tegra210", "tegra186", "tegra194")
# Labels are investigative categories, not guarantees of working hardware.
RULES = {
    "gpu_3d": (r"(?:^|/)gpu@", r"nvidia,(?:gm20b|gp10b|gv11b|gk20a|tegra[0-9]+-gpu)"),
    "host1x": (r"(?:^|/)host1x@", r"nvidia,tegra[0-9]+-host1x"),
    "graphics_2d": (r"(?:^|/)gr2d@", r"nvidia,tegra[0-9]+-gr2d"),
    "display": (r"(?:^|/)(?:display|dc|sor|hdmi|dsi|dpaux)@", r"nvidia,tegra[0-9]+-(?:dc|display|hdmi|sor|dsi|dpaux)"),
    "video_decode": (r"(?:^|/)nvdec@", r"nvidia,tegra[0-9]+-nvdec"),
    "video_encode": (r"(?:^|/)nvenc@", r"nvidia,tegra[0-9]+-nvenc"),
    "jpeg": (r"(?:^|/)nvjpg@", r"nvidia,tegra[0-9]+-nvjpg"),
    "video_compositor": (r"(?:^|/)vic@", r"nvidia,tegra[0-9]+-vic"),
    "security_tsec": (r"(?:^|/)tsec@", r"nvidia,tegra[0-9]+-tsec"),
    "security_engine": (r"(?:^|/)(?:se|security-engine)@", r"nvidia,tegra[0-9]+-se"),
    "power_bpmp": (r"(?:^|/)bpmp(?:@|$)", r"nvidia,tegra[0-9]+-bpmp"),
    "dla": (r"(?:^|/)(?:nvdla|dla)@", r"nvidia,tegra[0-9]+-(?:nvdla|dla)"),
    "pva": (r"(?:^|/)pva@", r"nvidia,tegra[0-9]+-pva"),
    "vision_camera": (r"(?:^|/)(?:vi|isp|csi|nvcsi)@", r"nvidia,tegra[0-9]+-(?:vi|isp|csi|nvcsi)"),
    "xusb": (r"(?:^|/)(?:xusb|usb|padctl)@", r"nvidia,tegra[0-9]+-(?:xusb|usb|padctl)"),
    "dma": (r"(?:^|/)(?:dma|apbdma|adma)@", r"nvidia,tegra[0-9]+-(?:apbdma|adma|dma)"),
    "iommu": (r"(?:^|/)(?:smmu|iommu)@", r"nvidia,tegra[0-9]+-(?:smmu|iommu)"),
    "storage": (r"(?:^|/)(?:sdhci|sdmmc|sata|pcie|ufs)@", r"nvidia,tegra[0-9]+-(?:sdhci|sdmmc|sata|pcie|ufs)"),
    "ethernet": (r"(?:^|/)(?:ethernet|eqos)@", r"nvidia,tegra[0-9]+-(?:ethernet|eqos)")
}

def classify(path, compatibles):
    joined = " ".join(compatibles)
    # Match only the local node name, not ancestors (host1x/xusb would swallow descendants).
    local_name = path.rsplit("/", 1)[-1]
    result = []
    for category, (name_regex, compatible_regex) in RULES.items():
        if re.search(name_regex, local_name, re.I) or re.search(compatible_regex, joined, re.I):
            result.append(category)
    return result

def fdt(*args):
    return subprocess.run(["fdtget", *[str(a) for a in args]],
                          capture_output=True, text=True, check=False)

def value(dtb, node, prop):
    result = fdt(dtb, node, prop)
    return result.stdout.strip() if result.returncode == 0 else None

def walk(dtb, node="/", parent_enabled=True):
    # A locally enabled child of a disabled parent is still not operational.
    status = value(dtb, node, "status")
    enabled = parent_enabled and status not in ("disabled", "reserved", "fail", "failed")
    compatibles = (value(dtb, node, "compatible") or "").split()
    categories = classify(node, compatibles)
    if categories:
        yield {
            "path": node, "categories": categories, "compatible": compatibles,
            "local_status": status or "unspecified", "effective_enabled": enabled,
            "raw_reg_cells": value(dtb, node, "reg"),
            "raw_interrupt_cells": value(dtb, node, "interrupts"),
            "has_clocks": value(dtb, node, "clocks") is not None,
            "has_resets": value(dtb, node, "resets") is not None,
            "has_dmas": value(dtb, node, "dmas") is not None,
            "has_iommus": value(dtb, node, "iommus") is not None,
        }
    listing = fdt("-l", dtb, node)
    if listing.returncode:
        raise RuntimeError("DTB traversal failed at " + node + ": " + listing.stderr)
    for child in listing.stdout.splitlines():
        yield from walk(dtb, node.rstrip("/") + "/" + child, enabled)

def main(input_dir):
    assert classify("/gpu@57000000", ["nvidia,gm20b"]) == ["gpu_3d"], "GPU positive control"
    assert classify("/serial@70006000", ["nvidia,tegra210-uart"]) == [], "UART negative control"
    assert classify("/host1x@50000000/serial@70006000", ["nvidia,tegra210-uart"]) == [], "No ancestor leakage"
    assert "host1x" in classify("/host1x@50000000", ["nvidia,tegra210-host1x"])
    input_dir = pathlib.Path(input_dir)
    boards, summary = {}, collections.Counter()
    for dtb in sorted(input_dir.glob("tegra*.dtb")):
        soc = dtb.stem.split("-")[0]
        if soc not in SOCS:
            continue
        nodes = list(walk(dtb))
        groups = collections.Counter(k for n in nodes for k in n["categories"])
        boards[dtb.stem] = {
            "soc": soc, "dtb_sha256": hashlib.sha256(dtb.read_bytes()).hexdigest(),
            "device_nodes": nodes, "category_counts": dict(sorted(groups.items()))
        }
        summary[soc] += 1
    if any(summary[soc] < 1 for soc in SOCS):
        raise RuntimeError("Expected all T210/T186/T194 families compiled, found " + str(summary))
    if not any(n["categories"] for b in boards.values() for n in b["device_nodes"]):
        raise RuntimeError("No candidate interfaces found")
    record = {
        "schema": "cre.jfl.accelerator-census/1",
        "source": "torvalds/linux", "tag": "v6.12",
        "commit": "adc218676eef25575469234709c2d87185ca223a",
        "fidelity": "F0_COMPILED_DEVICE_TREE_ONLY",
        "module_implementation_claim": False,
        "gpu_rendering_emulated": False,
        "physical_device_observed": False,
        "board_count_by_soc": dict(sorted(summary.items())),
        "categories": sorted(RULES),
        "boards": boards,
        "positive_gpu_control": True,
        "positive_host1x_control": True,
        "negative_uart_control": True,
        "limits": "DTB compatible/status and raw encoded MMIO/IRQ cells only. Absence is not proof of absent silicon. Matching by path/compatible is a candidate, not a model or verified driver."
    }
    input_dir.joinpath("accelerator-census.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    md = ["# Tegra accelerator and interface census (F0)", "",
          "Public Linux v6.12 / adc218676eef25575469234709c2d87185ca223a.", "",
          "**Not evidence of GPU rendering, accelerator functionality, physical board access, or proprietary firmware execution.**", "",
          "| SoC | Board | Candidate device nodes | Category hits |",
          "| --- | --- | ---: | ---: |"]
    for name, board in sorted(boards.items()):
        md.append(f"| {board['soc']} | {name} | {len(board['device_nodes'])} | {sum(board['category_counts'].values())} |")
    md += ["", "## Per-SoC category occurrences (may overlap)", "",
           "| Category | Tegra210 | Tegra186 | Tegra194 |",
           "| --- | ---: | ---: | ---: |"]
    for key in sorted(RULES):
        counts = []
        for soc in SOCS:
            counts.append(sum(b["category_counts"].get(key, 0)
                              for b in boards.values() if b["soc"] == soc))
        md.append(f"| {key} | {counts[0]} | {counts[1]} | {counts[2]} |")
    md += ["", "Only device-tree topology is qualified. Disabled and inaccessible components may be present. Source-to-model mapping and runtime validation remain separate gates.", ""]
    input_dir.joinpath("accelerator-census.md").write_text("\n".join(md))
    print(json.dumps({"schema": record["schema"], "board_count_by_soc": record["board_count_by_soc"],
                      "total_candidate_nodes": sum(len(b["device_nodes"]) for b in boards.values()),
                      "controls": "PASS", "fidelity": record["fidelity"]}, sort_keys=True))

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("compiled_dtb_dir")
    main(ap.parse_args().compiled_dtb_dir)
