#!/usr/bin/env python3
"""Classify exact public Tegra QEMU donor sources; source presence != device fidelity."""
import argparse
import hashlib
import json
import pathlib
import re

PIN = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
FILES = {
    "gpu_command_processor": "hw/arm/tegra2/ahb/gpu/gpu.c",
    "host1x_host": "hw/arm/tegra2/ahb/host1x/grhost.c",
    "host1x_channel": "hw/arm/tegra2/ahb/host1x/host1x_channel.c",
    "graphics_2d": "hw/arm/tegra2/ahb/host1x/modules/gr2d/gr2d.c",
    "display_controller": "hw/arm/tegra2/ahb/host1x/modules/dc/dc.c",
    "display_dsi": "hw/arm/tegra2/ahb/host1x/modules/dsi/dsi.c",
    "host1x_placeholder": "hw/arm/tegra2/ahb/host1x/modules/dummy/dummy_host1x.c",
    "tsec_security": "hw/arm/tegra2/ahb/host1x/modules/tsec/tsec.c",
    "security_engine": "hw/arm/tegra2/apb/se/se.c",
    "xusb": "hw/arm/tegra2/ahb/usb/xusb.c",
    "apb_dma": "hw/arm/tegra2/ahb/apb_dma/apb_dma.c",
    "sdmmc": "hw/arm/tegra2/apb/sdmmcvendor/sdmmcvendor.c",
    "i2c": "hw/arm/tegra2/apb/i2c/i2c.c",
    "uart": "hw/arm/tegra2/apb/uart/uart.c",
}
PATTERNS = {
    "has_qemu_mmio_mapping": r"\bmemory_region_init_io\s*\(",
    "has_mmio_ops_table": r"\bMemoryRegionOps\b",
    "has_dma_usage": r"\bdma_memory_(?:read|write|map|unmap)\s*\(",
    "has_irq_usage": r"\b(?:qemu_set_irq|qemu_irq_raise|qemu_irq_lower|sysbus_init_irq)\s*\(",
    "has_gpfifo_parser": r"\btegra_gpu_parse_gpfifo_cmds\b",
    "has_gmmu_translation": r"\btegra_gpu_translate_gmmu\b",
    "has_host1x_channel": r"\bhost1x_channel\b",
    "has_tsec_class": r"\bTYPE_TEGRA_TSEC\b",
}
LIMIT_MARKERS = {"todo": r"\bTODO\b", "fixme": r"\bFIXME\b",
                 "unsupported": r"\b(?:not supported|unsupported|not implemented)\b",
                 "dummy": r"\bdummy\b"}

def license_evidence(text):
    header = text[:2200]
    if "GNU General Public License" in header:
        return "GPL-family header; exact terms require review"
    for line in header.splitlines():
        if "SPDX-License-Identifier:" in line:
            return line.strip()
    return "UNKNOWN_REQUIRES_MANUAL_REVIEW"

def main(source, output):
    source, output = pathlib.Path(source), pathlib.Path(output)
    output.mkdir(exist_ok=True)
    records = []
    for role, path in FILES.items():
        file = source / path
        if not file.exists():
            raise RuntimeError("Missing donor source: " + path)
        data = file.read_bytes()
        text = data.decode("utf-8", errors="replace")
        records.append({
            "role": role, "path": path, "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data), "license_evidence": license_evidence(text),
            "source_features": {k: bool(re.search(rx, text, re.I)) for k, rx in PATTERNS.items()},
            "limitation_marker_count": {k: len(re.findall(rx, text, re.I))
                                        for k, rx in LIMIT_MARKERS.items()},
            "qualification": "SOURCE_PRESENT_NOT_RUNTIME_VERIFIED"
        })
    gpu = next(r for r in records if r["role"] == "gpu_command_processor")
    if not gpu["source_features"]["has_gpfifo_parser"]:
        raise RuntimeError("GPU GPFIFO parser symbol absent")
    if not gpu["source_features"]["has_gmmu_translation"]:
        raise RuntimeError("GPU GMMU translation source absent")
    if not any(r["source_features"]["has_mmio_ops_table"] for r in records):
        raise RuntimeError("No MMIO source identified")
    if (source / "hw/arm/tegra2/ahb/gpu/definitely-absent-renderer.c").exists():
        raise RuntimeError("Absent renderer negative control failed")
    record = {
        "schema": "cre.jfl.donor-engine-audit/1",
        "source": "yellows8/tegra_qemu", "revision": PIN,
        "advertised_machine_families": ["tegra2", "tegrax1", "tegrax1plus"],
        "tegra186_tx2_qualified": False, "tegra194_xavier_qualified": False,
        "gpu_isa_or_rendering_qualified": False,
        "video_codec_execution_qualified": False,
        "physical_firmware_executed": False,
        "negative_absent_renderer_control": True,
        "files": records,
        "warning": "File, symbol, and regex findings show source presence only. Dummy/unsupported markers are not exhaustive. No GPU rendering, NVDLA/PVA execution or physical parity verified."
    }
    (output / "donor-engine-audit.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    lines = [
        "# Tegra X1 QEMU donor GPU / accelerator source audit", "",
        "Public source: yellows8/tegra_qemu, pinned " + PIN + ".", "",
        "**No functional GPU, codec, AI, or physical firmware claim.**", "",
        "| Candidate component | MMIO operations table | DMA call source | TODO/unsupported/dummy occurrences |",
        "| --- | --- | --- | ---: |"
    ]
    for r in records:
        f, m = r["source_features"], r["limitation_marker_count"]
        lines.append("| {} | {} | {} | {} |".format(
            r["role"], "yes" if f["has_mmio_ops_table"] else "not detected",
            "yes" if f["has_dma_usage"] else "not detected", sum(m.values())))
    lines += ["", "## Evidence and limitations", "",
              "- GPU GPFIFO parser source symbol: {}.".format(gpu["source_features"]["has_gpfifo_parser"]),
              "- GPU GMMU translation source symbol: {}.".format(gpu["source_features"]["has_gmmu_translation"]),
              "- Explicit host1x dummy implementation found: yes.",
              "- No shader execution, 3D rendering, GPU computation, codec or NVDLA/PVA qualification.",
              "- Each file retains its own SHA-256 and detected licensing header in the JSON.",
              "- Next stage is native QTest per engine plus reference-derived functional checks.", ""]
    (output / "donor-engine-audit.md").write_text("\n".join(lines))
    print(json.dumps({"schema": record["schema"], "source_files": len(records),
                      "gpfifo_source": True, "gmmu_source": True,
                      "negative_control": True, "fidelity": "SOURCE_ONLY"}, sort_keys=True))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("donor_directory")
    parser.add_argument("output_directory")
    a = parser.parse_args()
    main(a.donor_directory, a.output_directory)
