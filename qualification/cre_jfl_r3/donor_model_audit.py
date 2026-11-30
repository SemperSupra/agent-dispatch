#!/usr/bin/env python3
"""Exact-source inventory of Tegra X1 QEMU donor device models, not fidelity."""
import hashlib
import json
import pathlib
import re
import subprocess

SOURCE = "yellows8/tegra_qemu"
EXPECTED = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
BASE = pathlib.Path("donor/hw/arm/tegra2")
TARGETS = [
    "apb/uart/uart.c",
    "ppsb/car/car.c",
    "apb/i2c/i2c.c",
    "apb/spi/spi.c",
    "apb/se/se.c",
    "ahb/host1x/modules/tsec/tsec.c",
    "ahb/usb/xusb.c",
    "ahb/host1x/modules/dummy/dummy_host1x.c",
]

def main():
    head = subprocess.check_output(["git", "-C", "donor", "rev-parse", "HEAD"], text=True).strip()
    if head != EXPECTED:
        raise RuntimeError("Donor SHA changed; no implicit source updates")
    models = []
    for rel in TARGETS:
        path = BASE / rel
        raw = path.read_bytes()
        source = raw.decode("utf-8", errors="replace")
        names = sorted(set(re.findall(r'#define\s+TYPE_TEGRA_\w+\s+"([^"]+)"', source)))
        models.append({
            "file": str(path.relative_to("donor")),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
            "qom_type_names": names,
            "license_header_looks_gpl": "GNU General Public License" in source[:1400],
            "memory_region_io_calls": source.count("memory_region_init_io("),
            "sysbus_irq_declarations": source.count("sysbus_init_irq("),
            "qemu_irq_mentions": source.count("qemu_irq"),
            "source_role": "placeholder-named" if "dummy" in rel else "candidate-model",
            "tested_in_qemu": False,
            "tested_on_physical_jetson": False
        })
    negative = not (BASE / "apb/uart/not-a-real-model.c").exists()
    success = len(models) == len(TARGETS) and all(x["sha256"] and x["license_header_looks_gpl"] for x in models) and negative
    verdict = {
        "schema": "cre.jfl.donor-model-census/1",
        "upstream": SOURCE,
        "exact_revision": head,
        "fidelity": "F0_DONOR_SOURCE_ONLY",
        "models": models,
        "negative_nonexistent_file": negative,
        "all_files_have_gpl_header": all(x["license_header_looks_gpl"] for x in models),
        "pass": success,
        "warning": "QOM names and MMIO source calls are candidates only. Does not prove supported boot, firmware execution, DMA/interrupt correctness or licensing of other files."
    }
    out = pathlib.Path("out")
    out.mkdir(exist_ok=True)
    (out / "model-candidates.json").write_text(json.dumps(verdict, indent=2) + "\n")
    print(json.dumps({"pass": success, "exact_revision": head,
                      "source_files": len(models), "qom_types": sum(len(x["qom_type_names"]) for x in models),
                      "placeholder_named": sum(x["source_role"] == "placeholder-named" for x in models),
                      "fidelity": verdict["fidelity"]}, sort_keys=True))
    if not success:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
