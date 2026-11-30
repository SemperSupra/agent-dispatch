#!/usr/bin/env python3
"""NVDLA open virtual-platform corpus inventory. SOURCE ONLY, no Xavier parity."""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess

PINS = {
    "vp": "f7ce663b95adf4f381de186b665becae28df26ed",
    "hw": "8e06b1b9d85aab65b40d43d08eec5ea4681ff715",
    "sw": "79538ba1b52b040a4a4645f630e457fa01839e90",
}
KEYWORDS = ("systemc", "tlm", "qemu", "cmod", "rtl", "register", "engine", "license", "cmake", "verif", "kernel", "linux", "dma")
def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()
def read(root, name):
    return subprocess.check_output(["git", "-C", str(root), "show", "HEAD:" + name])
def main(role, root, output):
    root, output = pathlib.Path(root), pathlib.Path(output)
    output.mkdir(exist_ok=True)
    actual = git(root, "rev-parse", "HEAD")
    expected = PINS[role]
    if actual != expected:
        raise RuntimeError(f"Unexpected {role} revision {actual}, expected {expected}")
    names = git(root, "ls-tree", "-r", "--name-only", "HEAD").splitlines()
    if "LICENSE" not in names:
        raise RuntimeError("Missing top-level source license")
    lic = read(root, "LICENSE")
    candidates = [n for n in names if any(k in n.lower() for k in KEYWORDS)]
    if not candidates:
        raise RuntimeError("No candidate files")
    if any(n == "definitely-absent-virtual-chip.bin" for n in names):
        raise RuntimeError("Negative absent-file control failed")
    text = lic[:600].decode("utf-8", "replace")
    license_type = ("NVIDIA Open NVDLA License" if "NVIDIA Open NVDLA License" in text
                    else "BSD 3-Clause" if "BSD 3-Clause" in text
                    else "UNKNOWN_MANUAL_REVIEW")
    deps = {}
    if role == "vp" and "CMakeLists.txt" in names:
        cmake = read(root, "CMakeLists.txt").decode("utf-8", "replace")
        for k in ("SystemC", "TLM", "Lua", "NvdlaCmod", "AWSSDK"):
            deps[k] = bool(re.search(r"find_package\s*\(\s*" + k + r"\b", cmake))
    record = {
        "schema": "cre.jfl.nvdla-source-audit/1", "project": "nvdla/" + role,
        "source_sha": actual, "license_root_sha256": hashlib.sha256(lic).hexdigest(),
        "license_evidence": license_type,
        "candidate_path_count": len(candidates), "total_path_count": len(names),
        "candidate_paths": candidates[:200],
        "detected_build_dependencies": deps,
        "negative_absent_file": True,
        "fidelity": "F0_SOURCE_ONLY",
        "xavier_dla_hardware_equivalence_verified": False,
        "native_simulator_built": False, "firmware_executed": False,
        "note": "NVDLA open reference design is not necessarily the actual Xavier DLA implementation. Source presence cannot demonstrate accelerator emulation or license compatibility."
    }
    (output / "verdict.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    md = ["# NVDLA " + role + " source compatibility inventory", "",
          "Revision: " + actual, "",
          "License header: " + license_type, "",
          "Candidate paths: " + str(len(candidates)), "",
          "No native build, workload, firmware or Xavier hardware equivalence tested.", "",
          "Build dependencies found: " + ", ".join(k for k,v in deps.items() if v) if deps else "Build dependency scan not applicable", ""]
    (output / "README.md").write_text("\n".join(md))
    print(json.dumps({k:record[k] for k in ("project","source_sha","license_evidence","candidate_path_count","fidelity")}, sort_keys=True))
if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("role", choices=sorted(PINS))
    p.add_argument("source")
    p.add_argument("out")
    a = p.parse_args()
    main(a.role,a.source,a.out)
