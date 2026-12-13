#!/usr/bin/env python3
"""Install the fixed QTest compute fixture into an exact Tegra QEMU checkout."""

import argparse
import hashlib
from pathlib import Path
import subprocess


DONOR_REVISION = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
UNPATCHED_GPU_SHA256 = "4d3229987dc395123b1a38adc750f826b01b90338d15ec77f2eae2690381fb69"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("donor", type=Path)
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "-C", str(args.donor), "rev-parse", "HEAD"], text=True).strip()
    if revision != DONOR_REVISION:
        raise RuntimeError("unexpected Tegra QEMU source revision")
    status = subprocess.check_output(["git", "-C", str(args.donor), "status", "--porcelain", "--untracked-files=all"])
    if status:
        raise RuntimeError("expected a clean disposable Tegra QEMU checkout")
    device = args.donor / "hw/arm/tegra2/ahb/gpu/gpu.c"
    original = device.read_bytes()
    if hashlib.sha256(original).hexdigest() != UNPATCHED_GPU_SHA256:
        raise RuntimeError("unexpected Tegra GPU source content or already prepared checkout")

    replacements = (
        ("static MemTxResult tegra_gpu_parse_gpfifo_cmds(",
         '#include "cre_pcas_fixture.inc"\n\nstatic MemTxResult tegra_gpu_parse_gpfifo_cmds('),
        ("    size_t argscount=0;\n",
         '    size_t argscount=0;\n    unsigned int cre_pcas_phase = 0;\n'
         '    bool cre_pcas_enabled = qtest_driver() && !runstate_is_running() &&\n'
         '                            g_strcmp0(g_getenv("CRE_GPU_COMPUTE_FIXTURE"), "1") == 0;\n'),
        ("        res = tegra_gpu_parse_pb_cmd(s,\n",
         "        if (cre_pcas_enabled) {\n"
         "            cre_pcas_observe_packet(s, &cre_pcas_phase, cmdhdr, gpfifo_args,\n"
         "                                    argscount, pdb, big_page_size);\n"
         "        }\n\n        res = tegra_gpu_parse_pb_cmd(s,\n"),
    )
    patched = original.decode()
    for old, new in replacements:
        if patched.count(old) != 1:
            raise RuntimeError("fixture patch anchor mismatch")
        patched = patched.replace(old, new)
    fixture = Path(__file__).with_name("pcas_fixture.inc").read_bytes()
    with device.with_name("cre_pcas_fixture.inc").open("xb") as output:
        output.write(fixture)
    device.write_bytes(patched.encode())
    print(f"gpu.c sha256={hashlib.sha256(patched.encode()).hexdigest()}")
    print(f"cre_pcas_fixture.inc sha256={hashlib.sha256(fixture).hexdigest()}")


if __name__ == "__main__":
    main()
