#!/usr/bin/env python3
"""Provenance and licensed source-code evidence for Tegra firmware donors.

Read public source/license only. A Switch donor's source does NOT imply its
boot exploit, keys or electrical board configuration apply to a Jetson.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

SOURCES={
 "hekate":("CTCaer/hekate","8e1392df4569ac501a115867056b13c361429e9e","LICENSE"),
 "atmosphere":("Atmosphere-NX/Atmosphere","3e8915011e1de89f595462d929c1cc3294470896","LICENSE"),
 "edk2":("NVIDIA/edk2-nvidia","cb638768ec174bb2041f87569409c53e4af4292e","LICENSE"),
 "uboot":("u-boot/u-boot","5508406582f6f7120dce0c4b3059819a41788db2","Licenses/README")
}
TOKENS=re.compile(r"(?i)(tegra|t210|t186|t194|bpmp|sdram|soc/|nvidia|clock|/clk|/pmc|/car/|falcon|/gpu|/gr2d|/i2c|/uart|/spi|/sdmmc|/se/|/tsec|/boot|/usb|/reset)")
SRCCODE=re.compile(r"(?i)\.(?:c|cc|cpp|h|hpp|s|asm)$")
def git(root,*args):
    p=subprocess.run(["git","-C",str(root),*args],capture_output=True,check=False)
    if p.returncode:raise RuntimeError("git "+repr(args)+" failed "+p.stderr.decode("utf-8","replace")[-500:])
    return p.stdout
def sha(data):
    return hashlib.sha256(data).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--role",choices=SOURCES,required=True)
    p.add_argument("--root",required=True)
    p.add_argument("--out",required=True)
    args=p.parse_args()
    repo,pin,licensepath=SOURCES[args.role]
    root=pathlib.Path(args.root)
    out=pathlib.Path(args.out)
    out.mkdir(parents=True,exist_ok=True)
    actual=git(root,"rev-parse","HEAD").decode().strip()
    if actual!=pin:raise RuntimeError("unapproved revision "+actual)
    names=git(root,"ls-tree","-r","--name-only","HEAD").decode("utf-8","replace").splitlines()
    if licensepath not in names:raise RuntimeError("no source license at pinned commit")
    license_body=git(root,"show","HEAD:"+licensepath)
    license_text=license_body[:9000].decode("utf-8","replace")
    if args.role in ("hekate","atmosphere","uboot"):
        if "GNU GENERAL PUBLIC LICENSE" not in license_text and "GNU General Public" not in license_text:
            raise RuntimeError("expected GPL source notice absent")
        license_type="GPL-family; per-file exceptions to be reviewed"
    elif "SPDX-License-Identifier: BSD-2-Clause-Patent" in license_text:
        license_type="BSD-2-Clause-Patent"
    else:raise RuntimeError("Unexpected licensing of EDK2 donor")
    interesting=[name for name in names if TOKENS.search(name) and SRCCODE.search(name)]
    if len(interesting)<3:raise RuntimeError("no meaningful low-level source candidates")
    candidates=[]
    for name in interesting[:30]:
        b=git(root,"show","HEAD:"+name)
        candidates.append({
           "source_path":name,"bytes":len(b),"sha256":sha(b),
           "rights":"SOURCE_PRESENT_LICENSE_PER_FILE_UNREVIEWED",
           "source_only":True
        })
    absent="__never_existing_tegra_firmware_source__.c"
    if absent in names:raise RuntimeError("source absence negative failed")
    data={
       "schema":"cre.jfl.open-firmware-source-donors/1",
       "source_repository":repo,"source_revision":pin,
       "root_license":license_type,
       "license_file":licensepath,"license_sha256":sha(license_body),
       "source_files_in_tree":len(names),
       "potential_tegra_source_files":len(interesting),
       "first_candidate_paths":interesting[:200],
       "sample_source_hashes":candidates,
       "missing_source_negative":True,
       "proprietary_nvidia_firmware_disassembled":False,
       "source_boot_hardware_verified":False,
       "functional_reuse_verified":False,
       "fidelity":"F0_LICENSED_SOURCE_PROVENANCE",
       "pass":True,
       "limitations":"Source code and hashes exist under project licenses; check each file individually, board-specific wiring and boot authentication. Nintendo Switch exploit methods are not evidence of Jetson physical loadability."
    }
    (out/"donor-source-manifest.json").write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
    lines=[
       "# Open Tegra donor source inventory (F0)", "",
       "Repository: "+repo, "Commit: "+pin, "Root license: "+license_type,"",
       "Candidate low-level source files: "+str(len(interesting)),"",
       "No physical Jetson boot, firmware execution, proprietary binary recovery or portability verified.","",
       "| Example source file | SHA-256 |",
       "| --- | --- |",
    ]
    for item in candidates[:16]:
        lines.append("| "+item["source_path"]+" | "+item["sha256"]+" |")
    lines.extend(["","Root licensing is not per-file rights clearance; preserve attribution and compare target silicon and boot trust boundaries before reuse."])
    (out/"donor-source-manifest.md").write_text("\n".join(lines)+"\n")
    print(json.dumps({"source":repo,"revision":pin,"candidate_files":len(interesting),
                      "license":license_type,"negative":True,"fidelity":data["fidelity"],
                      "pass":True},indent=2))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("DONOR_SOURCE_UNQUALIFIED "+str(e),file=sys.stderr)
        raise
