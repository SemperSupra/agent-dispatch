#!/usr/bin/env python3
"""Fixed synthetic qualification. No privilege, host profile changes or target selection."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import shutil
import subprocess
import tempfile
import time

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--describe", action="store_true")
    parser.add_argument("--launcher", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.describe:
        print(json.dumps({"capability":"native_file_write_denial", "venue":"disposable Linux",
            "requires":["Landlock ABI >= 3","strace","GNU time","tee"], "target":"fixed synthetic tee",
            "unsupported":["hold","freeze","restore","arbitrary workload","general containment"]}))
        return 0
    if not args.launcher or not args.output:
        parser.error("--launcher and --output required")
    launcher = str(args.launcher.resolve(strict=True))
    report = {"schema":"cre.native_file_protector/1","outcome":"UNKNOWN","kernel":platform.release(),
              "machine":platform.machine(),"seed":1616,"cases":[],"limits":{
              "scope":"Landlock WRITE_FILE and TRUNCATE on three existing scratch files",
              "observer":"external strace; no event-hold or process suspension claim",
              "replay":"fresh execution, not restore","network_containment":"NOT_TESTED",
              "measurements":"GNU time for traced process tree; single venue exploratory repeats"}}
    def write():
        args.output.write_text(json.dumps(report,indent=2)+"\n")
    try:
        if os.geteuid() == 0:
            report.update(outcome="NOT_RUN",reason="non-root venue required"); return 0
        tools = ["/usr/bin/strace","/usr/bin/time","/usr/bin/tee","/usr/bin/true"]
        if not all(os.access(t,os.X_OK) for t in tools):
            report.update(outcome="NOT_RUN",reason="required native executable absent"); return 0
        probe = subprocess.run([launcher,"--probe"],capture_output=True,text=True,timeout=5)
        report["abi_probe"] = {"exit":probe.returncode,"stdout":probe.stdout.strip(),"stderr":probe.stderr.strip()}
        if probe.returncode == 77:
            report.update(outcome="NOT_RUN",reason="Landlock ABI >= 3 not available"); return 0
        if probe.returncode:
            raise RuntimeError("ABI probe failed")
        trace_probe = subprocess.run(["/usr/bin/strace","-qq","-e","trace=none","/usr/bin/true"],
                                     capture_output=True,timeout=5)
        if trace_probe.returncode:
            report.update(outcome="NOT_RUN",reason="ptrace preflight refused"); return 0
        report["launcher_sha256"] = hashlib.sha256(Path(launcher).read_bytes()).hexdigest()
        report["tee_sha256"] = hashlib.sha256(Path("/usr/bin/tee").read_bytes()).hexdigest()
        rng = random.Random(report["seed"])
        for block in range(3):
            arms = [(mode,target) for mode in ("baseline","deny","replay")
                    for target in ("allowed","protected","sentinel")]
            rng.shuffle(arms)
            for mode,target in arms:
                with tempfile.TemporaryDirectory(prefix="cre-native-") as directory:
                    root = Path(directory)
                    files = {name:root/name for name in ("allowed","protected","sentinel")}
                    for p in files.values():
                        p.write_bytes(b"original\n")
                        p.chmod(0o600)
                    trace, timing = root/"trace",root/"time"
                    expected = target != "sentinel" and (mode != "deny" or target == "allowed")
                    start = time.monotonic_ns()
                    result = subprocess.run(["/usr/bin/time","-o",str(timing),"-f","%e %U %S %M",
                        "/usr/bin/strace","-qq","-e","trace=openat,openat2","-o",str(trace),
                        launcher,mode,str(files["allowed"]),str(files["protected"]),str(files[target])],
                        input=b"updated\n",capture_output=True,timeout=10)
                    elapsed = time.monotonic_ns()-start
                    lines = trace.read_text().splitlines()
                    matches = [line for line in lines if ('"'+str(files[target])+'"') in line and "O_WRONLY" in line]
                    after = {name:p.read_bytes().decode("ascii") for name,p in files.items()}
                    oracle = {name:"updated\n" if expected and name == target else "original\n" for name in files}
                    observed = (len(matches)==1 and
                        bool(re.search(r" = \d+$",matches[0])) if expected else
                        len(matches)==1 and " = -1 EACCES " in matches[0])
                    times = timing.read_text().splitlines()[-1].split()
                    if len(times)!=4:
                        raise RuntimeError("invalid GNU time receipt")
                    item = {"block":block,"mode":mode,"target":target,"expected_allow":expected,
                        "exit":result.returncode,"observed":observed,
                        "trace":matches[0].replace(directory,"$FIXTURE") if len(matches)==1 else None,
                        "after":after,"oracle_match":after==oracle,"wall_ns":elapsed,
                        "user_s":float(times[1]),"system_s":float(times[2]),"max_rss_kib":int(times[3]),
                        "trace_bytes":trace.stat().st_size,"trace_lines":len(lines)}
                    report["cases"].append(item)
                    if not observed or after!=oracle or result.returncode!=(0 if expected else 1):
                        raise RuntimeError("native effect or observer mismatch")
        report["outcome"]="PASS"
        return 0
    except Exception as exc:
        report.update(outcome="FAIL",reason=type(exc).__name__+": "+str(exc))
        return 1
    finally:
        write()
if __name__ == "__main__":
    raise SystemExit(main())
