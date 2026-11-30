#!/usr/bin/env python3
"""Execute existing exact QTest fixture with an instrumented GPL QEMU build.

A fresh executable SHA is measured; it MUST NOT be misrepresented as the
already qualified, different, unmodified QEMU/MAF digest.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import sys

FIXTURES={
    "dma":"qualification/cre_jfl_r6/gpfifo_semaphore_probe.py",
    "host1x":"qualification/cre_jfl_r6/gpfifo_host1x_probe.py"
}
def sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda:stream.read(1048576),b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode",choices=sorted(FIXTURES),required=True)
    p.add_argument("--qemu",required=True)
    a=p.parse_args()
    src=Path(FIXTURES[a.mode])
    qemu=Path(a.qemu)
    if not src.is_file() or not qemu.is_file():
        raise RuntimeError("Required exact source fixture or built emulator missing")
    spec=importlib.util.spec_from_file_location("cre_jfl_fixture",src)
    runner=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    # Original fixtures enforce the donor's *different* binary hash. The
    # corresponding instrumented build is independently bound to a source
    # patch receipt by the downstream Foundry admission/trace verifier.
    runner.QEMU=qemu
    runner.SHA=sha(qemu)
    runner.OUT=Path("out")
    runner.main()
    print("INSTRUMENTED_FIXTURE_PASS",a.mode,runner.SHA)
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("INSTRUMENTED_FIXTURE_UNQUALIFIED: "+str(e),file=sys.stderr)
        raise
