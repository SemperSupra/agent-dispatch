#!/usr/bin/env python3
"""Native QEMU image copy-on-write smoke. Fixed synthetic files only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

BASE = bytes(range(256)) * 256
START, LENGTH = 8192, 4096
PATCH = b"\x5a" * LENGTH


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tool(*argv):
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, timeout=30, check=True)
    return p.stdout


def arm(root, repetition):
    base = root / ("base-%d.raw" % repetition)
    overlay = root / ("work-%d.qcow2" % repetition)
    before, after = root / "before.raw", root / "after.raw"
    base.write_bytes(BASE)
    base.chmod(0o444)
    tool("qemu-img", "create", "-f", "qcow2", "-F", "raw", "-b", str(base), str(overlay))
    info = json.loads(tool("qemu-img", "info", "--output=json", "-f", "qcow2", str(overlay)))
    tool("qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(overlay), str(before))
    tool("qemu-io", "-f", "qcow2", "-c", "write -P 0x5a %d %d" % (START, LENGTH), str(overlay))
    tool("qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(overlay), str(after))
    expected = BASE[:START] + PATCH + BASE[START + LENGTH:]
    checks = {"format": info.get("format") == "qcow2",
              "backing_format": info.get("backing-filename-format") == "raw",
              "backing_path": info.get("full-backing-filename", info.get("backing-filename")) == str(base),
              "virtual_size": info.get("virtual-size") == len(BASE),
              "initial_view": before.read_bytes() == BASE,
              "overlay_exact_bytes": after.read_bytes() == expected,
              "base_exact_bytes": base.read_bytes() == BASE,
              "changed_view": after.read_bytes() != before.read_bytes()}
    overlay_sha = sha(after.read_bytes())
    overlay.unlink()
    checks["base_after_retirement"] = base.read_bytes() == BASE and not overlay.exists()
    before.unlink()
    after.unlink()
    return {"repetition": repetition, "checks": checks, "base_sha256": sha(base.read_bytes()),
            "overlay_view_sha256": overlay_sha, "status": "PASS" if all(checks.values()) else "FAIL"}


def main():
    with tempfile.TemporaryDirectory(prefix="image-cow-") as folder:
        root = Path(folder)
        report = {"qemu_img_version": tool("qemu-img", "--version").splitlines()[0],
                  "source_sha256": sha(Path(__file__).read_bytes()),
                  "scope": "synthetic raw base and qcow2 overlay; not hostile storage access control",
                  "cases": [arm(root, 1), arm(root, 2)]}
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if all(c["status"] == "PASS" for c in report["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
