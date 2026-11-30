#!/usr/bin/env python3
"""Independent AArch64 ioctl calculation from exact R32.7.6 public UAPI."""
import argparse
import hashlib
import json
import pathlib
import re
import sys

SOURCE_REV = "7fbefcbf4b39643ab414454e6e4154865b333757"
SOURCE_GIT_BLOB = "873e787f17b67e8140fc7fc6d95b055f31de8ae2"
NAMES = (
    "NVGPU_GPU_IOCTL_GET_CHARACTERISTICS",
    "NVGPU_GPU_IOCTL_OPEN_CHANNEL",
    "NVGPU_TSG_IOCTL_BIND_CHANNEL",
    "NVGPU_AS_IOCTL_MAP_BUFFER_EX",
    "NVGPU_IOCTL_CHANNEL_ALLOC_GPFIFO",
    "NVGPU_IOCTL_CHANNEL_SUBMIT_GPFIFO",
)
DIR = {"IO": 0, "IOR": 2, "IOW": 1, "IOWR": 3}


def git_blob(b):
    return hashlib.sha1(f"blob {len(b)}\0".encode() + b).hexdigest()


def source_macros(b):
    s = b.decode("utf-8")
    magics = {
        x: ord(y)
        for x, y in re.findall(
            r"(?m)^#define\s+(NVGPU_[A-Z0-9_]*MAGIC)\s+'(.)'\s*$", s
        )
    }
    out = {}
    for name in NAMES:
        pattern = (
            r"(?m)^#define\s+"
            + re.escape(name)
            + r"\s*\\\s*\n\s*_(IOWR|IOR|IOW|IO)\(\s*"
            + r"(NVGPU_[A-Z0-9_]+)\s*,\s*(\d+)\s*[,)]"
        )
        m = re.search(pattern, s)
        if not m:
            raise ValueError(f"source macro missing/unknown: {name}")
        kind, magic, number = m.groups()
        if magic not in magics:
            raise ValueError(f"unbound ioctl magic {magic}")
        out[name] = (DIR[kind], magics[magic], int(number), kind, magic)
    return out


def parse_native(raw):
    records = {}
    for line in raw.splitlines():
        terms = line.split()
        if len(terms) != 6:
            raise ValueError(f"unexpected native format: {line!r}")
        name = terms[0]
        if name in records or name not in NAMES:
            raise ValueError("duplicate or unknown ioctl in native output")
        code, direction, typ, number, size = map(int, terms[1:])
        if not 0 <= code <= 0xFFFFFFFF or not 1 <= size <= 16383:
            raise ValueError("ioctl width/size not admitted")
        if not 0 <= direction <= 3 or not 0 <= typ <= 255 or not 0 <= number <= 255:
            raise ValueError("invalid native field")
        records[name] = {
            "numeric_ioctl": code,
            "hex_ioctl": f"0x{code:08x}",
            "direction": direction,
            "type": typ,
            "number": number,
            "argument_bytes_aarch64": size,
        }
    if set(records) != set(NAMES):
        raise ValueError("missing native ioctl")
    return records


def verify(records, macros):
    if set(records) != set(NAMES):
        raise ValueError("missing reference fields")
    for name in NAMES:
        r = records[name]
        direction, typ, number, _, _ = macros[name]
        if (r["direction"], r["type"], r["number"]) != (direction, typ, number):
            raise ValueError(f"source mismatch: {name}")
        reconstructed = (
            (direction << 30)
            | (r["argument_bytes_aarch64"] << 16)
            | (typ << 8)
            | number
        )
        if r["numeric_ioctl"] != reconstructed:
            raise ValueError(f"_IOC number mismatch: {name}")
    return True


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--header", required=True, type=pathlib.Path)
    p.add_argument("--native", required=True, type=pathlib.Path)
    p.add_argument("--out", required=True, type=pathlib.Path)
    a = p.parse_args()
    b = a.header.read_bytes()
    if git_blob(b) != SOURCE_GIT_BLOB:
        raise ValueError("unapproved nvgpu source revision or mutated header")
    macros = source_macros(b)
    records = parse_native(a.native.read_text())
    verify(records, macros)
    mutated = json.loads(json.dumps(records))
    mutated[NAMES[0]]["numeric_ioctl"] ^= 0x100
    try:
        verify(mutated, macros)
    except ValueError:
        bad_encoding_refused = True
    else:
        raise ValueError("altered ioctl number admitted")
    try:
        source_macros(b.replace(b"NVGPU_GPU_IOCTL_OPEN_CHANNEL", b"NVGPU_GPU_IOCTL_MISSING", 1))
    except ValueError:
        absent_source_refused = True
    else:
        raise ValueError("missing ioctl source admitted")
    evidence = {
        "schema": "cre.gpu.r04.nvgpu-aarch64-ioctl/1",
        "source": "OE4T/linux-nvgpu",
        "source_revision": SOURCE_REV,
        "source_git_blob_sha1": SOURCE_GIT_BLOB,
        "source_sha256": hashlib.sha256(b).hexdigest(),
        "native_execution": "QEMU_AARCH64_USER_MODE_GPL_HEADER_C_ONLY",
        "physical_jetson_observed": False,
        "guest_nvgpu_driver_executed": False,
        "ioctl_backend_implemented": False,
        "linux_aarch64_ioctl_records": records,
        "changed_number_refused": bad_encoding_refused,
        "missing_source_ioctl_refused": absent_source_refused,
        "source_status": "MIRROR_NOT_OFFICIAL_BSP_ARCHIVE_COMPARED",
    }
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "aarch64-ioctl-abi.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    )
    print("AARCH64_NVPGU_IOCTL_PASS 6 source-backed constants, 2 negatives, driver UNIMPLEMENTED")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"R04_FAIL {exc}", file=sys.stderr)
        raise
