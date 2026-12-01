#!/usr/bin/env python3
"""Source-renewable public recovery fixture; no historical artifact substitution."""
import errno
import fcntl
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
DONOR = HERE.parent / "protected_recovery"
sys.path.insert(0, str(DONOR))
import produce

SOURCE_SHA = "6278540ca3a31b5ed8a627686d296f122d0a2811aa2b3135177fbe8a515d4581"
HISTORICAL_GUEST_SHA = "a114805c60962d4965fb0c15f90385b1f3f1b690ab8a1b81a3df16b454be911d"
BASE = "ghcr.io/sempersupra/cre-qemu-user@sha256:f5031870779da08d88b50fa2e7c42719e325825e846bf5ce28bbf8f3742731a0"
RECIPE = ('FROM ' + BASE + '\nCOPY recover-mips /opt/cre/recover-mips\n'
          'CMD ["-cpu","24KEc","/opt/cre/recover-mips"]\n').encode()
NAMES = {"recover.S", "recover-mips", "LICENSE", "Dockerfile.workcell"}
LIMIT = 65536
FD = 3

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def compile_guest(root, source):
    require(sha(source) == SOURCE_SHA, "source pin")
    src = root / "recover.S"
    obj = root / "recover.o"
    elf = root / "recover-mips"
    src.write_bytes(source)
    produce.run("mips-linux-gnu-as", "-32", "-mips32r2", "-o", str(obj), str(src))
    produce.run("mips-linux-gnu-ld", "-m", "elf32btsmip", "-static", "-e", "_start",
                "-o", str(elf), str(obj))
    header = produce.run("mips-linux-gnu-readelf", "-h", str(elf))
    require("MIPS" in header and "ELF32" in header and "big endian" in header, "guest ABI")
    require(src.read_bytes() == source, "source changed")
    return elf.read_bytes()

def pack(members):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as z:
        for name in sorted(members):
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (0o100555 if name == "recover-mips" else 0o100444) << 16
            z.writestr(entry, members[name])
    return out.getvalue()

def admit(raw, digest):
    require(0 < len(raw) <= LIMIT and sha(raw) == digest, "bundle digest or size")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        items = z.infolist()
        require(len(items) == len(NAMES) and {i.filename for i in items} == NAMES,
                "exact member set")
        require(all(not i.is_dir() and i.compress_type == zipfile.ZIP_STORED
                    and 0 < i.file_size <= LIMIT for i in items)
                and sum(i.file_size for i in items) <= LIMIT, "member bounds")
        require(z.testzip() is None, "bundle CRC")
        members = {name: z.read(name) for name in NAMES}
    require(sha(members["recover.S"]) == SOURCE_SHA
            and members["recover.S"] == (DONOR/"recover.S").read_bytes(), "source identity")
    require(members["LICENSE"] == (DONOR/"LICENSE").read_bytes()
            and b"MIT License" in members["LICENSE"], "original license")
    require(members["Dockerfile.workcell"] == RECIPE and produce.BASE == BASE, "recipe")
    require(pack(members) == raw, "noncanonical bundle")
    return members

def refused(name, fn):
    try:
        fn()
    except (ValueError, zipfile.BadZipFile):
        return name
    raise RuntimeError("negative admission accepted: " + name)

def deny(name, effect):
    try:
        effect()
    except OSError as exc:
        require(exc.errno == errno.EPERM, name + " wrong errno")
        return name
    raise RuntimeError("protection missing: " + name)

def write_receipt(out, name, record):
    with (out / name).open("x", encoding="utf-8") as f:
        json.dump(record, f, sort_keys=True, indent=2)
        f.write("\n")

def build(work, out):
    source = (DONOR/"recover.S").read_bytes()
    with tempfile.TemporaryDirectory(dir=work, prefix="build-") as d:
        guest = compile_guest(Path(d), source)
    members = {"recover.S": source, "recover-mips": guest,
               "LICENSE": (DONOR/"LICENSE").read_bytes(), "Dockerfile.workcell": RECIPE}
    raw = pack(members)
    require(admit(raw, sha(raw)) == members, "producer roundtrip")
    with (work/"fixture.zip").open("xb") as f:
        f.write(raw)
    write_receipt(out, "producer.json", {
        "schema": "cre.renewable-recovery-producer/1",
        "checkout": produce.run("git", "rev-parse", "HEAD"),
        "bundle_bytes": len(raw), "bundle_sha256": sha(raw),
        "member_sha256": {name: sha(data) for name, data in members.items()},
        "assembler": produce.run("mips-linux-gnu-as", "--version").splitlines()[0],
        "linker": produce.run("mips-linux-gnu-ld", "--version").splitlines()[0],
        "historical_guest_sha256_match": sha(guest) == HISTORICAL_GUEST_SHA,
        "historical_archive_reused": False,
    })
    print("SOURCE_DERIVED_BUNDLE_PASS", sha(raw), flush=True)

def consume(work, out, digest):
    raw = os.pread(FD, LIMIT+1, 0)
    require(os.fstat(FD).st_size == len(raw), "descriptor size")
    seals = fcntl.fcntl(FD, fcntl.F_GET_SEALS)
    require(seals & 15 == 15, "effective seals")
    members = admit(raw, digest)
    wrong = dict(members)
    wrong["recover.S"] = members["recover.S"] + b"\n"
    missing = dict(members)
    del missing["LICENSE"]
    negatives = [
        refused("wrong_digest", lambda: admit(raw, "0"*64)),
        refused("changed_archive", lambda: admit(bytes([raw[0]^1])+raw[1:], digest)),
        refused("wrong_source", lambda: admit(pack(wrong), sha(pack(wrong)))),
        refused("missing_member", lambda: admit(pack(missing), sha(pack(missing)))),
    ]
    protection = [
        deny("write_denied", lambda: os.pwrite(FD, b"X", 0)),
        deny("shrink_denied", lambda: os.ftruncate(FD, len(raw)-1)),
        deny("grow_denied", lambda: os.ftruncate(FD, len(raw)+1)),
    ]
    def shared():
        with mmap.mmap(FD, len(raw), flags=mmap.MAP_SHARED,
                       prot=mmap.PROT_READ | mmap.PROT_WRITE) as view:
            view[0] ^= 1
    protection.append(deny("shared_map_denied", shared))
    with mmap.mmap(FD, len(raw), flags=mmap.MAP_PRIVATE,
                   prot=mmap.PROT_READ | mmap.PROT_WRITE) as view:
        view[0] ^= 1
        require(view[0] != raw[0], "private COW")
    require(os.pread(FD, LIMIT+1, 0) == raw, "original modified")
    protection.append("private_cow_original_preserved")

    # Independent compiler invocation on admitted source; no arbitrary binary.
    with tempfile.TemporaryDirectory(dir=work, prefix="critic-") as d:
        rebuilt = compile_guest(Path(d), members["recover.S"])
    require(rebuilt == members["recover-mips"], "independent rebuild mismatch")
    with tempfile.TemporaryDirectory(dir=work, prefix="runtime-") as d:
        root = Path(d)
        auth = root / "anonymous-docker"
        auth.mkdir()
        produce.run("docker", "--config", str(auth), "pull", BASE, timeout=120)
        base = produce.inspect("image", BASE)
        require(BASE in base["RepoDigests"] and base["Architecture"] == "amd64"
                and base["Os"] == "linux", "base identity")
        context = root / "context"
        context.mkdir()
        for name, data in members.items():
            (context/name).write_bytes(data)
        (context/"recover-mips").chmod(0o555)
        unique = uuid.uuid4().hex
        image = "cre-renewable-recovery:" + unique
        label = "cre.r7.owner=" + unique
        require(not produce.run("docker", "image", "ls", "-q", "--filter",
                                "reference="+image), "owned tag collision")
        built = False
        observed = []
        try:
            produce.run("docker", "build", "--network=none", "--pull=false",
                        "-f", str(context/"Dockerfile.workcell"), "-t", image,
                        str(context), timeout=120)
            built = True
            layers = produce.inspect("image", image)["RootFS"]["Layers"]
            require(layers[:len(base["RootFS"]["Layers"])] == base["RootFS"]["Layers"],
                    "base layer identity")
            cases = [
                ("renewed_positive", b"CRE1"+bytes([250,20,0x55,0xaa]), "0efffaaa", 0),
                ("renewed_malformed", b"NOPE"+bytes([250,20,0x55,0xaa]), "ffffffff", 42),
                ("renewed_second", b"CRE1"+bytes([128,128,0,0x80]), "00808080", 0),
            ]
            for name, data, expected, rc in cases:
                result = produce.recover(image, root, name, data, label)
                require(result["output_hex"] == expected and result["exit_code"] == rc
                        and result["input_hex"] == data.hex(), "independent byte oracle")
                observed.append({"case":name, "output":result["output_hex"],
                                 "exit":result["exit_code"], "checks":result["checks"]})
            require(not produce.run("docker", "ps", "-aq", "--filter", "label="+label),
                    "owned container inventory")
        finally:
            if built:
                produce.run("docker", "image", "rm", image)
        require(not produce.run("docker", "image", "ls", "-q", "--filter",
                                "reference="+image), "owned image retirement")
    require(os.pread(FD, LIMIT+1, 0) == raw
            and fcntl.fcntl(FD, fcntl.F_GET_SEALS) == seals, "post-runtime descriptor")
    write_receipt(out, "consumer.json", {
        "schema": "cre.renewable-recovery-consumer/1", "outcome": "PASS",
        "bundle_bytes": len(raw), "bundle_sha256": sha(raw), "effective_seals": seals,
        "guest_sha256": sha(rebuilt), "independent_rebuild_equal": True,
        "negative_admission": negatives, "protection": protection,
        "fresh_runtime_cases": observed, "owned_container_inventory_empty": True,
        "owned_image_retired": True, "historical_archive_reused": False,
    })
    print("FRESH_SEALED_RECOVERY_PASS", flush=True)

if __name__ == "__main__":
    temp = Path(os.environ["RUNNER_TEMP"])
    work = temp/"cre-renewable-work"
    out = temp/"cre-renewable-evidence"
    if sys.argv[1:] == ["build"]:
        work.mkdir()
        out.mkdir()
        build(work, out)
    elif len(sys.argv) == 3 and sys.argv[1] == "consume":
        consume(work, out, sys.argv[2])
    else:
        raise SystemExit("use fixed build or inherited descriptor consumer")
