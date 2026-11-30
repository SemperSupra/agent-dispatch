#!/usr/bin/env python3
"""Public-safe protected recovery preview. Fixed synthetic source and data only."""
import gzip
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import uuid

BASE = "ghcr.io/sempersupra/cre-qemu-user@sha256:f5031870779da08d88b50fa2e7c42719e325825e846bf5ce28bbf8f3742731a0"
HERE = pathlib.Path(__file__).resolve().parent
GOOD = b"CRE1" + bytes([17, 39, 0xA5, 0x11])
BAD = b"BAD1" + GOOD[4:]
INITIAL = b"\xff" * 4

def need(value, message):
    if not value:
        raise RuntimeError(message)

def run(*args, timeout=60, env=None):
    return subprocess.run(args, check=True, capture_output=True, text=True,
                          timeout=timeout, env=env).stdout.strip()

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def inspect(kind, ref):
    value = json.loads(run("docker", kind, "inspect", ref))
    need(len(value) == 1, "unexpected provider result")
    return value[0]

def recover(image, root, name, data, label):
    case = root / name
    case.mkdir()
    inp = case / "input.bin"
    inp.write_bytes(data)
    inp.chmod(0o444)
    scratch = case / "scratch"
    scratch.mkdir()
    scratch.chmod(0o777)
    output = scratch / "result.bin"
    output.write_bytes(INITIAL)
    output.chmod(0o666)
    cid = None
    checks = {}
    def check(key, ok):
        checks[key] = bool(ok)
        need(ok, key)
    result = {"arm": name, "checks": checks}
    try:
        cid = run("docker", "create", "--label", label, "--network=none",
                  "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                  "--user=65532:65532", "--pids-limit=64", "--memory=256m",
                  "--memory-swap=256m", "--cpus=1",
                  "--mount", f"type=bind,src={inp},dst=/case/input.bin,readonly",
                  "--mount", f"type=bind,src={scratch},dst=/scratch",
                  image)
        before = inspect("container", cid)
        cfg = before["HostConfig"]
        check("exact_identity", before["Id"] == cid and
              before["Config"]["Labels"].get("cre.r7.owner") == label.split("=", 1)[1])
        check("effective_provider_config", cfg["ReadonlyRootfs"] and
              cfg["NetworkMode"] == "none" and cfg["CapDrop"] == ["ALL"] and
              "no-new-privileges" in cfg["SecurityOpt"] and
              cfg["PidsLimit"] == 64 and cfg["Memory"] == 256*1024*1024 and
              cfg["MemorySwap"] == cfg["Memory"] and cfg["NanoCpus"] == 1000000000 and
              not cfg["Privileged"] and before["Config"]["User"] == "65532:65532")
        check("exact_mount_modes", {m["Destination"]: (m["Type"], m["RW"]) for m in before["Mounts"]}
              == {"/case/input.bin": ("bind", False), "/scratch": ("bind", True)})
        run("docker", "start", cid)
        rc = int(run("docker", "wait", cid, timeout=20))
        after = inspect("container", cid)["State"]
        stdout = run("docker", "logs", cid)
        check("terminal_state", not after["Running"] and not after["OOMKilled"]
              and after["ExitCode"] == rc)
        check("protected_input_unchanged", inp.read_bytes() == data)
        check("output_scope", {p.name for p in scratch.iterdir()} == {"result.bin"})
        expected = bytes([(data[4]+data[5])&255, data[6]^data[7], data[4], data[7]])
        if data[:4] == b"CRE1":
            check("guest_success_and_denial_path", rc == 0 and stdout == "CRE_RECOVERY_OK")
            check("independent_recovered_bytes", output.read_bytes() == expected)
        else:
            check("guest_malformed_refusal", rc == 42 and stdout == "")
            check("scratch_preserved", output.read_bytes() == INITIAL)
        result.update(container_id=cid, exit_code=rc, input_hex=inp.read_bytes().hex(),
                      output_hex=output.read_bytes().hex(), stdout=stdout)
    finally:
        if cid:
            current = inspect("container", cid)
            need(current["Config"]["Labels"].get("cre.r7.owner") == label.split("=", 1)[1],
                 "cleanup identity mismatch")
            run("docker", "rm", "-f", cid, timeout=15)
            check("owned_inventory_empty", not run("docker", "ps", "-aq", "--filter", "label="+label))
    return result

def main():
    key = uuid.uuid4().hex
    label = "cre.r7.owner=" + key
    fixture = "cre-recovery-fixture:r7-" + key
    composite = "cre-protected-recovery:r7-" + key
    out = pathlib.Path(os.environ["RUNNER_TEMP"]) / "cre-protected-recovery"
    out.mkdir()
    with tempfile.TemporaryDirectory(prefix="cre-r7-") as d:
        root = pathlib.Path(d)
        auth = root / "anonymous-docker"
        auth.mkdir()
        start = time.monotonic()
        run("docker", "--config", str(auth), "pull", BASE, timeout=120)
        pull_ms = round((time.monotonic()-start)*1000)
        base = inspect("image", BASE)
        need(BASE in base["RepoDigests"], "base digest not independently observed")
        need(base["Architecture"] == "amd64" and base["Os"] == "linux", "base platform")
        build = root / "build"
        build.mkdir()
        binary = build / "recover-mips"
        run("mips-linux-gnu-as", "-32", "-mips32r2", "-o", str(root/"recover.o"), str(HERE/"recover.S"))
        run("mips-linux-gnu-ld", "-m", "elf32btsmip", "-static", "-e", "_start",
            "-o", str(binary), str(root/"recover.o"))
        elf = run("mips-linux-gnu-readelf", "-h", str(binary))
        need("MIPS" in elf and "ELF32" in elf, "unexpected fixture ABI")
        binary.chmod(0o555)
        shutil.copyfile(HERE/"recover.S", build/"recover.S")
        shutil.copyfile(HERE/"LICENSE", build/"LICENSE")
        # Export only newly authored fixture content, not the inherited QEMU executable.
        recipe = "FROM " + BASE + "\nCOPY recover-mips /opt/cre/recover-mips\nCMD [\"-cpu\",\"24KEc\",\"/opt/cre/recover-mips\"]\n"
        (build/"Dockerfile.workcell").write_text(recipe)
        (build/"Dockerfile.fixture").write_text(
            'FROM scratch\nLABEL org.opencontainers.image.title="CRE original MIPS recovery fixture (data only)"\n'
            'LABEL org.opencontainers.image.licenses="MIT"\nCOPY recover-mips recover.S LICENSE Dockerfile.workcell /fixture/\n')
        run("docker", "build", "--network=none", "--pull=false", "-f", str(build/"Dockerfile.fixture"),
            "-t", fixture, str(build), timeout=90)
        first_id = inspect("image", fixture)["Id"]
        archive = out / "cre-recovery-fixture.tar.gz"
        raw = root / "fixture.tar"
        run("docker", "save", "-o", str(raw), fixture, timeout=60)
        with raw.open("rb") as source, archive.open("wb") as target:
            with gzip.GzipFile(filename="", fileobj=target, mode="wb", mtime=0) as gz:
                shutil.copyfileobj(source, gz)
        run("docker", "image", "rm", fixture)
        run("docker", "load", "-i", str(archive))
        need(inspect("image", fixture)["Id"] == first_id, "fixture archive identity drift")
        extracted = root / "replayed"
        extracted.mkdir()
        cid = run("docker", "create", "--label", label, fixture, "/never-execute")
        try:
            need(inspect("container", cid)["Config"]["Labels"].get("cre.r7.owner") == key,
                 "fixture extraction identity")
            run("docker", "cp", cid+":/fixture/.", str(extracted))
        finally:
            run("docker", "rm", "-f", cid)
        need(not run("docker", "ps", "-aq", "--filter", "label="+label), "fixture extraction retirement")
        for name in ("recover-mips", "recover.S", "LICENSE", "Dockerfile.workcell"):
            need(digest(build/name) == digest(extracted/name), "archive replay byte mismatch: "+name)
        run("docker", "build", "--network=none", "--pull=false", "-f", str(extracted/"Dockerfile.workcell"),
            "-t", composite, str(extracted), timeout=120)
        compiled = inspect("image", composite)
        need(compiled["RootFS"]["Layers"][:len(base["RootFS"]["Layers"])] == base["RootFS"]["Layers"],
             "composed image base layer mismatch")
        # Metadata from existing base; no new third-party binary exported.
        meta_cid = run("docker", "create", "--label", label, BASE)
        try:
            for path, name in [("/opt/cre/build-identities.txt","base-build-identities.txt"),
                               ("/licenses/qemu-user-static.copyright","base-qemu-copyright.txt")]:
                run("docker", "cp", meta_cid+":"+path, str(out/name))
        finally:
            run("docker", "rm", "-f", meta_cid)
        cases = [recover(composite, root, name, data, label) for name, data in
                 [("positive", GOOD), ("malformed", BAD),
                  ("second_record", b"CRE1"+bytes([250,11,0x12,0x34]))]]
        need(not run("docker","ps","-aq","--filter","label="+label), "final owned provider inventory")
        run("docker","image","rm",composite,fixture)
        shutil.copyfile(extracted/"Dockerfile.workcell", out/"Dockerfile.workcell")
        shutil.copyfile(extracted/"recover-mips", out/"recover-mips")
        shutil.copyfile(extracted/"recover.S", out/"recover.S")
        shutil.copyfile(extracted/"LICENSE", out/"LICENSE")
        receipt = {"schema":"cre.protected-recovery-preview/1","scope":"source-known synthetic MIPS o32 userspace recovery; not physical firmware or general containment",
                   "source_commit":run("git","rev-parse","HEAD"),"base_digest":BASE,"anonymous_pull":True,
                   "pull_ms":pull_ms,"base_image_id":base["Id"],"fixture_image_id":first_id,
                   "fixture_tag":fixture,"composite_image_id":compiled["Id"],"archive_reload_verified":True,
                   "guest_sha256":digest(out/"recover-mips"),"guest_source_sha256":digest(out/"recover.S"),
                   "archive_sha256":digest(archive),"archive_bytes":archive.stat().st_size,
                   "final_owned_inventory_empty":True,"cases":cases}
        (out/"receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True)+"\n")
        print(json.dumps(receipt,sort_keys=True),flush=True)

if __name__ == "__main__":
    main()
