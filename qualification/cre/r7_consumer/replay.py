#!/usr/bin/env python3
"""One pinned public R7 artifact consumer; no generic artifact input or admission."""
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import uuid
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "protected_recovery"))
import produce
import verify

ARCHIVE = "508e9fc3e55cc32815b98d76361c046fb87f5188b725fbad3ff6bd1009c45f0a"
ARTIFACT = 15365399429
RUN = 46395099868
HEAD = "846b5c842a7549c8856c03e051efb88ca3d4bcfa"
CHECKOUT = "45aedf760bde5d4eb4bb9b658658035af16ad66c"
NESTED = "169726e74583ce71a835877253fce3cc4ee03e851b2d861d0ca5ec46a11b833e"
FIXTURE_ID = "sha256:425bcd310618870ba39b80d3844a6144f25b1650ba3e0de3cf1c8ee7ab63511d"
GUEST = "a114805c60962d4965fb0c15f90385b1f3f1b690ab8a1b81a3df16b454be911d"
SOURCE = "6278540ca3a31b5ed8a627686d296f122d0a2811aa2b3135177fbe8a515d4581"
MEMBERS = {"cre-recovery-fixture.tar.gz", "receipt.json", "recover-mips",
           "recover.S", "LICENSE", "Dockerfile.workcell",
           "base-build-identities.txt", "base-qemu-copyright.txt"}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def admit(data):
    need(len(data) == 18894 and sha(data) == ARCHIVE, "archive identity mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
        need(len(infos) == len(MEMBERS) and {i.filename for i in infos} == MEMBERS,
             "unexpected member set")
        need(all(not i.is_dir() and 0 <= i.file_size <= 1024*1024 for i in infos)
             and sum(i.file_size for i in infos) <= 2*1024*1024, "member bounds")
        need(z.testzip() is None, "archive CRC")
        return {name: z.read(name) for name in MEMBERS}

def main():
    mode, raw, metadata = sys.argv[1:]
    need(mode in {"custody", "runtime"}, "mode")
    meta = json.loads(pathlib.Path(metadata).read_text())
    need(meta["id"] == ARTIFACT and meta["expired"] is False
         and meta["name"] == "cre-protected-recovery-preview"
         and meta["size_in_bytes"] == 18894 and meta["digest"] == "sha256:" + ARCHIVE
         and meta["workflow_run"]["id"] == RUN
         and meta["workflow_run"]["head_sha"] == HEAD
         and meta["workflow_run"]["repository_id"] == 1350205857, "provider metadata")
    raw_path = pathlib.Path(raw)
    need(raw_path.stat().st_size == 18894, "archive size")
    data = raw_path.read_bytes()
    members = admit(data)
    tampered = bytes([data[0] ^ 1]) + data[1:]
    try:
        admit(tampered)
    except ValueError as exc:
        need(str(exc) == "archive identity mismatch", "wrong refusal reason")
    else:
        raise ValueError("altered archive admitted")
    print("altered_archive_refused_before_import", flush=True)
    with tempfile.TemporaryDirectory(prefix="cre-r7-consumer-") as d:
        root = pathlib.Path(d)
        pack = root / "pack"
        pack.mkdir()
        for name, value in members.items():
            (pack / name).write_bytes(value)
        need(sha(members["cre-recovery-fixture.tar.gz"]) == NESTED, "nested image pin")
        need(sha(members["recover-mips"]) == GUEST, "guest pin")
        need(sha(members["recover.S"]) == SOURCE, "source pin")
        verify.verify(pack, CHECKOUT)
        receipt = json.loads(members["receipt.json"])
        need(receipt["fixture_image_id"] == FIXTURE_ID, "fixture image identity")
        need(receipt["fixture_tag"].startswith("cre-recovery-fixture:r7-")
             and len(receipt["fixture_tag"]) == len("cre-recovery-fixture:r7-") + 32
             and all(c in "0123456789abcdef" for c in receipt["fixture_tag"].rsplit("-",1)[1]),
             "fixture tag")
        result = {"mode": mode, "artifact": ARTIFACT, "archive_sha256": ARCHIVE,
                  "historical_receipt_verified": True, "tampered_archive_refused": True,
                  "fresh_runtime": False}
        if mode == "runtime":
            produce.run("docker", "info")
            tag = receipt["fixture_tag"]
            # Do not overwrite or delete a pre-existing image tag.
            present = produce.run("docker", "image", "ls", "-q", "--filter", "reference="+tag)
            need(not present, "fixture tag already exists")
            auth = root / "anonymous-docker"
            auth.mkdir()
            produce.run("docker", "--config", str(auth), "pull", produce.BASE, timeout=120)
            base = produce.inspect("image", produce.BASE)
            need(produce.BASE in base["RepoDigests"] and base["Architecture"] == "amd64"
                 and base["Os"] == "linux", "fresh base identity")
            label = "cre.r7.owner=" + uuid.uuid4().hex
            composite = "cre-r7-consumer:" + uuid.uuid4().hex
            loaded = False
            built = False
            try:
                produce.run("docker", "load", "-i", str(pack/"cre-recovery-fixture.tar.gz"))
                loaded = True
                need(produce.inspect("image", tag)["Id"] == FIXTURE_ID, "loaded image identity")
                extracted = root / "extracted"
                extracted.mkdir()
                cid = produce.run("docker", "create", "--label", label, tag, "/never-execute")
                try:
                    produce.run("docker", "cp", cid + ":/fixture/.", str(extracted))
                finally:
                    produce.run("docker", "rm", "-f", cid)
                fixture_members = {"recover-mips", "recover.S", "LICENSE", "Dockerfile.workcell"}
                need({p.name for p in extracted.iterdir()} == fixture_members, "fixture membership")
                for name in fixture_members:
                    need((extracted/name).is_file() and not (extracted/name).is_symlink()
                         and (extracted/name).read_bytes() == members[name], "image bytes " + name)
                produce.run("docker", "build", "--network=none", "--pull=false",
                            "-f", str(extracted/"Dockerfile.workcell"), "-t", composite,
                            str(extracted), timeout=120)
                built = True
                layers = produce.inspect("image", composite)["RootFS"]["Layers"]
                need(layers[:len(base["RootFS"]["Layers"])] == base["RootFS"]["Layers"], "base layers")
                # New fixed records not used in producer, independently checked by literals.
                cases = [
                    ("consumer_positive", b"CRE1"+bytes([255,2,0xF0,0x0F]), "01ffff0f", 0),
                    ("consumer_malformed", b"NOPE"+bytes([255,2,0xF0,0x0F]), "ffffffff", 42),
                    ("consumer_second", b"CRE1"+bytes([0,0,0xAB,0xAB]), "000000ab", 0),
                ]
                witnessed = []
                for name, inp, expected, rc in cases:
                    observed = produce.recover(composite, root, name, inp, label)
                    need(observed["output_hex"] == expected and observed["exit_code"] == rc
                         and observed["input_hex"] == inp.hex(), "independent consumer oracle " + name)
                    witnessed.append({"case":name,"exit":rc,"output":expected,
                                      "checks":len(observed["checks"])})
                need(not produce.run("docker","ps","-aq","--filter","label="+label), "owned inventory")
                result.update(fresh_runtime=True, cases=witnessed, owned_inventory_empty=True)
            finally:
                if built:
                    produce.run("docker","image","rm",composite)
                if loaded:
                    produce.run("docker","image","rm",tag)
        print(json.dumps(result, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
