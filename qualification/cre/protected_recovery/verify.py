#!/usr/bin/env python3
"""Independent fixed-fixture verifier; no producer imports."""
import hashlib
import json
import pathlib
import sys
import tarfile

def require(ok, name):
    if not ok:
        raise ValueError(name)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verify(root, source):
    r = json.loads((root/"receipt.json").read_text())
    require(r["schema"]=="cre.protected-recovery-preview/1", "schema")
    require(r["source_commit"]==source, "source")
    require(r["base_digest"]=="ghcr.io/sempersupra/cre-qemu-user@sha256:f5031870779da08d88b50fa2e7c42719e325825e846bf5ce28bbf8f3742731a0", "base")
    for key in ("anonymous_pull","archive_reload_verified","final_owned_inventory_empty"):
        require(r[key] is True,key)
    require(type(r["pull_ms"]) is int and r["pull_ms"]>=0,"pull timing")
    for key in ("base_image_id","fixture_image_id","composite_image_id"):
        v=r[key]
        require(v.startswith("sha256:") and len(v)==71 and all(c in "0123456789abcdef" for c in v[7:]),key)
    require(len({r[k] for k in ("base_image_id","fixture_image_id","composite_image_id")})==3,"image identity alias")
    require(sha(root/"recover-mips")==r["guest_sha256"],"binary hash")
    require(sha(root/"recover.S")==r["guest_source_sha256"],"source hash")
    archive=root/"cre-recovery-fixture.tar.gz"
    require(sha(archive)==r["archive_sha256"] and archive.stat().st_size==r["archive_bytes"],"archive bytes")
    with tarfile.open(archive,"r:gz") as t:
        names=t.getnames()
        require(len(names)==len(set(names)) and all(not x.startswith("/") and ".." not in pathlib.PurePosixPath(x).parts for x in names),"archive names")
        m=json.load(t.extractfile("manifest.json"))
        require(len(m)==1 and m[0]["RepoTags"]==[r["fixture_tag"]],"archive manifest")
    require((root/"Dockerfile.workcell").read_text().splitlines()==[
        "FROM "+r["base_digest"],"COPY recover-mips /opt/cre/recover-mips",
        'CMD ["-cpu","24KEc","/opt/cre/recover-mips"]'],"recipe")
    require("MIT License" in (root/"LICENSE").read_text(),"original license")
    require((root/"base-build-identities.txt").stat().st_size>0 and (root/"base-qemu-copyright.txt").stat().st_size>0,"base metadata")
    expect={"positive":("435245311127a511","38b41111",0,"CRE_RECOVERY_OK"),
            "malformed":("424144311127a511","ffffffff",42,""),
            "second_record":("43524531fa0b1234","0526fa34",0,"CRE_RECOVERY_OK")}
    common={"exact_identity","effective_provider_config","exact_mount_modes","terminal_state","protected_input_unchanged","output_scope","owned_inventory_empty"}
    seen=set()
    ids=set()
    count=0
    for arm in r["cases"]:
        name=arm["arm"]
        require(name in expect and name not in seen,"arm identity")
        seen.add(name)
        cid=arm["container_id"]
        require(len(cid)==64 and all(c in "0123456789abcdef" for c in cid) and cid not in ids,"container identity")
        ids.add(cid)
        inp,out,rc,stdout=expect[name]
        require((arm["input_hex"],arm["output_hex"],arm["exit_code"],arm["stdout"])==(inp,out,rc,stdout),"actual result "+name)
        require(type(arm["exit_code"]) is int,"exit type")
        keys=common|({"guest_malformed_refusal","scratch_preserved"} if rc==42 else {"guest_success_and_denial_path","independent_recovered_bytes"})
        require(set(arm["checks"])==keys and all(v is True for v in arm["checks"].values()),"checks "+name)
        count+=len(keys)
    require(seen==set(expect),"complete arm set")
    print(json.dumps({"verifier":"independent-fixed-byte-oracle","outcome":"PASS","checks":count,"archive_sha256":r["archive_sha256"]},sort_keys=True))

if __name__=="__main__":
    verify(pathlib.Path(sys.argv[1]),sys.argv[2])
