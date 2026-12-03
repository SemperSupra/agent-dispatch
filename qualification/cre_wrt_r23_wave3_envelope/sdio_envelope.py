#!/usr/bin/env python3
"""Source-backed synthetic SDIO envelope; public source facts independently verified before CI, no source fetch in CI."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

PINS={"sdio.c":"490ffd981164d0294204840f34c4f0f588655b16",
      "sdio.h":"65d142286c46ecb5253dd33415e59ae90ae74ef2",
      "main.h":"566adce3413cb6604abb02245325116bb9fb37bd",
      "decl.h":"84603f1e7f6e0f4579b69826107a02ec50b57557",
      "fw.h":"d03129d5d24e3deeddbe20903c53f73b547c10c0"}
OUT=Path("out-sdio-envelope")
OUT.mkdir(exist_ok=True)
report={"schema":"rdte.sd8887.source-backed-envelope/1",
        "claim_ceiling":"PREVERIFIED_PUBLIC_SOURCE_FACTS_AND_SYNTHETIC_ENVELOPE_ONLY",
        "native_driver_executed":False,"firmware_executed":False,
        "firmware_replaced":False,"physical_device_or_rf":False,
        "command_semantics_qualified":False,"cases":[],"verdict":"NOT_RUN"}

def main():
    m=json.loads(Path(__file__).with_name("source_facts.json").read_text())
    assert m["blob_sha1"]==PINS and m["ref"]=="v6.12"
    facts=m["facts"]
    block,hdr,limit,types=facts["block_size"],facts["header_size"],facts["host_upload_size"],set(facts["types"])
    assert (block,hdr,limit,types)==(256,4,2312,{0,1,3})
    assert all(facts[k] is True for k in ("sd8887_new_mode_declared","sd8887_default_name_confirmed","length_field_confirmed","type_field_confirmed","block_rounding_confirmed"))
    report["source_blobs"]=PINS
    report["facts"]=facts
    report["source_validation_venue"]="PREVERIFIED_CONNECTOR_PROJECTION_NOT_NATIVE_RUNNER_SOURCE_FETCH"
    report["source_manifest_sha256"]=hashlib.sha256(Path(__file__).with_name("source_facts.json").read_bytes()).hexdigest()
    # Conservative test policy: same bounded envelope for all synthetic cases.
    # Zero padding is a fixture requirement, not an asserted vendor requirement.
    def encode(kind,payload):
        n=hdr+len(payload)
        if kind not in types or n<=hdr or n>limit:
            raise ValueError("ENVELOPE")
        pad=(-n)%block
        return struct.pack("<HH",n,kind)+payload+b"\0"*pad
    def decode(buf):
        if len(buf)<hdr or len(buf)%block:
            raise ValueError("TRANSFER_SIZE")
        n,kind=struct.unpack_from("<HH",buf)
        if kind not in types or n<=hdr or n>limit or n>len(buf):
            raise ValueError("ENVELOPE")
        if ((n+block-1)//block)*block!=len(buf):
            raise ValueError("BLOCK_COUNT")
        if any(buf[n:]):
            raise ValueError("FIXTURE_PADDING")
        return kind,buf[hdr:n]
    for n in (1,251,252,253,508,limit-hdr):
        payload=b"\x5a"*n
        for kind in sorted(types):
            frame=encode(kind,payload)
            assert decode(frame)==(kind,payload)
            assert len(frame)==((n+hdr+block-1)//block)*block
            report["cases"].append({"case":"roundtrip","payload_size":n,"type":kind,"denied":False})
    good=encode(1,b"x")
    controls=[
        ("truncated",good[:-1],"TRANSFER_SIZE"),
        ("too_short",b"x","TRANSFER_SIZE"),
        ("zero_payload",struct.pack("<HH",4,1)+bytes(252),"ENVELOPE"),
        ("unknown_type",struct.pack("<HH",5,2)+good[4:],"ENVELOPE"),
        ("length_exceeds_transfer",struct.pack("<HH",257,1)+good[4:],"ENVELOPE"),
        ("length_exceeds_limit",struct.pack("<HH",limit+1,1)+bytes(2556),"ENVELOPE"),
        ("extra_block",good+bytes(block),"BLOCK_COUNT"),
        ("nonzero_fixture_padding",good[:-1]+b"x","FIXTURE_PADDING")]
    for name,frame,reason in controls:
        try:
            decode(frame)
        except ValueError as ex:
            if str(ex)!=reason:
                raise
            report["cases"].append({"case":name,"denied":True,"reason":reason})
        else:
            raise AssertionError("unexpected admission: "+name)
    assert len(report["cases"])==26 and sum(x["denied"] for x in report["cases"])==8
    report["verdict"]="PASS_PREVERIFIED_SOURCE_SYNTHETIC_ENVELOPE"

try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:200]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
