#!/usr/bin/env python3
"""Public vendor origin acquisition, transient bytes; no extraction or execution."""
import hashlib, json, pathlib, sys, tempfile, urllib.request, urllib.parse, tarfile
from collections import Counter

TARGETS = (
    ("repeater-2400", "8.25", "https://download.avm.de/fritzwlan/fritzrepeater-2400/deutschland/fritz.os/FRITZ.Repeater_2400-08.25.image", 19507200),
    ("powerline-1260", "249.08.25", "https://download.avm.de/fritzpowerline/fritzpowerline-1260/deutschland/fritz.os/FRITZ.Powerline_1260.249.08.25.image", 22272000),
)
class OriginOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u=urllib.parse.urlsplit(newurl)
        if u.scheme != "https" or u.hostname != "download.avm.de" or u.username or u.password or u.port not in (None,443):
            raise ValueError("redirect outside vendor origin")
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def acquire(target, directory):
    label, version, url, expected=target
    result=dict(device=label,version=version,source=url,expectedBytes=expected,
                persistentCustody=False,signatureVerified=False,execution="NOT_RUN")
    p=directory / (label+".image")
    try:
        sha=hashlib.sha256()
        total=0
        opener=urllib.request.build_opener(OriginOnly())
        with opener.open(url,timeout=30) as inp, p.open("xb") as out:
            while True:
                data=inp.read(256*1024)
                if not data: break
                total += len(data)
                if total>expected: raise ValueError("size exceeds pin")
                sha.update(data)
                out.write(data)
        result.update(observedBytes=total,sha256=sha.hexdigest())
        if total!=expected: raise ValueError("size differs from pin")
        with p.open("rb") as f: header=f.read(512)
        result["container"]="UNKNOWN"
        if header[257:262]==b"ustar":
            # Never extract paths or persist members. Bounded header classification only.
            result["container"]="TAR"
            counts=Counter()
            with tarfile.open(p,"r:") as t:
                for i, member in enumerate(t):
                    if i>=4096: raise ValueError("tar member budget")
                    if member.offset_data+member.size>total: raise ValueError("member exceeds container")
                    counts["regular" if member.isfile() else "other"]+=1
            result["memberCounts"]=dict(counts)
        result["status"]="ORIGIN_BYTES_SIZE_MATCH_HASHED"
    except Exception as e:
        result.update(status="NOT_QUALIFIED",failureClass=type(e).__name__)
        if hasattr(e,"code"): result["httpStatus"]=e.code
    finally:
        p.unlink(missing_ok=True)
    return result

def main():
    receipt=pathlib.Path(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="vendor-image-") as tmp:
        records=[acquire(t,pathlib.Path(tmp)) for t in TARGETS]
    payload=dict(schema="public.vendor-origin-census/v1",records=records,
                 proprietaryBytesUploaded=False,privateInputs=False,
                 physicalAccess=False,firmwareExecution=False)
    receipt.write_text(json.dumps(payload,indent=2,sort_keys=True)+"\n")
    for record in records:
        print(record["device"], record["status"],record.get("sha256","UNKNOWN"),record.get("observedBytes","UNKNOWN"))
    return 0 if all(r["status"]=="ORIGIN_BYTES_SIZE_MATCH_HASHED" for r in records) else 2
if __name__=="__main__": raise SystemExit(main())
