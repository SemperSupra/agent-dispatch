#!/usr/bin/env python3
"""One-time sealed handoff of public historical releases to an authorized receiver.

No public plaintext output, provider credentials, decryption key, consumer
coordinates, or inferred redistribution rights. No firmware execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import ssl
import fritz_archive_versions as archive

PINS = {
    "07.57": (39290880, "ea2d01eded22a7880216a5b8cb0facb1d3b27840392ad8b549055e602460aed0"),
    "07.59": (39311360, "9d049c8c95cb3028d0a17d61d6cc853e7f3568be0403cd74e2e386ab8c864e32"),
    "08.00": (40202240, "78bb2a24a75e12aaa895437527e8a4d2dbf10edc74d69f1c3e0647a6c6ec748a"),
    "08.02": (40232960, "ab01de5d4925230173f6ab00dff03b1215ca0d24e9be3782eb8870d616579b6f"),
    "08.03": (40232960, "1f208929bc8285cc2bb56f76cf2a80653df4ad7314d50a155a34af70c09aa0d3"),
    "08.20": (42199040, "b3c3b43c539ad43b3e2cc010c5dccceb79ae1259279913d863b282c5decf3994"),
}
CERT_SHA = "47a3f681dc55c86608865f287cd674c390817a53b34ba0c6227d513e4b30ecb4"

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", choices=sorted(PINS), required=True)
    p.add_argument("--certificate", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    cert = ssl.PEM_cert_to_DER_cert(a.certificate.read_text())
    if hashlib.sha256(cert).hexdigest() != CERT_SHA:
        raise SystemExit("RECIPIENT_PIN_MISMATCH")
    a.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    expected = PINS[a.version]
    with tempfile.TemporaryDirectory(prefix="sealed-source-") as td:
        src = Path(td) / "input.image"
        with src.open("xb") as sink:
            observed = archive.fetch(a.version, sink, limit=expected[0])
        if observed != expected:
            raise SystemExit("SOURCE_PIN_MISMATCH")
        archive.check_file(src, expected)
        cipher = a.out / "release.cms"
        cp = subprocess.run(["openssl", "cms", "-encrypt", "-binary", "-in", str(src),
             "-outform", "DER", "-out", str(cipher), "-aes-256-gcm",
             "-recip", str(a.certificate), "-keyopt", "rsa_padding_mode:oaep",
             "-keyopt", "rsa_oaep_md:sha256"], capture_output=True, timeout=90)
        if cp.returncode != 0:
            cipher.unlink(missing_ok=True)
            raise SystemExit("SEAL_FAILED")
        with cipher.open("rb") as f:
            n, sha = archive.measure(f, limit=expected[0]+16384)
        if not expected[0] < n <= expected[0]+16384:
            cipher.unlink(missing_ok=True)
            raise SystemExit("CIPHERTEXT_LENGTH_INVALID")
        receipt = {"schema":"archive.sealed-transfer/1","version":a.version,
            "filename":archive.name(a.version),"source_class":"THIRD_PARTY_ARCHIVE_CANDIDATE",
            "source":archive.BASE,"source_bytes":observed[0],"source_sha256":observed[1],
            "recipient_certificate_sha256":CERT_SHA,"algorithm":"CMS-AES-256-GCM-RSA-OAEP-SHA256",
            "ciphertext_bytes":n,"ciphertext_sha256":sha,
            "plaintext_artifact_published":False,"product_admission":False,
            "vendor_provenance":"NOT_ESTABLISHED"}
        (a.out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"SEALED","version":a.version,"ciphertext_bytes":n}))
if __name__ == "__main__":
    main()
