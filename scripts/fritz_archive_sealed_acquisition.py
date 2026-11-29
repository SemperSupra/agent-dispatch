#!/usr/bin/env python3
"""One-shot public-source acquisition and recipient-encrypted result.

No plaintext artifact, private key, private locator, credential, extraction,
or firmware execution. Recipient independently verifies before private custody.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import fritz_archive_versions as archive

PINS = {
    "07.57": (39290880, "ea2d01eded22a7880216a5b8cb0facb1d3b27840392ad8b549055e602460aed0"),
    "07.59": (39311360, "9d049c8c95cb3028d0a17d61d6cc853e7f3568be0403cd74e2e386ab8c864e32"),
    "08.00": (40202240, "78bb2a24a75e12aaa895437527e8a4d2dbf10edc74d69f1c3e0647a6c6ec748a"),
    "08.02": (40232960, "ab01de5d4925230173f6ab00dff03b1215ca0d24e9be3782eb8870d616579b6f"),
    "08.03": (40232960, "1f208929bc8285cc2bb56f76cf2a80653df4ad7314d50a155a34af70c09aa0d3"),
    "08.20": (42199040, "b3c3b43c539ad43b3e2cc010c5dccceb79ae1259279913d863b282c5decf3994"),
}

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", choices=sorted(PINS), required=True)
    p.add_argument("--recipient", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    size, digest = PINS[a.version]
    a.output.mkdir(parents=True, exist_ok=False)
    out = a.output / "payload.cms"
    with tempfile.TemporaryDirectory(prefix="archive-sealed-") as td:
        source = Path(td) / "source.image"
        with source.open("xb") as f:
            actual = archive.fetch(a.version, f, limit=size)
        if actual != (size, digest) or source.stat().st_size != size or sha(source) != digest:
            raise SystemExit("SOURCE_PIN_MISMATCH")
        subprocess.run(["openssl", "cms", "-encrypt", "-binary",
                        "-aes-256-gcm", "-outform", "DER",
                        "-in", str(source), "-out", str(out),
                        "-recip", str(a.recipient), "-keyopt", "rsa_padding_mode:oaep",
                        "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256"],
                       check=True, timeout=120)
    cert = subprocess.check_output(["openssl", "x509", "-in", str(a.recipient), "-outform", "DER"])
    receipt = {"schema": "archive.sealed-acquisition/1", "version": a.version,
        "filename": archive.name(a.version), "source_class": "THIRD_PARTY_ARCHIVE_CANDIDATE",
        "source": archive.BASE, "bytes": size, "sha256": digest,
        "ciphertext_bytes": out.stat().st_size, "ciphertext_sha256": sha(out),
        "recipient_sha256": hashlib.sha256(cert).hexdigest(),
        "encryption": "CMS-AES-256-GCM-RSA-OAEP-SHA256",
        "plaintext_published": False, "product_admission": False,
        "vendor_provenance": "NOT_ESTABLISHED"}
    (a.output / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"version": a.version, "status": "VERIFIED_AND_ENCRYPTED"}))

if __name__ == "__main__":
    main()
