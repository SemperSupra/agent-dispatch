#!/usr/bin/env python3
"""Pre-publication PR metadata preflight; reject accidental private-repo locators.

This is a defense-in-depth CLI for a public artifact's title and body. It does
not imply that other content in a public repo is safe to publish. The same
input contract can be used by a guarded writer before it calls GitHub.
No network calls, credentials, or echo of user content.
"""
from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
import re
import sys
import unicodedata
from urllib.parse import unquote

# This is a conservative generic relationship/metadata guard, not a sovereign
# asset or secret classifier. Private repository names need not be known.
_PRIVATE_LOCATOR = re.compile(
    r"(?<![A-Za-z0-9._-])[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
    r"/\s*[A-Za-z0-9][A-Za-z0-9._-]{0,99}-private\b",
    re.IGNORECASE,
)
_KEY_HEADER = re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |)PRIVATE KEY-----", re.I)
# Selected default-ignorable or visually blank *non-Cf* codepoints.
# Compare-only removal: the published text is never rewritten.
NONFORMAT_INVISIBLE = frozenset("\u034f\u180b\u180c\u180d\u115f\u1160\u3164\u2800")
SEPARATOR_CONFUSABLES = str.maketrans({
    "\u2215": "/", "\u2044": "/", "\u29f8": "/", "\u2571": "/",
    "\u2010": "-", "\u2011": "-", "\u2013": "-", "\u2212": "-",
})


class MetadataDenied(ValueError):
    """A bounded refusal without a copy of the input or matched identifier."""


def canonical(text: str) -> str:
    if not isinstance(text, str) or len(text) > 160_000:
        raise MetadataDenied("invalid-or-unbounded-text")
    value = text
    for _ in range(8):
        previous = value
        value = unicodedata.normalize("NFKC", html.unescape(unquote(value)))
        # Format marks and variation selectors can obscure a visually ordinary
        # repository coordinate. Canonicalize only for comparison, never rewrite
        # the user's intended publication text.
        value = "".join(c for c in value if unicodedata.category(c) != "Cf"
                        and c not in NONFORMAT_INVISIBLE
                        and not ("\ufe00" <= c <= "\ufe0f")
                        and not ("\U000e0100" <= c <= "\U000e01ef"))
        value = value.translate(SEPARATOR_CONFUSABLES).replace("\\", "/")
        if len(value) > 320_000:
            raise MetadataDenied("excessive-expansion")
        if value == previous:
            return value
    # Deeply nested encodings are unknown, not safe merely because the
    # normalization iteration bound was reached.
    raise MetadataDenied("excessive-nesting")


def verify(title: str, body: str) -> dict[str, object]:
    for key, value in (("title", title), ("body", body)):
        canon = canonical(value)
        if _PRIVATE_LOCATOR.search(canon):
            raise MetadataDenied(f"{key}-private-repository-locator")
        if _KEY_HEADER.search(canon):
            raise MetadataDenied(f"{key}-private-key-header")
    return {"schema": "public-metadata-preflight/v1", "verdict": "ALLOW",
            "scope": "title-and-body-only", "side_effects": 0}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check public PR metadata BEFORE publication.")
    parser.add_argument("--json-file", required=True, help="Local UTF-8 JSON with title/body; never a URL")
    args = parser.parse_args(argv)
    try:
        path = Path(args.json_file)
        if path.stat().st_size > 320_000:
            raise MetadataDenied("unbounded-file")
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or set(doc) != {"title", "body"}:
            raise MetadataDenied("expected-title-body-object")
        result = verify(doc["title"], doc["body"])
    except (OSError, UnicodeError, json.JSONDecodeError, MetadataDenied) as exc:
        # Never include the untrusted file/path or input text in the refusal.
        kind = str(exc) if isinstance(exc, MetadataDenied) else "invalid-input"
        print(json.dumps({"schema": "public-metadata-preflight/v1", "verdict": "DENY", "reason": kind}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
