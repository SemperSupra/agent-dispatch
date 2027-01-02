"""Bounded generated and metamorphic evidence for the artifact-packet contract.

Each seed exercises explicit contract boundaries, JSON representations, and
payload/source/revision bindings against the supplied production module. Expected
decisions come from constructed cases and literal published constraints, never
from that module's constants or a replacement validation implementation. Positive
results also have independently calculated, type-sensitive content checks.

This is finite, credential-free, standard-library-only testing: it cannot prove
the absence of defects, qualify a real provider, or establish cost/performance
claims. Inputs are bounded to 65,537 payload bytes and 2,050 manifest bytes; raw
inputs and exception messages are not emitted in the diagnostic result.
"""

from __future__ import annotations

import hashlib
import json
import random
import re


_SOURCE = "a" * 40
_REVISION = "rev-1"
_PAYLOAD = b"bounded-generated-contract-fixture\n"
_STRING_FIELDS = (
    "schema", "artifact_id", "source_sha", "data_class", "locator", "revision", "sha256"
)


def _document(payload: bytes = _PAYLOAD, **changes) -> dict:
    """Construct an example; this deliberately does not validate any input."""
    result = {
        "schema": "artifact-packet/v1",
        "artifact_id": "fixture-001",
        "source_sha": _SOURCE,
        "data_class": "public-synthetic",
        "locator": "fixture://bucket-01/object-01",
        "revision": _REVISION,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size_bytes": len(payload),
    }
    result.update(changes)
    return result


def _wire(doc: dict, *, sort_keys: bool = True, indent=None, ensure_ascii=True) -> bytes:
    separators = (",", ":") if indent is None else None
    return json.dumps(
        doc, sort_keys=sort_keys, separators=separators,
        indent=indent, ensure_ascii=ensure_ascii,
    ).encode("utf-8")


def _pairs_wire(pairs) -> bytes:
    return ("{" + ",".join(
        json.dumps(key) + ":" + json.dumps(value, separators=(",", ":"))
        for key, value in pairs
    ) + "}").encode("utf-8")


def _same_map(actual, expected: dict) -> bool:
    """Avoid Python's equality equivalence between bool, int and float."""
    return (
        type(actual) is dict
        and actual.keys() == expected.keys()
        and all(type(actual[key]) is type(value) and actual[key] == value
                for key, value in expected.items())
    )


def _receipt(doc: dict, raw: bytes, trusted_source_sha: str, payload: bytes) -> dict:
    return {
        "schema": "artifact-packet-receipt/v1",
        "source_sha": trusted_source_sha,
        "artifact_id": doc["artifact_id"],
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "size_bytes": len(payload),
        "revision_match": True,
        "fixture_verified": True,
        "provider_access_verified": False,
        "max_cost_usd": 0,
        "data_class": "public-synthetic",
    }


def run_suite(module, seed: int) -> dict:
    """Return reproducible decisions; count only explicit top-level API calls.

    A verify() call may call parse() internally, but counts as one invocation.
    Unexpected exceptions, including SystemExit, are ERROR, never DENY. A call
    that returns incorrect content remains observed ACCEPT but fails its case.
    """
    if type(seed) is not int:
        raise TypeError("seed must be an integer")
    rng = random.Random(seed)
    cases = []
    invocation_count = 0
    denied_type = getattr(module, "Denied", None)
    if not isinstance(denied_type, type) or not issubclass(denied_type, BaseException):
        denied_type = None

    def probe(case_id, api, raw, expected, *, trusted=_SOURCE,
              revision=_REVISION, payload=_PAYLOAD, doc=None,
              semantic_reference=None, different_wire_from=None):
        nonlocal invocation_count
        record = {"id": case_id, "expected": expected, "observed": "ERROR", "pass": False}
        invocation_count += 1
        returned = None
        try:
            if api == "parse":
                returned = module.parse(raw, trusted_source_sha=trusted)
            else:
                returned = module.verify(
                    raw, trusted_source_sha=trusted,
                    observed_revision=revision, payload=payload,
                )
            record["observed"] = "ACCEPT"
            if expected == "DENY":
                record["error_code"] = "UNEXPECTED_ACCEPT"
            else:
                expected_result = doc if api == "parse" else _receipt(doc, raw, trusted, payload)
                if not _same_map(returned, expected_result):
                    record["error_code"] = "PARSE_CONTENT_MISMATCH" if api == "parse" else "RECEIPT_CONTENT_MISMATCH"
                elif semantic_reference is not None and not _same_map(
                    {key: value for key, value in returned.items() if key != "manifest_sha256"},
                    {key: value for key, value in semantic_reference.items() if key != "manifest_sha256"},
                ):
                    record["error_code"] = "SEMANTIC_RECEIPT_CHANGED"
                elif different_wire_from is not None and (
                    raw == different_wire_from
                    or returned["manifest_sha256"] == hashlib.sha256(different_wire_from).hexdigest()
                ):
                    record["error_code"] = "MANIFEST_HASH_NOT_BYTE_SPECIFIC"
                else:
                    record["pass"] = True
        except BaseException as exc:
            if denied_type is not None and isinstance(exc, denied_type):
                record["observed"] = "DENY"
                record["pass"] = expected == "DENY"
                message = str(exc)
                record["error_code"] = message if re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", message) else "DENIED_NON_CODE"
            else:
                record["observed"] = "ERROR"
                record["pass"] = False
                record["error_code"] = "UNEXPECTED_" + type(exc).__name__[:60]
        cases.append(record)
        return returned

    base = _document()
    raw = _wire(base)
    probe("baseline/parse", "parse", raw, "ACCEPT", doc=base)
    probe("baseline/verify", "verify", raw, "ACCEPT", doc=base)

    # Legitimate edge values must remain usable, including all three string maxima.
    positive_examples = (
        ("empty-payload", b"", {}),
        ("single-null-byte", b"\x00", {}),
        ("all-byte-values", bytes(range(256)), {}),
        ("payload-65536", bytes(range(256)) * 256, {}),
        ("id-length-3", _PAYLOAD, {"artifact_id": "abc"}),
        ("id-length-64", _PAYLOAD, {"artifact_id": "a" + "0" * 63}),
        ("id-hyphen-tail", _PAYLOAD, {"artifact_id": "a--"}),
        ("locator-parts-length-3", _PAYLOAD, {"locator": "fixture://abc/def"}),
        ("locator-parts-length-48", _PAYLOAD, {"locator": "fixture://" + "a" * 48 + "/" + "z" * 48}),
        ("locator-hyphen-tail", _PAYLOAD, {"locator": "fixture://a--/b--"}),
        ("revision-suffix-length-1", _PAYLOAD, {"revision": "rev-0"}),
        ("revision-suffix-length-32", _PAYLOAD, {"revision": "rev-" + "z" * 32}),
    )
    for label, good_payload, changes in positive_examples:
        doc = _document(good_payload, **changes)
        encoded = _wire(doc)
        for api in ("parse", "verify"):
            probe("positive/" + label + "/" + api, api, encoded, "ACCEPT",
                  payload=good_payload, revision=doc["revision"], doc=doc)

    for length in (2047, 2048):
        padded = raw + b" " * (length - len(raw))
        probe("manifest/exact-bytes-" + str(length), "verify", padded, "ACCEPT", doc=base)
    probe("manifest/over-max-by-one", "verify", raw + b" " * (2049 - len(raw)), "DENY")
    empty_doc = _document(b"")
    negative_zero = _wire(empty_doc).replace(b'"size_bytes":0', b'"size_bytes":-0')
    for api in ("parse", "verify"):
        probe("positive/json-negative-zero/" + api, api, negative_zero, "ACCEPT", payload=b"", doc=empty_doc)

    for label, bad_raw in (
        ("none", None), ("string", raw.decode()), ("bytearray", bytearray(raw)),
        ("memoryview", memoryview(raw)), ("dict", base), ("list", list(raw[:10])),
        ("integer", 10), ("float", 10.0), ("false", False),
    ):
        probe("raw-type/" + label, "parse", bad_raw, "DENY")
    for length in (0, 1, 9, 10, 2050):
        probe("raw-bounds/spaces-" + str(length), "parse", b" " * length, "DENY")

    for label, bad_trust in (
        ("none", None), ("false", False), ("integer", 0), ("bytes", b"a" * 40),
        ("list", []), ("dict", {}), ("empty", ""), ("length-39", "a" * 39),
        ("length-41", "a" * 41), ("uppercase", "A" * 40), ("nonhex", "g" * 40),
        ("newline", "a" * 40 + "\n"), ("unicode", "ａ" * 40), ("zero-width", "a" * 39 + "\u200b"),
    ):
        probe("trusted-source/" + label, "parse", raw, "DENY", trusted=bad_trust)

    for label, value in (
        ("null", None), ("true", True), ("false", False), ("int", 0),
        ("float", 1.0), ("array", []), ("nested-array", [[{}]]), ("string", "example"),
    ):
        encoded = json.dumps(value).encode()
        probe("json-root/" + label, "parse", encoded.ljust(10, b" "), "DENY")
    # This is valid JSON below the byte ceiling, but never a permitted object.
    # A parser resource error must be reported as ERROR, not recast as a denial.
    probe("json-root/deep-array-within-byte-limit", "parse", b"[" * 1005 + b"0" + b"]" * 1005, "DENY")
    for label, malformed in (
        ("trailing-comma", raw[:-1] + b",}"),
        ("truncated-object", raw[:-1]),
        ("second-object", raw + b"{}"),
        ("single-quoted-key", raw.replace(b'"schema"', b"'schema'", 1)),
        ("unquoted-key", raw.replace(b'"schema"', b"schema", 1)),
        ("leading-junk", b"not-json " + raw),
    ):
        probe("json-syntax/" + label, "parse", malformed, "DENY")
    for label, malformed in (
        ("invalid-start", b"\xff" + raw),
        ("invalid-continuation", raw.replace(b"fixture-001", b"fixture-\xc3(", 1)),
        ("truncated-sequence", raw + b"\xe2\x82"),
        ("overlong-nul", raw.replace(b"fixture-001", b"fixture-\xc0\x80", 1)),
        ("surrogate-utf8", raw.replace(b"fixture-001", b"fixture-\xed\xa0\x80", 1)),
        ("bom", b"\xef\xbb\xbf" + raw),
    ):
        probe("utf8/" + label, "parse", malformed, "DENY")

    for field in base:
        doc = dict(base)
        del doc[field]
        probe("missing-field/" + field, "parse", _wire(doc), "DENY")
    for field, value in (("extra", None), ("max_cost_usd", 0), ("provider_access_verified", False)):
        probe("unknown-field/" + field, "parse", _wire(dict(base, **{field: value})), "DENY")
    for field in _STRING_FIELDS:
        for label, value in (("none", None), ("false", False), ("int", 0), ("list", []), ("dict", {})):
            probe("field-type/" + field + "/" + label, "parse", _wire(dict(base, **{field: value})), "DENY")
    for index, value in enumerate(("artifact-packet/v2", "Artifact-packet/v1")):
        probe("schema/value-" + str(index), "parse", _wire(dict(base, schema=value)), "DENY")
    for index, value in enumerate(("private", "public", "Public-Synthetic")):
        probe("data-class/value-" + str(index), "parse", _wire(dict(base, data_class=value)), "DENY")

    invalid_patterns = {
        "artifact_id": (
            ("length-2", "ab"), ("length-65", "a" * 65), ("uppercase", "Abc"),
            ("leading-digit", "1ab"), ("underscore", "a_b"), ("dot", "a.b"),
            ("unicode", "ébc"), ("newline", "abc\n"), ("empty", ""),
        ),
        "source_sha": (
            ("other-valid-source", "b" * 40), ("uppercase", "A" * 40),
            ("length-39", "a" * 39), ("length-41", "a" * 41), ("all-zero-untrusted", "0" * 40),
        ),
        "locator": (
            ("bucket-length-2", "fixture://ab/object"),
            ("object-length-2", "fixture://bucket/ab"),
            ("bucket-length-49", "fixture://" + "a" * 49 + "/object"),
            ("object-length-49", "fixture://bucket/" + "a" * 49),
            ("real-scheme", "https://bucket/object"), ("dotdot", "fixture://bucket/../object"),
            ("encoded-traversal", "fixture://bucket/%2e%2e"), ("query", "fixture://bucket/object?q=a"),
            ("fragment", "fixture://bucket/object#x"), ("backslash", "fixture://bucket\\object"),
            ("unicode", "fixture://bücket/object"), ("newline", "fixture://bucket/object\n"),
        ),
        "revision": (
            ("empty-suffix", "rev-"), ("suffix-length-33", "rev-" + "0" * 33),
            ("uppercase", "rev-A"), ("missing-prefix", "abc"), ("punctuation", "rev-a-b"),
            ("unicode", "rev-١"), ("newline", "rev-a\n"), ("control", "rev-\x00"),
        ),
        "sha256": (
            ("length-63", "a" * 63), ("length-65", "a" * 65), ("uppercase", "A" * 64),
            ("nonhex", "g" * 64), ("unicode", "０" * 64), ("newline", "a" * 64 + "\n"),
            ("leading-space", " " + "a" * 64), ("empty", ""),
        ),
    }
    for field, values in invalid_patterns.items():
        for label, value in values:
            probe("field-pattern/" + field + "/" + label, "parse", _wire(dict(base, **{field: value})), "DENY")
    # The same forbidden non-ASCII value is rejected in literal and escaped JSON.
    probe("unicode/literal-utf8-id", "parse", _wire(dict(base, artifact_id="ébc"), ensure_ascii=False), "DENY")

    for label, value in (
        ("true", True), ("false", False), ("none", None), ("float-zero", 0.0),
        ("float-one", 1.0), ("string", "0"), ("negative", -1),
        ("over-max-by-one", 65537), ("dict", {}), ("list", []),
    ):
        probe("size/" + label, "parse", _wire(dict(base, size_bytes=value)), "DENY")
    for token in (b"NaN", b"Infinity", b"-Infinity"):
        bad_number = raw.replace(b'"size_bytes":' + str(len(_PAYLOAD)).encode(), b'"size_bytes":' + token)
        probe("json-number/" + token.decode(), "parse", bad_number, "DENY")
    for label, token in (("exponent-integral-value", b"1e0"), ("exponent-overflow", b"1e9999")):
        bad_number = raw.replace(b'"size_bytes":' + str(len(_PAYLOAD)).encode(), b'"size_bytes":' + token)
        probe("json-number/" + label, "parse", bad_number, "DENY")

    # Every name is duplicated both identically and with both conflicting orders.
    alternatives = {
        "schema": "artifact-packet/v2", "artifact_id": "fixture-other",
        "source_sha": "b" * 40, "data_class": "private",
        "locator": "fixture://other-bucket/other-object", "revision": "rev-2",
        "sha256": "0" * 64, "size_bytes": len(_PAYLOAD) + 1,
    }
    for field, original in base.items():
        pairs = list(base.items())
        probe("duplicate/" + field + "/identical", "parse", _pairs_wire(pairs + [(field, original)]), "DENY")
        probe("duplicate/" + field + "/conflict-first", "parse", _pairs_wire([(field, alternatives[field])] + pairs), "DENY")
        probe("duplicate/" + field + "/conflict-last", "parse", _pairs_wire(pairs + [(field, alternatives[field])]), "DENY")
    probe("duplicate/escaped-name-identical", "parse", raw[:-1] + b',"artifact_\\u0069d":"fixture-001"}', "DENY")
    probe("duplicate/escaped-name-conflicting", "parse", b'{"\\u0073chema":"artifact-packet/v2",' + raw[1:], "DENY")

    for label, value in (
        ("none", None), ("false", False), ("integer", 1), ("bytes", b"rev-1"),
        ("list", ["rev-1"]), ("different", "rev-2"), ("empty", ""), ("newline", "rev-1\n"),
    ):
        probe("observed-revision/" + label, "verify", raw, "DENY", revision=value)
    for label, value in (
        ("none", None), ("false", False), ("integer", len(_PAYLOAD)),
        ("text", _PAYLOAD.decode()), ("bytearray", bytearray(_PAYLOAD)),
        ("memoryview", memoryview(_PAYLOAD)), ("list", list(_PAYLOAD)),
    ):
        probe("payload-type/" + label, "verify", raw, "DENY", payload=value)
    probe("payload-change/append-one", "verify", raw, "DENY", payload=_PAYLOAD + b"!")
    probe("payload-change/remove-one", "verify", raw, "DENY", payload=_PAYLOAD[:-1])
    probe("payload-change/flip-one-bit", "verify", raw, "DENY", payload=bytes([_PAYLOAD[0] ^ 1]) + _PAYLOAD[1:])
    probe("payload-change/declared-hash", "verify", _wire(dict(base, sha256="0" * 64)), "DENY")

    def identifier(length):
        return rng.choice("abcdefghijklmnopqrstuvwxyz") + "".join(
            rng.choice("abcdefghijklmnopqrstuvwxyz0123456789-") for _ in range(length - 1)
        )

    # Generation changes legal contents, not the expected decision rule. Each
    # group checks reserialization and then independently changes each binding.
    for index in range(6):
        prefix = "generated/" + str(index)
        good_payload = rng.randbytes(rng.choice((1, 2, 3, 7, 31, 255, 1024, 4096)))
        source = format(rng.getrandbits(160), "040x")
        revision = "rev-" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.randint(1, 32)))
        doc = _document(
            good_payload, source_sha=source, revision=revision,
            artifact_id=identifier(rng.randint(3, 64)),
            locator="fixture://" + identifier(rng.randint(3, 48)) + "/" + identifier(rng.randint(3, 48)),
        )
        encoded = _wire(doc)
        probe(prefix + "/parse", "parse", encoded, "ACCEPT", trusted=source, doc=doc)
        baseline_receipt = probe(prefix + "/verify", "verify", encoded, "ACCEPT", trusted=source,
                                 revision=revision, payload=good_payload, doc=doc)
        # If a supplied implementation returned corrupt content, its baseline
        # case already failed; use the independently derived semantic reference.
        semantic_reference = _receipt(doc, encoded, source, good_payload)
        if _same_map(baseline_receipt, semantic_reference):
            semantic_reference = baseline_receipt
        keys = sorted(doc)
        rng.shuffle(keys)
        if keys == sorted(doc):
            keys[0], keys[1] = keys[1], keys[0]
        permuted = _wire({key: doc[key] for key in keys}, sort_keys=False)
        whitespace = b"\t\n " + _wire(doc, indent="\t") + b"\r\n "
        escaped = encoded.replace(b'"schema"', b'"\\u0073chema"', 1).replace(
            b'"artifact-packet/v1"', b'"\\u0061rtifact-packet/v1"', 1
        )
        for label, transformed in (("permutation", permuted), ("whitespace", whitespace), ("ascii-escapes", escaped)):
            probe(prefix + "/json-" + label, "verify", transformed, "ACCEPT", trusted=source,
                  revision=revision, payload=good_payload, doc=doc,
                  semantic_reference=semantic_reference, different_wire_from=encoded)
        flipped = bytes([good_payload[0] ^ (1 << rng.randrange(8))]) + good_payload[1:]
        probe(prefix + "/same-length-payload-change", "verify", encoded, "DENY", trusted=source,
              revision=revision, payload=flipped)
        changed_payload = flipped + b"\x00"
        changed_payload_doc = dict(
            doc, sha256=hashlib.sha256(changed_payload).hexdigest(), size_bytes=len(changed_payload)
        )
        probe(prefix + "/payload-hash-and-length-change-matched", "verify", _wire(changed_payload_doc), "ACCEPT",
              trusted=source, revision=revision, payload=changed_payload, doc=changed_payload_doc)
        other_source = ("0" if source[0] != "0" else "1") + source[1:]
        rebound = dict(doc, source_sha=other_source)
        probe(prefix + "/source-change-matched", "verify", _wire(rebound), "ACCEPT", trusted=other_source,
              revision=revision, payload=good_payload, doc=rebound)
        probe(prefix + "/source-change-unmatched", "verify", _wire(rebound), "DENY", trusted=source,
              revision=revision, payload=good_payload)
        other_revision = "rev-z" if revision != "rev-z" else "rev-y"
        revised = dict(doc, revision=other_revision)
        probe(prefix + "/revision-change-matched", "verify", _wire(revised), "ACCEPT", trusted=source,
              revision=other_revision, payload=good_payload, doc=revised)
        probe(prefix + "/revision-change-unmatched", "verify", _wire(revised), "DENY", trusted=source,
              revision=revision, payload=good_payload)

    return {"seed": seed, "cases": cases, "invocation_count": invocation_count}
