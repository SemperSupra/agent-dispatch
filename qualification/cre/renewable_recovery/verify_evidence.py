#!/usr/bin/env python3
"""Read-only, bounded verifier for retained renewable recovery evidence."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import warnings
import zipfile

PREFIX = "cre-renewable-evidence/"
JSON_FILES = {PREFIX + n + ".json" for n in ("audit", "consumer", "parent", "producer")}
BUILD_LOG = "cre-renewable-build.log"
NATIVE_LOG = "cre-renewable-native.log"
NAMES = JSON_FILES | {BUILD_LOG, NATIVE_LOG}
MAX_ARCHIVE = 1024 * 1024
MAX_MEMBER = 128 * 1024
SOURCE = "6278540ca3a31b5ed8a627686d296f122d0a2811aa2b3135177fbe8a515d4581"
OLD_GUEST = "a114805c60962d4965fb0c15f90385b1f3f1b690ab8a1b81a3df16b454be911d"
SOURCE_PATHS = {
    ".github/workflows/cre-renewable-recovery.yml",
    "qualification/cre/renewable_recovery/fixture.py",
    "qualification/cre/renewable_recovery/main.go",
    "qualification/cre/renewable_recovery/go.mod",
    "qualification/cre/protected_recovery/produce.py",
    "qualification/cre/protected_recovery/recover.S",
    "qualification/cre/protected_recovery/LICENSE",
    "qualification/cre/primitive_smoke/sealed/sealed.go",
    "qualification/cre/primitive_smoke/sealed/sealed_linux_amd64.go",
}
VERIFIER = "qualification/cre/renewable_recovery/verify_evidence.py"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hex_id(value, size):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None


def decimal_id(value):
    return type(value) is str and re.fullmatch("[1-9][0-9]{0,19}", value) is not None


def unique_pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def invalid_constant(_):
    raise ValueError("nonfinite JSON value")


def record(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                       parse_constant=invalid_constant)
    need(type(value) is dict, "receipt object required")
    return value


def unpack(raw, digest):
    need(0 < len(raw) <= MAX_ARCHIVE and sha(raw) == digest, "archive identity")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        need(len(infos) == len(NAMES) and {i.filename for i in infos} == NAMES,
             "exact member set")
        need(all(not i.is_dir() and not i.flag_bits & 1 and
                 i.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and
                 0 < i.file_size <= MAX_MEMBER for i in infos),
             "member bounds or format")
        need(sum(i.file_size for i in infos) <= MAX_ARCHIVE, "total member bounds")
        # No extraction, execution, or path lookup through archive names.
        return {name: z.read(name) for name in NAMES}


def verify(raw, digest, run_id, attempt, checkout):
    need(hex_id(digest, 64) and hex_id(checkout, 40) and
         decimal_id(run_id) and decimal_id(attempt), "external identity pins")
    members = unpack(raw, digest)
    a, c, g, p = [record(members[PREFIX + name + ".json"])
                  for name in ("audit", "consumer", "parent", "producer")]
    for item, name in ((a, "audit"), (c, "consumer"), (g, "parent"), (p, "producer")):
        need(item["schema"] == "cre.renewable-recovery-" + name + "/1", "receipt schema")
        need(item["historical_archive_reused"] is False, "historical substitution")
    need(a["run_id"] == run_id and a["run_attempt"] == attempt and
         a["checkout"] == p["checkout"] == checkout, "run, attempt or checkout mismatch")
    need(a["outcome"] == c["outcome"] == g["outcome"] == "PASS", "terminal verdict")
    bundle = a["bundle_sha256"]
    size = a["bundle_bytes"]
    need(hex_id(bundle, 64) and type(size) is int and 0 < size <= 65536, "bundle identity")
    need(all(r["bundle_sha256"] == bundle for r in (c, g, p)) and
         all(type(r["bundle_bytes"]) is int and r["bundle_bytes"] == size for r in (c, p)),
         "bundle reconciliation")
    seals = c["effective_seals"]
    need(type(seals) is int and 0 <= seals <= 0x7fffffff and seals & 15 == 15,
         "required seals or invalid kernel seal domain")
    expected = {"bytes": size, "sha256": bundle, "seals": seals}
    for phase in ("before", "after"):
        observed = g[phase]
        need(type(observed) is dict and type(observed["bytes"]) is int and
             type(observed["seals"]) is int and
             observed == expected, "parent/witness protection mismatch")
    need(all(g[k] is True for k in ("unsealed_refused", "wrong_expected_refused",
                                     "original_preserved", "closed_refused")), "parent controls")
    manifest = a["source_sha256"]
    operator_sources = {VERIFIER,
                        "qualification/cre/renewable_recovery/audit.py",
                        "qualification/cre/renewable_recovery/operate.py"}
    need(type(manifest) is dict and
         set(manifest) in (SOURCE_PATHS, SOURCE_PATHS | {VERIFIER},
                           SOURCE_PATHS | operator_sources) and
         all(hex_id(v, 64) for v in manifest.values()), "source manifest shape")
    pins = p["member_sha256"]
    need(type(pins) is dict and
         set(pins) == {"recover.S", "recover-mips", "LICENSE", "Dockerfile.workcell"} and
         all(hex_id(v, 64) for v in pins.values()), "producer member identities")
    need(manifest["qualification/cre/protected_recovery/recover.S"] ==
         pins["recover.S"] == SOURCE and
         manifest["qualification/cre/protected_recovery/LICENSE"] == pins["LICENSE"],
         "source or license identity")
    need(c["independent_rebuild_equal"] is True and c["guest_sha256"] == pins["recover-mips"] and
         p["historical_guest_sha256_match"] is (pins["recover-mips"] == OLD_GUEST),
         "rebuild reconciliation")
    need(c["negative_admission"] == ["wrong_digest", "changed_archive", "wrong_source",
                                      "missing_member"], "negative admission controls")
    need(c["protection"] == ["write_denied", "shrink_denied", "grow_denied",
                              "shared_map_denied", "private_cow_original_preserved"],
         "descriptor controls")
    need(c["owned_container_inventory_empty"] is True and c["owned_image_retired"] is True,
         "retirement")
    cases = c["fresh_runtime_cases"]
    expect = [("renewed_positive", 0, "0efffaaa"),
              ("renewed_malformed", 42, "ffffffff"), ("renewed_second", 0, "00808080")]
    need(type(cases) is list and len(cases) == len(expect), "runtime case count")
    common = {"exact_identity", "effective_provider_config", "exact_mount_modes", "terminal_state",
              "protected_input_unchanged", "output_scope", "owned_inventory_empty"}
    count = 0
    for case, (name, rc, output) in zip(cases, expect):
        need(type(case) is dict and type(case["exit"]) is int and
             (case["case"], case["exit"], case["output"]) == (name, rc, output), "case oracle")
        keys = common | ({"guest_malformed_refusal", "scratch_preserved"} if rc == 42 else
                         {"guest_success_and_denial_path", "independent_recovered_bytes"})
        checks = case["checks"]
        need(type(checks) is dict and set(checks) == keys and
             all(v is True for v in checks.values()), "runtime controls")
        count += len(checks)
    need(type(a["native_runtime_controls"]) is int and a["native_runtime_controls"] == count == 27,
         "runtime control total")
    build = members[BUILD_LOG].decode("utf-8").splitlines()
    native = members[NATIVE_LOG].decode("utf-8").splitlines()
    need(build.count("SOURCE_DERIVED_BUNDLE_PASS " + bundle) == 1, "build marker")
    fresh, parent = "FRESH_SEALED_RECOVERY_PASS", "PARENT_NATIVE_SEAL_PASS " + bundle
    need(native.count(fresh) == native.count(parent) == 1 and native.index(fresh) < native.index(parent),
         "native log reconciliation")
    return {"schema": "cre.renewable-recovery-evidence-verification/1", "outcome": "PASS",
            "scope": "retained archive identity and receipt consistency only",
            "archive_sha256": digest, "archive_bytes": len(raw), "run_id": run_id,
            "run_attempt": attempt, "checkout": checkout, "bundle_sha256": bundle,
            "source_manifest_entries": len(manifest), "reported_runtime_controls": count,
            "new_runtime_execution": False, "source_bytes_independently_rehashed": False,
            "provider_attestation_verified": False}


def pack(members, duplicate=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, value in sorted(members.items()):
            z.writestr(name, value)
        if duplicate:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                z.writestr(BUILD_LOG, members[BUILD_LOG])
    return buf.getvalue()


def self_test(directory, run_id, attempt, checkout):
    members = {name: (directory / name).read_bytes() for name in NAMES}
    raw = pack(members)
    identity = (run_id, attempt, checkout)
    good = verify(raw, sha(raw), *identity)
    print(json.dumps(good, sort_keys=True))
    refused = []

    def refuse(label, data, digest, pins=identity):
        try:
            verify(data, digest, *pins)
        except (ValueError, KeyError, TypeError, UnicodeError, zipfile.BadZipFile):
            refused.append(label)
            return
        raise RuntimeError("negative evidence admitted: " + label)

    def mutated(name, edit):
        changed = dict(members)
        value = record(changed[PREFIX + name + ".json"])
        edit(value)
        changed[PREFIX + name + ".json"] = json.dumps(value).encode()
        return pack(changed)

    refuse("wrong_archive_digest", raw, "0" * 64)
    refuse("wrong_run", raw, sha(raw), (str(int(run_id) + 1), attempt, checkout))
    refuse("wrong_attempt", raw, sha(raw), (run_id, str(int(attempt) + 1), checkout))
    refuse("wrong_checkout", raw, sha(raw), (run_id, attempt, "0" * 40))
    duplicate = pack(members, duplicate=True)
    refuse("duplicate_member", duplicate, sha(duplicate))
    missing = pack({k: v for k, v in members.items() if k != NATIVE_LOG})
    refuse("missing_log", missing, sha(missing))
    huge = pack(dict(members, **{BUILD_LOG: b"x" * (MAX_MEMBER + 1)}))
    refuse("oversize_member", huge, sha(huge))
    changed = dict(members)
    changed[PREFIX + "audit.json"] = b'{"schema":"duplicate",' + changed[PREFIX + "audit.json"].lstrip()[1:]
    dup_json = pack(changed)
    refuse("duplicate_json_key", dup_json, sha(dup_json))
    # Contradictory but mutually matching kernel observations must be refused.
    for impossible in (-1, 0x8000000f):
        changed = dict(members)
        for name in ("consumer", "parent"):
            key = PREFIX + name + ".json"
            value = record(changed[key])
            if name == "consumer":
                value["effective_seals"] = impossible
            else:
                for phase in ("before", "after"):
                    value[phase]["seals"] = impossible
            changed[key] = json.dumps(value).encode()
        bad_seals = pack(changed)
        refuse("impossible_seals_" + str(impossible), bad_seals, sha(bad_seals))
    changes = [
        ("nonobject_manifest", "audit", lambda x: x.update(source_sha256=list(x["source_sha256"]))),
        ("nonobject_member_pins", "producer", lambda x: x.update(member_sha256=list(x["member_sha256"]))),
        ("nonobject_runtime_checks", "consumer", lambda x: x["fresh_runtime_cases"][0].update(
            checks=list(x["fresh_runtime_cases"][0]["checks"]))),
        ("false_parent_seal", "parent", lambda x: x["after"].update(seals=0)),
        ("wrong_source", "producer", lambda x: x["member_sha256"].update({"recover.S": "0"*64})),
        ("bad_case_output", "consumer", lambda x: x["fresh_runtime_cases"][0].update(output="ffffffff")),
        ("boolean_exit", "consumer", lambda x: x["fresh_runtime_cases"][0].update(exit=False)),
        ("missing_negative", "consumer", lambda x: x["negative_admission"].pop()),
        ("unretired_image", "consumer", lambda x: x.update(owned_image_retired=False)),
        ("historical_substitution", "audit", lambda x: x.update(historical_archive_reused=True)),
    ]
    for label, name, edit in changes:
        data = mutated(name, edit)
        refuse(label, data, sha(data))
    wrong_log = pack(dict(members, **{NATIVE_LOG: b"FRESH_SEALED_RECOVERY_PASS\n"}))
    refuse("missing_parent_marker", wrong_log, sha(wrong_log))
    print(json.dumps({"schema": "cre.renewable-recovery-evidence-critic/1",
                      "outcome": "PASS", "positive": 1, "negative": len(refused),
                      "refused": refused}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("describe", help="machine-readable capability and scope")
    check = commands.add_parser("verify", help="verify a retained ZIP against independently acquired pins")
    check.add_argument("--archive", type=Path, required=True)
    check.add_argument("--sha256", required=True)
    test = commands.add_parser("self-test", help="qualification only: exercise real retained receipts")
    test.add_argument("--directory", type=Path, required=True)
    for command in (check, test):
        command.add_argument("--run-id", required=True)
        command.add_argument("--run-attempt", required=True)
        command.add_argument("--checkout", required=True)
    args = parser.parse_args()
    if args.command == "describe":
        print(json.dumps({"schema": "cre.renewable-recovery-evidence-capability/1",
                          "capability": "offline retained renewable recovery evidence verifier",
                          "interface": "CLI", "requires": ["Python 3", "trusted archive SHA256",
                              "trusted run ID", "trusted run attempt", "trusted checkout SHA"],
                          "max_archive_bytes": MAX_ARCHIVE, "max_member_bytes": MAX_MEMBER,
                          "effects": "read-only; no target execution, extraction, network or provider access",
                          "exit_codes": {"0": "verification/description success", "1": "evidence rejected",
                                         "2": "invalid command"}, "scope": "not runtime or release admission"},
                         sort_keys=True))
        return 0
    try:
        if args.command == "self-test":
            self_test(args.directory, args.run_id, args.run_attempt, args.checkout)
        else:
            with args.archive.open("rb") as f:
                raw = f.read(MAX_ARCHIVE + 1)
            print(json.dumps(verify(raw, args.sha256, args.run_id, args.run_attempt, args.checkout),
                             sort_keys=True))
        return 0
    except (ValueError, KeyError, TypeError, OSError, UnicodeError, zipfile.BadZipFile, RuntimeError) as exc:
        # Keep rejection typed without echoing archive-controlled values.
        print(json.dumps({"schema": "cre.renewable-recovery-evidence-verification/1",
                          "outcome": "REJECTED", "error_type": type(exc).__name__}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
