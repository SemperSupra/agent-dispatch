#!/usr/bin/env python3
"""Read-only qualification of fixed public build and predecessor evidence ZIPs.

No extraction, execution of artifact bytes, rebuild, or live runtime admission.
The two inputs to the build comparison are distinct executable identities.
"""
import base64
import copy
import hashlib
import importlib.util
import io
import json
import pathlib
import sys
import zipfile

CANDIDATE = "722f4b11505a2fa2b96590dd87e491f0352237fb"
GPU = "c0031a40ce0a7b20c4d9d9668789e249bbc97dd592df5706af50a72952d6d6aa"
I2C = "167464d1c088ddd3cc4c2d14fc945ab799b91356d7ac9c16ab70045308f6f4ba"
PREDECESSOR = "754a38ca0eb2fb05ba4c5b9c3d605ecf1dc070876853972438fafe81afcf0967"
MERGE = "be483ad201feee1da35dbe9ae2f82de219e38f71"
BUILD_PINS = (
    (15737967772, 6545003, "42d6dc6ff953074186cace2466a3e65f6c4ecf8a0cc9a56ad5ebf845ff28813c",
     "66eccc1515c4a0b9fa62df1d35b1bb0d2877685b7ad586cc72fd3ef6719a1dbe",
     "c5bdd5c47b9d1e3d1c609d48e68380d0c1c2bf39"),
    (15740161981, 6546153, "de1bd61bbef85a9765c92f84fce0be11bebe5e46ced80c4927a847abc9a5a530",
     "6f41f65383ac7ad3fdbd8a42012ad29045f0bffd4344d48b7b23aaa078197b41", MERGE),
)
TRANSPORT_PIN = (15739942342, 13847, "76d8fe99926de82370b57774a5f8006cddcfe811aeca0978d26dd590d0d29298")
BUILD_NAMES = set("""executing-source.txt candidate-source-ref.txt source-cases.txt
donor-revision.txt candidate.diff candidate-source-sha256.txt QEMU-LICENSE.txt
unstripped-sha256.txt tegra-qemu-system-aarch64 binary-sha256.txt elf-dynamic.txt
elf-versions.txt elf-program-headers.txt submodules.txt build-environment.txt receipt.json""".split())
TAPE_NAMES = set("""executing-source.txt binary-sha256.txt receipt.json replay.json
clean.stderr killed.stderr clean.tape.json killed.tape.json""".split())

def need(value, message):
    if not value:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def strict_json(data):
    def pairs(items):
        result = {}
        for k, v in items:
            need(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    return json.loads(data, object_pairs_hook=pairs)

def archive(raw, pin, names):
    need(len(raw) == pin[1] and sha(raw) == pin[2], "archive identity")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        info = z.infolist()
        need(len(info) == len(names) and set(z.namelist()) == names, "exact unique members")
        need(all(not i.is_dir() and 0 <= i.file_size <= 40 * 1024**2 for i in info)
             and sum(i.file_size for i in info) <= 48 * 1024**2, "member bounds")
        need(z.testzip() is None, "CRC")
        return {name: z.read(name) for name in names}

def build(m, pin):
    binary = m["tegra-qemu-system-aarch64"]
    r = strict_json(m["receipt.json"])
    need(m["executing-source.txt"].decode().strip() == pin[4], "executing source")
    need(m["candidate-source-ref.txt"].decode().strip() == CANDIDATE, "candidate source")
    need(m["donor-revision.txt"].decode().strip() == "1e835d58bbf9ad818047ceba2257f1dcbda3911b", "donor")
    need(set(line.split()[0] for line in m["candidate-source-sha256.txt"].decode().splitlines()) == {GPU, I2C}, "source digests")
    need(binary.startswith(b"\x7fELF") and len(binary) == 32792096 and sha(binary) == pin[3], "executable identity")
    need(m["binary-sha256.txt"].decode().split()[0] == pin[3], "binary manifest")
    need(r["schema"] == "cre.gpu.r74.build-custody/1" and r["candidate_ref"] == CANDIDATE
         and r["gpu_source_sha256"] == GPU and r["binary_sha256"] == pin[3]
         and type(r["binary_bytes"]) is int and r["binary_bytes"] == len(binary), "receipt binding")
    need(r["candidate_launched"] is False and r["owner_admission"] is False
         and r["production_selected"] is False and r["native_r75"] == "NOT_RUN", "receipt scope")
    return {"artifact_id": pin[0], "zip_sha256": pin[2], "binary_sha256": pin[3],
            "binary_bytes": len(binary), "executing_source": pin[4], "members": len(m)}

def refuses(fn):
    try:
        fn()
    except (ValueError, KeyError, TypeError, RuntimeError, zipfile.BadZipFile):
        return True
    raise ValueError("negative control accepted")

def builds(paths):
    raw = [pathlib.Path(p).read_bytes() for p in paths]
    members = [archive(b, p, BUILD_NAMES) for b, p in zip(raw, BUILD_PINS)]
    results = [build(m, p) for m, p in zip(members, BUILD_PINS)]
    need(results[0]["binary_sha256"] != results[1]["binary_sha256"], "expected distinct executable identities")
    mutated = dict(members[0])
    binary = mutated["tegra-qemu-system-aarch64"]
    mutated["tegra-qemu-system-aarch64"] = binary[:-1] + bytes([binary[-1] ^ 1])
    scope = dict(members[0])
    r = strict_json(scope["receipt.json"]); r["owner_admission"] = True
    scope["receipt.json"] = json.dumps(r).encode()
    swapped = dict(members[0])
    swapped["tegra-qemu-system-aarch64"] = members[1]["tegra-qemu-system-aarch64"]
    controls = {
        "wrong_archive_pin": refuses(lambda: archive(raw[1], BUILD_PINS[0], BUILD_NAMES)),
        "changed_archive_byte": refuses(lambda: archive(raw[0][:-1] + bytes([raw[0][-1] ^ 1]), BUILD_PINS[0], BUILD_NAMES)),
        "wrong_binary": refuses(lambda: build(mutated, BUILD_PINS[0])),
        "wrong_scope": refuses(lambda: build(scope, BUILD_PINS[0])),
        "same_size_other_binary": refuses(lambda: build(swapped, BUILD_PINS[0])),
    }
    return {"classification": "PASS", "scope": "exact public archive bytes only",
            "builds": results, "bit_reproducible_pair": False, "negative_controls": controls,
            "candidate_launched": False, "native_r75": "NOT_RUN"}

def identity(tape):
    spawn = [r for r in tape if r["kind"] == "spawn"]
    proc = [r for r in tape if r["kind"] == "process_identity"]
    peers = [r for r in tape if r["kind"] == "peer"]
    need(len(spawn) == len(proc) == 1 and len(peers) == 2, "occurrence")
    p = proc[0]
    need(all(type(p[k]) is int and p[k] > 0 for k in ("pid", "start_ticks", "exe_ino"))
         and type(p["exe_dev"]) is int and p["exe_dev"] >= 0
         and type(spawn[0]["pid"]) is int and p["pid"] == spawn[0]["pid"]
         and p["exe_sha256"] == PREDECESSOR, "process identity")
    need({r["role"] for r in peers} == {"qmp", "qtest"} and
         all(type(r[k]) is int and r[k] >= 0 for r in peers
             for k in ("uid", "gid", "socket_dev", "socket_ino")) and
         all(type(r["pid"]) is int and r["pid"] == p["pid"] and r["socket_ino"] > 0
             and spawn[0]["seq"] < p["seq"] < r["seq"] for r in peers), "peer identity")
    need(len({(r["socket_dev"], r["socket_ino"]) for r in peers}) == 2
         and len({(r["uid"], r["gid"]) for r in peers}) == 1, "peer consistency")
    return {"pid": p["pid"], "start_ticks": p["start_ticks"], "peer_roles": 2}

def tape_receipt(raw, row, expected):
    label, classification, rc, records, wire_bytes = expected
    tape = strict_json(raw)
    need(isinstance(tape, list) and len(tape) == records, "record count")
    total = sum(len(base64.b64decode(r["bytes_b64"], validate=True)) for r in tape if r["kind"] == "wire")
    need(total == wire_bytes, "wire byte count")
    need(row["label"] == label and row["classification"] == classification
         and type(row["returncode"]) is int and row["returncode"] == rc
         and row["records"] == records and row["wire_bytes"] == wire_bytes
         and row["raw_tape_sha256"] == sha(raw), "tape receipt binding")
    need(row["closed"] is True and row["failure"] is None
         and row["custody_seal"] == (sha(raw) if rc == 0 else None), "terminal seal")
    return tape

def transport(path, checker):
    m = archive(pathlib.Path(path).read_bytes(), TRANSPORT_PIN, TAPE_NAMES)
    need(m["executing-source.txt"].decode().strip() == MERGE, "transport source")
    need(m["binary-sha256.txt"].decode().strip() == PREDECESSOR, "predecessor pin")
    r = strict_json(m["receipt.json"])
    need(r["schema"] == "cre.gpu.r75.predecessor-transport/1" and r["binary_sha256"] == PREDECESSOR
         and r["native_r75"] == "NOT_RUN" and r["active_r74_r72_composition"] == "UNKNOWN"
         and r["physical_equivalence"] is False and len(r["rows"]) == 2, "receipt scope")
    # The checker is independently retrieved from a pinned, public Git blob.
    spec = importlib.util.spec_from_file_location("pinned_transport", checker)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    retained = strict_json(m["replay.json"])
    rows = []
    tapes = []
    expected = (("clean", "PASS", 0, 100, 15574), ("killed", "FAIL", -9, 96, 15469))
    for i, e in enumerate(expected):
        raw = m[e[0] + ".tape.json"]
        tape = tape_receipt(raw, r["rows"][i], e)
        occurrence = identity(tape)
        replay = mod.replay_structure(tape)
        need(replay == retained["replay"][i] and replay["exit"] == e[2], "independent replay")
        tapes.append(tape)
        rows.append({"label": e[0], "classification": e[1], "tape_sha256": sha(raw),
                     "records": e[3], "wire_bytes": e[4], "identity_fields": occurrence,
                     "replay": replay})
    clean = tapes[0]
    missing = copy.deepcopy(clean); next(x for x in missing if x["kind"] == "process_identity").pop("start_ticks")
    foreign = copy.deepcopy(clean); next(x for x in foreign if x["kind"] == "peer")["uid"] += 1
    duplicate = copy.deepcopy(clean); peers = [x for x in duplicate if x["kind"] == "peer"]
    peers[1]["socket_dev"], peers[1]["socket_ino"] = peers[0]["socket_dev"], peers[0]["socket_ino"]
    bad = dict(r["rows"][0], custody_seal=None)
    controls = {"missing_start_ticks": refuses(lambda: identity(missing)),
                "inconsistent_peer_uid": refuses(lambda: identity(foreign)),
                "same_endpoint_twice": refuses(lambda: identity(duplicate)),
                "missing_positive_seal": refuses(lambda: tape_receipt(m["clean.tape.json"], bad, expected[0]))}
    return {"classification": "PASS", "scope": "retained predecessor observations only",
            "artifact_id": TRANSPORT_PIN[0], "zip_sha256": TRANSPORT_PIN[2], "rows": rows,
            "negative_controls": controls, "native_r75": "NOT_RUN",
            "peer_uid_authenticated_by_replay": False, "clock_scope": "supervisor observation order"}

if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: verify.py build FIRST.zip FINAL.zip | transport TAPE.zip CHECKER.py")
    mode, first, second = sys.argv[1:]
    need(mode in ("build", "transport"), "mode")
    print(json.dumps(builds([first, second]) if mode == "build" else transport(first, second),
                     sort_keys=True, indent=2))
