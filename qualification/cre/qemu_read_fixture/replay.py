#!/usr/bin/env python3
"""Independent offline verifier of fixed source-known host trace projections."""
import argparse
import copy
import hashlib
import json
import re
from pathlib import Path

ARMS = {"read": 0, "missing": 4, "denied": 5}
LIMIT = 1024 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
SOURCE = re.compile(r"[a-f0-9]{40}\Z")
ARM_KEYS = {"arm", "path", "captureStatus", "records", "traceBytes", "guestExit", "fixtureUnchanged"}

def verdict(arm, expected_arm):
    if not isinstance(arm, dict) or set(arm) != ARM_KEYS:
        return "UNKNOWN"
    if expected_arm not in ARMS or arm["arm"] != expected_arm:
        return "UNKNOWN"
    path = arm["path"]
    if not isinstance(path, str) or not re.fullmatch(r"/tmp/cre-qemu-[a-z0-9_]{8}/" + expected_arm, path):
        return "UNKNOWN"
    if (arm["captureStatus"] != "PROJECTED" or type(arm["guestExit"]) is not int
            or arm["guestExit"] != ARMS[expected_arm] or arm["fixtureUnchanged"] is not True
            or type(arm["traceBytes"]) is not int or not 0 < arm["traceBytes"] < LIMIT):
        return "UNKNOWN"
    records = arm["records"]
    if not isinstance(records, list) or len(records) != (4 if expected_arm == "read" else 2):
        return "UNKNOWN"
    events = []
    pids = set()
    for line in records:
        if not isinstance(line, str) or len(line) > 512:
            return "UNKNOWN"
        match = re.fullmatch(r"([1-9][0-9]{0,9}) +([ -~]+)", line)
        if not match:
            return "UNKNOWN"
        pids.add(match[1])
        events.append(match[2])
    if len(pids) != 1:
        return "UNKNOWN"
    # This independent parser does not import the producer or its classifier.
    opened, sep, result = events[0].partition(" = ")
    if not sep:
        # strace may align return values with multiple spaces.
        opened, sep, result = re.split(r"( += )", events[0], maxsplit=1) if re.search(r" += ", events[0]) else ("", "", "")
    opened = opened.rstrip()
    allowed = ('open("' + path + '", ', 'openat(AT_FDCWD, "' + path + '", ',
               'openat(AT_FDCWD<' + path.rsplit("/", 1)[0] + '>, "' + path + '", ')
    prefix = next((x for x in allowed if opened.startswith(x)), None)
    if prefix is None or not opened.endswith(")"):
        return "UNKNOWN"
    flags = opened[len(prefix):-1].split("|")
    if not flags or flags[0] != "O_RDONLY" or len(set(flags)) != len(flags) or any(f not in ("O_LARGEFILE", "O_CLOEXEC") for f in flags[1:]):
        return "UNKNOWN"
    result = result.strip()
    exit_event = re.fullmatch(r"exit_group\(([0-9]{1,3})\) += \?", events[-1])
    if not exit_event or int(exit_event[1]) != ARMS[expected_arm]:
        return "UNKNOWN"
    if expected_arm != "read":
        expected = {"missing": "-1 ENOENT (No such file or directory)", "denied": "-1 EACCES (Permission denied)"}[expected_arm]
        return "OBSERVED" if result == expected else "UNKNOWN"
    fd = re.fullmatch(r"([0-9]{1,6})<" + re.escape(path) + ">", result)
    if not fd:
        return "UNKNOWN"
    binding = re.escape(fd[1] + "<" + path + ">")
    read = re.fullmatch(r'read\(' + binding + r', "CRE-QEMU", 8\) += 8', events[1])
    close = re.fullmatch(r"close\(" + binding + r"\) += 0", events[2])
    return "OBSERVED" if read and close else "UNKNOWN"

def controls(read, missing):
    mutations = {}
    def apply(name, source, mutate):
        case = copy.deepcopy(source)
        mutate(case)
        mutations[name] = verdict(case, source["arm"])
    apply("withheld", read, lambda x: x.update(records=[]))
    apply("truncated", read, lambda x: x["records"].pop())
    apply("reordered", read, lambda x: x["records"].__setitem__(slice(0,2), x["records"][0:2][::-1]))
    def wrong_pid(x):
        line = x["records"][1]
        old = line.split()[0]
        x["records"][1] = re.sub(r"^[0-9]+", "999999999" if old != "999999999" else "999999998", line)
    apply("foreignPid", read, wrong_pid)
    def wrong_fd(x):
        x["records"][1] = re.sub(r"read\(([0-9]+)<", lambda m: "read(" + str((int(m[1]) + 1) % 100000) + "<", x["records"][1], count=1)
    apply("wrongFd", read, wrong_fd)
    apply("duplicate", read, lambda x: x["records"].insert(1, x["records"][1]))
    apply("captureLoss", read, lambda x: x.update(captureStatus="UNKNOWN"))
    apply("timeout", read, lambda x: x.update(captureStatus="TIMEOUT"))
    apply("effectMismatch", read, lambda x: x.update(fixtureUnchanged=False))
    apply("exitMismatch", read, lambda x: x.update(guestExit=8))
    apply("wrongPath", read, lambda x: x.update(path=x["path"].replace("/read", "/denied")))
    apply("contradictoryErrno", missing, lambda x: x["records"].__setitem__(0, x["records"][0].replace("ENOENT (No such file or directory)", "EACCES (Permission denied)")))
    return mutations

def verify(bundle, expected_sha):
    out = {"schema": "cre.qemu.source-known-replay/1", "result": "FAIL",
           "observationScope": "fixture-only host trace projection; not complete raw trace",
           "incarnationScope": "unique fixture path and same trace PID; not kernel incarnation attestation",
           "arms": {}, "injectedControls": {}, "deadline": "UNKNOWN"}
    if not isinstance(bundle, dict) or bundle.get("schema") != "cre.qemu.source-known-trace/1":
        return out
    if not SOURCE.fullmatch(expected_sha) or bundle.get("sourceSha") != expected_sha:
        return out
    if any(not isinstance(bundle.get(k), str) or not DIGEST.fullmatch(bundle[k]) for k in ("fixtureSha256", "qemuSha256", "tracerSha256")):
        return out
    arms = bundle.get("arms")
    if not isinstance(arms, list) or len(arms) != 3 or any(not isinstance(x, dict) for x in arms):
        return out
    if [x.get("arm") for x in arms] != list(ARMS):
        return out
    out["arms"] = {key: verdict(arm, key) for key, arm in zip(ARMS, arms)}
    if any(x != "OBSERVED" for x in out["arms"].values()):
        return out
    if len({x["path"].rsplit("/",1)[0] for x in arms}) != 1:
        return out
    out["injectedControls"] = controls(arms[0], arms[1])
    deadline = bundle.get("deadline")
    if isinstance(deadline, dict) and deadline.get("reason") == "DEADLINE_EXPIRED" and deadline.get("result") == "UNKNOWN" and deadline.get("terminationObserved") is True and deadline.get("fixtureUnchanged") is True:
        out["deadline"] = "UNKNOWN_CONFIRMED"
    if all(x == "UNKNOWN" for x in out["injectedControls"].values()) and out["deadline"] == "UNKNOWN_CONFIRMED":
        out["result"] = "PASS"
    return out

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    out = {"schema": "cre.qemu.source-known-replay/1", "result": "FAIL"}
    try:
        with args.evidence.open("rb") as stream:
            data = stream.read(65537)
        if len(data) > 65536:
            raise ValueError("bounded evidence")
        out = verify(json.loads(data), args.expected_sha)
        out["evidenceSha256"] = hashlib.sha256(data).hexdigest()
        out["sourceSha"] = args.expected_sha if SOURCE.fullmatch(args.expected_sha) else None
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        out["failureClass"] = type(exc).__name__
    args.receipt.write_text(json.dumps(out, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"schema": out["schema"], "result": out["result"]}))
    return 0 if out["result"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
