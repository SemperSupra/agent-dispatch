#!/usr/bin/env python3
"""Offline R67 dual-QMP wire witness; fixed fixture, not a live adapter."""
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import zipfile

PIN = "d6e1b88c20227d12a68b9c7c7c41d57df5fb4d360d6cb4c5a55a6a94d4da8e72"
CASES = ("r1-absent", "r2-data", "r3-data")
CHANNELS = ("command", "observer")
OPS = {"command": ("qmp_capabilities", "query-status", "query-block", "cont", "quit"),
       "observer": ("qmp_capabilities", "query-status")}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def unique(items):
    out = {}
    for key, value in items:
        need(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def bad_constant(_):
    raise ValueError("nonfinite JSON")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)


def stamp(msg):
    t = msg.get("timestamp")
    need(type(t) is dict and set(t) == {"seconds", "microseconds"}
         and type(t["seconds"]) is int and t["seconds"] >= 0
         and type(t["microseconds"]) is int and 0 <= t["microseconds"] < 1000000, "event timestamp")
    return (t["seconds"], t["microseconds"])


def validate(rows, attached):
    """Return scoped trace consistency, not source authentication or effects."""
    need(type(attached) is bool and type(rows) is list and 0 < len(rows) <= 1024, "bounded rows")
    s = {c: {"greeting": None, "buffer": b"", "sent": [], "pending": None,
             "events": [], "terminal": None, "replies": 0} for c in CHANNELS}
    markers, last, total = [], -1, 0
    cont = quit_sent = quit_ack = False
    for i, row in enumerate(rows, 1):
        need(type(row) is dict and type(row.get("seq")) is int and row["seq"] == i
             and type(row.get("monotonic_ns")) is int and row["monotonic_ns"] > last, "row sequence/clock")
        last = row["monotonic_ns"]
        c, d, h = row.get("channel"), row.get("direction"), row.get("raw_hex")
        need(type(h) is str and len(h) <= 2097152 and re.fullmatch(r"(?:[0-9a-f]{2})*", h) is not None, "wire hex")
        raw = bytes.fromhex(h)
        total += len(raw)
        need(total <= 1048576, "wire byte cap")
        base = {"seq", "monotonic_ns", "channel", "direction", "raw_hex"}
        if c == "host":
            need(set(row) == base | {"phase"} and d == "marker" and not raw, "host marker shape")
            p = row["phase"]
            need(len(markers) < 3 and p == ("quit_ack", "drain_returned", "process_wait_returned")[len(markers)], "host marker order")
            need(quit_ack and (p == "quit_ack" or all(x["terminal"] is not None for x in s.values())), "host marker causality")
            markers.append(p)
            continue
        need(c in s, "channel")
        x = s[c]
        need(x["terminal"] is None, "data after terminal")
        if d == "terminal":
            need(set(row) == base | {"reason"} and not raw and not x["buffer"] and x["pending"] is None
                 and quit_ack and markers == ["quit_ack"] and len(x["events"]) == 2, "incomplete terminal")
            need(row["reason"] in (("RESET", "EOF") if c == "command" else ("EOF",)), "transport closure")
            x["terminal"] = row["reason"]
            continue
        need(set(row) == base and raw and d in ("send", "recv"), "wire row shape")
        if d == "send":
            need(x["greeting"] is not None and x["pending"] is None and not x["buffer"]
                 and raw.endswith(b"\n") and raw.count(b"\n") == 1, "request framing/order")
            m = decode(raw)
            n = len(x["sent"])
            need(n < len(OPS[c]) and m == {"execute": OPS[c][n], "id": f"{c}-{n+1}"}, "request identity")
            op = OPS[c][n]
            if op == "cont":
                need(all(y["replies"] >= 2 for y in s.values()), "resume before peer preflight")
                cont = True
            if op == "quit":
                need(cont and all(len(y["events"]) == 1 for y in s.values()), "quit before paired resume")
                quit_sent = True
            x["sent"].append(op)
            x["pending"] = m["id"]
            continue
        x["buffer"] += raw
        while b"\n" in x["buffer"]:
            line, x["buffer"] = x["buffer"].split(b"\n", 1)
            m = decode(line)
            need(type(m) is dict, "nonobject QMP")
            if x["greeting"] is None:
                need(set(m) == {"QMP"} and type(m["QMP"]) is dict, "greeting")
                g = m["QMP"]
                need(type(g.get("version")) is dict and type(g.get("capabilities")) is list
                     and all(type(cap) is str for cap in g["capabilities"]), "greeting fields")
                ver = g["version"]
                need(type(ver.get("qemu")) is dict and type(ver.get("package")) is str
                     and all(type(ver["qemu"].get(k)) is int and ver["qemu"][k] >= 0
                             for k in ("major", "minor", "micro")), "greeting version")
                x["greeting"] = m
            elif "event" in m:
                n = len(x["events"])
                need(n < 2 and m["event"] == ("RESUME", "SHUTDOWN")[n], "event order/coverage")
                need((n == 0 and cont and not quit_sent and set(m) == {"event", "timestamp"})
                     or (n == 1 and quit_sent and set(m) == {"event", "timestamp", "data"}
                         and type(m["data"]) is dict and set(m["data"]) == {"guest", "reason"}
                         and m["data"]["guest"] is False and m["data"]["reason"] == "host-qmp-quit"), "event attribution")
                if n:
                    need(stamp(m) > stamp(x["events"][0]), "event time order")
                else:
                    stamp(m)
                x["events"].append(m)
            else:
                need(set(m) == {"return", "id"} and x["pending"] is not None and m["id"] == x["pending"], "reply correlation")
                op = x["sent"][-1]
                v = m["return"]
                if op == "query-status":
                    need(type(v) is dict and set(v) == {"status", "running"} and v["status"] == "prelaunch" and v["running"] is False, "prelaunch status")
                elif op == "query-block":
                    need(type(v) is list and (not v if not attached else len(v) == 1
                         and type(v[0]) is dict and v[0].get("device") == "sd0"
                         and type(v[0].get("inserted")) is dict), "block inventory")
                    if attached:
                        media = v[0]["inserted"]
                        need(type(media.get("file")) is str and bool(media["file"])
                             and type(media.get("drv")) is str and bool(media["drv"])
                             and type(media.get("ro")) is bool, "block media shape")
                else:
                    need(v == {}, "empty acknowledgement")
                x["pending"] = None
                x["replies"] += 1
                if op == "quit":
                    quit_ack = True
    need(markers == ["quit_ack", "drain_returned", "process_wait_returned"], "missing host markers")
    need(all(x["sent"] == list(OPS[c]) and x["replies"] == len(OPS[c]) and x["terminal"] is not None
             and not x["buffer"] and x["pending"] is None for c, x in s.items()), "incomplete stream")
    need(s["command"]["greeting"] == s["observer"]["greeting"] and s["command"]["events"] == s["observer"]["events"], "cross-channel disagreement")
    return {"scope": "fixed R67 offline trace consistency; no live attachment or independent source authentication",
            "pairs": sum(x["replies"] for x in s.values()), "paired_events": 2,
            "transport_closures": {c: s[c]["terminal"] for c in CHANNELS},
            "guest_reset_observed": False, "retirement_established": False}


def archive_rows(raw):
    need(len(raw) == 44028 and hashlib.sha256(raw).hexdigest() == PIN, "exact original R67 ZIP")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        need(len(names) == len(set(names)) == 41 and z.testzip() is None, "archive inventory")
        entries = [line.split(maxsplit=1) for line in z.read("SHA256SUMS").decode().splitlines()]
        paths = [name.removeprefix("./") for _, name in entries]
        need(len(paths) == len(set(paths)) == 40 and set(paths) == set(names)-{"SHA256SUMS"}, "manifest coverage")
        for (want, _), path in zip(entries, paths):
            need(hashlib.sha256(z.read(path)).hexdigest() == want, "manifest hash")
        return {case: [decode(line) for line in z.read(case+".wire.jsonl").splitlines()] for case in CASES}


def resequence(rows):
    for i, row in enumerate(rows, 1):
        row.update(seq=i, monotonic_ns=i)
    return rows


def controls(rows, attached):
    def checked(r):
        return validate(resequence(r), attached)
    def refuse(r):
        try:
            checked(r)
        except (ValueError, KeyError, TypeError, AttributeError):
            return
        raise RuntimeError("unexpected acceptance")
    expected = validate(rows, attached)
    # The receive chunk boundary is not a QMP message boundary.
    a = copy.deepcopy(rows)
    h = a[11]["raw_hex"]
    a[11:12] = [{**a[11], "raw_hex": h[:18]}, {**a[11], "raw_hex": h[18:]}]
    need(checked(a) == expected, "split receive changed verdict")
    a = copy.deepcopy(rows)
    a[13:15] = [{**a[13], "raw_hex": a[13]["raw_hex"]+a[14]["raw_hex"]}]
    need(checked(a) == expected, "coalesced receive changed verdict")
    for idx in (13, 15, 17, 20, 21, 22, 23, 24):
        refuse(copy.deepcopy(rows[:idx]+rows[idx+1:]))
    for idx in (13, 15, 17, 20):
        refuse(copy.deepcopy(rows[:idx]+[rows[idx]]+rows[idx:]))
    for idx, change in ((15, {"timestamp": {"seconds": 1, "microseconds": 0}}),
                        (20, {"data": {"guest": True, "reason": "host-qmp-quit"}}),
                        (14, {"id": "observer-2"}), (20, {"event": "RESET"})):
        a = copy.deepcopy(rows)
        m = decode(bytes.fromhex(a[idx]["raw_hex"]))
        m.update(change)
        a[idx]["raw_hex"] = (json.dumps(m)+"\n").encode().hex()
        refuse(a)
    a = copy.deepcopy(rows); a[22]["reason"] = "RESET"; refuse(a)
    a = copy.deepcopy(rows); a[20]["raw_hex"] = a[20]["raw_hex"][:-2]; refuse(a)
    a = copy.deepcopy(rows); a.append(copy.deepcopy(a[20])); refuse(a)
    a = copy.deepcopy(rows); a[20]["raw_hex"] = a[20]["raw_hex"].replace("7b", "7b226576656e74223a22524553554d45222c", 1); refuse(a)
    return {"chunking_controls": 2, "refusal_controls": 20}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    with a.archive.open("rb") as f:
        raw = f.read(44029)
    rows = archive_rows(raw)
    out = {case: validate(rows[case], case != CASES[0]) for case in CASES}
    if a.self_test:
        out["controls"] = {case: controls(rows[case], case != CASES[0]) for case in CASES}
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
