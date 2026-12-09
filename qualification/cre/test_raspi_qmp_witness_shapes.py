#!/usr/bin/env python3
"""Synthetic QMP shape regression; no native execution or private inputs."""
import copy
import importlib
import json
import sys

G = {"QMP": {"version": {"qemu": {"major": 11, "minor": 1, "micro": 92},
                         "package": ""}, "capabilities": ["oob"]}}
B = [{"device": "sd0", "inserted": {"file": "fixture.img", "drv": "raw", "ro": True}}]


def trace(attached=True, greeting=None, block=None):
    g = G if greeting is None else greeting
    b = (B if attached else []) if block is None else block
    rows = []

    def row(channel, direction, msg=None, **extra):
        n = len(rows)+1
        rows.append(dict(seq=n, monotonic_ns=n, channel=channel, direction=direction,
                         raw_hex="" if msg is None else (json.dumps(msg)+"\n").encode().hex(), **extra))

    def send(c, n, op):
        row(c, "send", {"execute": op, "id": f"{c}-{n}"})

    def reply(c, n, v):
        row(c, "recv", {"return": v, "id": f"{c}-{n}"})

    for c in ("command", "observer"):
        row(c, "recv", g)
        send(c, 1, "qmp_capabilities"); reply(c, 1, {})
        send(c, 2, "query-status"); reply(c, 2, {"status": "prelaunch", "running": False})
    send("command", 3, "query-block"); reply("command", 3, b)
    send("command", 4, "cont"); reply("command", 4, {})
    for c in ("command", "observer"):
        row(c, "recv", {"event": "RESUME", "timestamp": {"seconds": 1, "microseconds": 0}})
    send("command", 5, "quit")
    for c in ("command", "observer"):
        row(c, "recv", {"event": "SHUTDOWN", "timestamp": {"seconds": 2, "microseconds": 0},
                        "data": {"guest": False, "reason": "host-qmp-quit"}})
    reply("command", 5, {})
    row("host", "marker", phase="quit_ack")
    row("command", "terminal", reason="RESET")
    row("observer", "terminal", reason="EOF")
    row("host", "marker", phase="drain_returned")
    row("host", "marker", phase="process_wait_returned")
    return rows


def cases():
    yield "valid_attached", True, trace(), True
    yield "valid_absent", False, trace(False), True
    q = copy.deepcopy(B); q[0]["inserted"].update(drv="qcow2", ro=False, extra="allowed")
    yield "valid_writable_overlay", True, trace(block=q), True
    for name, g in (("empty_greeting", {"QMP": {}}),
                    ("missing_version", {"QMP": {"capabilities": []}}),
                    ("wrong_top_level", {"notQMP": {}})):
        yield name, True, trace(greeting=g), False
    for field, value in (("major", True), ("minor", 1.0), ("micro", -1), ("major", "11")):
        g = copy.deepcopy(G); g["QMP"]["version"]["qemu"][field] = value
        yield f"version_{field}_{type(value).__name__}", True, trace(greeting=g), False
    for name, value in (("capability_int", [1]), ("capabilities_object", {}), ("capabilities_string", "oob")):
        g = copy.deepcopy(G); g["QMP"]["capabilities"] = value
        yield name, True, trace(greeting=g), False
    g = copy.deepcopy(G); del g["QMP"]["version"]["package"]
    yield "missing_package", True, trace(greeting=g), False
    for name, inserted in (("null_inserted", None), ("string_inserted", "bogus"), ("empty_inserted", {}),
                           ("wrong_ro_type", {"file": "fixture.img", "drv": "raw", "ro": "false"}),
                           ("integer_ro", {"file": "fixture.img", "drv": "raw", "ro": 0}),
                           ("empty_file", {"file": "", "drv": "raw", "ro": True}),
                           ("empty_drv", {"file": "fixture.img", "drv": "", "ro": True}),
                           ("wrong_file_type", {"file": [], "drv": "raw", "ro": True})):
        yield name, True, trace(block=[{"device": "sd0", "inserted": inserted}]), False
    yield "nonobject_device", True, trace(block=[0]), False
    yield "wrong_device", True, trace(block=[{"device": "sd1", "inserted": B[0]["inserted"]}]), False
    yield "unexpected_media", False, trace(False, block=B), False
    yield "duplicate_device", True, trace(block=B+B), False


def main():
    module = importlib.import_module(sys.argv[1] if len(sys.argv) > 1 else "raspi_qmp_witness")
    rows = []
    for name, attached, wire, expected in cases():
        try:
            r = module.validate(wire, attached)
            if r["pairs"] != 7 or r["retirement_established"] is not False:
                raise RuntimeError("unexpected evidence promotion")
            actual = True
        except (ValueError, KeyError, TypeError, AttributeError):
            actual = False
        rows.append(dict(case=name, expected=expected, actual=actual, match=expected == actual))
    print(json.dumps(dict(total=len(rows), matched=sum(x["match"] for x in rows), cases=rows), sort_keys=True))
    return 0 if all(x["match"] for x in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
