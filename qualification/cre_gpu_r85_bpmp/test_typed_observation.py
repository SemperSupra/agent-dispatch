"""Offline controls; run with exact public R85 archive path as argument."""
import copy
import json
import pathlib
import sys
import zipfile

from typed_observation import ADDR, FIELDS, MODES, need, pairs_from_wire, project, replay


def refuse(call):
    try:
        call()
    except ValueError:
        return
    raise RuntimeError("unexpected acceptance")


def main(path):
    raw = pathlib.Path(path).read_bytes()
    result = replay(raw)["arms"]
    need(tuple(result) == MODES, "four original arms")
    for mode in MODES:
        p = result[mode]["pmc"]
        need(p["core_not_powergated_read_bits"] == [mode == "omitted", False, False, False], "original core bits")
        need(p["clamp_timer_nibbles"] == [1, 3, 5, 7, 9, 10, 12, 14], "original timer nibbles")
    for name, (bank, bit) in FIELDS.items():
        for reset in (False, True):
            for clock in (False, True):
                w = [0]*8
                w[2+bank] = int(reset) << bit
                w[5+bank] = int(clock) << bit
                car = project(w)["car"]
                need(car[name]["reset_bit_set"] is reset and car[name]["clock_enable_bit_set"] is clock, "selected field")
                need(all(not v["reset_bit_set"] and not v["clock_enable_bit_set"] for n, v in car.items() if n != name), "unrelated field isolation")
    for i, bit in enumerate((14, 9, 10, 11)):
        w = [0]*8
        w[0] = 1 << bit
        p = project(w)["pmc"]
        need(p["core_not_powergated_read_bits"] == [j == i for j in range(4)], "core bit isolation")
    for bad in ([], [0]*7, [0]*9, [True]+[0]*7, [-1]+[0]*7, [2**32]+[0]*7, [1.0]+[0]*7):
        refuse(lambda: project(bad))
    refuse(lambda: replay(raw[:-1]+bytes([raw[-1]^1])))
    with zipfile.ZipFile(path) as z:
        events = json.loads(z.read("native/running-a/wire.json"))
    index = next(i for i, e in enumerate(events) if e.get("tx") == f"readl 0x{ADDR[0]:08x}")
    for replacement in ("OK 0x100000000", "FAIL", "OK 0x0"):
        mutant = copy.deepcopy(events)
        mutant[index+1]["rx"] = replacement
        refuse(lambda: pairs_from_wire(mutant))
    refuse(lambda: pairs_from_wire(events[:index+1]))
    refuse(lambda: pairs_from_wire(events[:index]+events[index+2:]))
    refuse(lambda: pairs_from_wire(events[:index]+events[index:index+2]+events[index:]))
    print("PASS: 4 original arms, 36 CAR combinations, 4 core-bit controls, 14 refusals")


if __name__ == "__main__":
    main(sys.argv[1])
