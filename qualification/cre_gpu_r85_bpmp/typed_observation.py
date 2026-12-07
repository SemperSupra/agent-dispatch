#!/usr/bin/env python3
"""R85 retained-fixture projection; no actuation or physical dependency claim."""
import argparse
import hashlib
import io
import json
import pathlib
import re
import zipfile

REV = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
ARCHIVE = "d7cb66ba6957e1602b0e1899d6e46ff58a1e32c4995871e3d65cf6fa0d4d60a6"
PINS = {"car.h": "a8948532455eab4219662fc016dee83dfa9102ba",
        "car.c": "26edcb69b2a7da98d18b133d242e444cf60626e6",
        "pmc.h": "dc584af5ba074ffdb189fd17963ba89d53714a5f",
        "pmc.c": "77a237f9863ad4422cfe9598c8ac41f39efdd4ba"}
CPU_HEADER = "176841c40e55ce8a575a62a5ef8315c2ba4f898d"
ADDR = (0x7000e438, 0x7000e42c, 0x60006004, 0x60006008,
        0x6000600c, 0x60006010, 0x60006014, 0x60006018)
# Selected matching one-bit fields, counted including undefined field widths.
FIELDS = {"uart1": (0, 6), "sdmmc1": (0, 14), "2d": (0, 21),
          "3d": (0, 24), "disp2": (0, 26), "disp1": (0, 27),
          "host1x": (0, 28), "pmc": (1, 6), "pcie": (2, 6)}
MODES = ("stopped", "omitted", "running-a", "running-b")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def word(v):
    need(type(v) is int and 0 <= v < 2**32, "uint32 word")
    return v


def pairs_from_wire(events):
    need(type(events) is list and len(events) <= 1024, "bounded wire")
    pending = None
    reads = {addr: [] for addr in ADDR}
    for e in events:
        need(type(e) is dict and e.get("channel") in ("qmp", "qtest"), "channel")
        if e["channel"] == "qmp":
            continue  # This is not a QMP lifecycle validator.
        need(set(e) in ({"channel", "tx"}, {"channel", "rx"}), "QTest frame")
        if "tx" in e:
            need(pending is None and type(e["tx"]) is str, "QTest request")
            pending = e["tx"]
        else:
            need(pending is not None and type(e["rx"]) is str, "QTest response")
            m = re.fullmatch(r"readl 0x([0-9a-f]{8})", pending)
            if m and int(m[1], 16) in reads:
                value = re.fullmatch(r"OK 0x([0-9a-fA-F]{1,16})", e["rx"])
                need(value is not None, "register response")
                reads[int(m[1], 16)].append(word(int(value[1], 16)))
            pending = None
    need(pending is None, "incomplete QTest exchange")
    need(all(len(v) == 2 and v[0] == v[1] for v in reads.values()),
         "exactly two matching register observations")
    return [reads[a][0] for a in ADDR]


def project(words):
    need(type(words) is list and len(words) == len(ADDR), "register vector")
    w = list(map(word, words))
    # The Tegra X1 read handler overlays core state at these bit positions.
    # It is not a direct read of the backing PMC word or a physical power sensor.
    core_bits = (14, 9, 10, 11)
    mask = sum(1 << bit for bit in core_bits)
    return {"scope": "retained modeled register read; dependency causation NOT_TESTED",
            "raw_words": {f"0x{a:08x}": f"0x{v:08x}" for a, v in zip(ADDR, w)},
            "car": {n: {"bank": "LHU"[bank], "bit": bit,
                        "reset_bit_set": bool(w[2+bank] & (1 << bit)),
                        "clock_enable_bit_set": bool(w[5+bank] & (1 << bit))}
                    for n, (bank, bit) in FIELDS.items()},
            "pmc": {"core_not_powergated_read_bits": [bool(w[0] & (1 << b)) for b in core_bits],
                    "core_bit_positions": list(core_bits),
                    "other_powergate_bits_raw": f"0x{w[0] & ~mask:08x}",
                    "clamp_timer_nibbles": [(w[1] >> (4*i)) & 15 for i in range(8)]},
            "physical_equivalence": False, "live_control": False}


def replay(raw):
    need(len(raw) == 14462 and sha(raw) == ARCHIVE, "exact R85 original archive")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        need(len(names) == len(set(names)) == 29 and z.testzip() is None, "archive inventory")
        result = json.loads(z.read("native/result.json"))
        need(all(result["source_pins"].get(k) == v for k, v in PINS.items()), "source pins")
        need([a["mode"] for a in result["arms"]] == list(MODES), "arm inventory")
        out = {}
        for a in result["arms"]:
            raw_wire = z.read(f"native/{a['mode']}/wire.json")
            need(sha(raw_wire) == a["wire_sha256"], "wire digest")
            words = pairs_from_wire(json.loads(raw_wire))
            for k in ("registers_before", "registers_after"):
                need(project(a[k])["raw_words"] == project(words)["raw_words"], "summary disagreement")
            out[a["mode"]] = project(words)
    return {"schema": "cre-r85-typed-observation/1", "source_revision": REV,
            "source_blobs": PINS, "cpu_layout_blob": CPU_HEADER,
            "archive_sha256": ARCHIVE, "arms": out}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=pathlib.Path, help="exact public R85 BPMP ZIP")
    args = parser.parse_args()
    with args.archive.open("rb") as f:
        raw = f.read(14463)
    print(json.dumps(replay(raw), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
