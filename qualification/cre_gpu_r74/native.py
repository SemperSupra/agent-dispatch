#!/usr/bin/env python3
"""Observe the fixed R74 channel-state candidate using the existing QTest transport."""

import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
probe = Path(__file__).resolve().parents[1] / "cre_gpu_r68_r69" / "probe.py"
spec = importlib.util.spec_from_file_location("r68", probe)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

CHANNELS = (0, 7, 127, 128, 511)
PROPERTY = "cre-r74-channel-state"
SET = 0x400
CLEAR = 0x800


def require(condition, detail):
    if not condition:
        raise RuntimeError(str(detail))


def addresses(channel):
    instance = 0x57800000 + 8 * channel
    return instance, instance + 4


def sample(n, channel, action, expected_instance, expected_control):
    start = len(n.events)
    if action is not None:
        action()
    instance, control = (n.rd(address) for address in addresses(channel))
    neighbor = channel + 1 if channel < 511 else channel - 1
    neighbor_words = [n.rd(address) for address in addresses(neighbor)]
    effects = n.snapshot()
    irq = [edge for event in n.events[start:] for edge in event["irq"]]
    require((instance, control) == (expected_instance, expected_control),
            (channel, instance, control, expected_instance, expected_control))
    require(neighbor_words == [0, 0] and not irq, (channel, neighbor_words, irq))
    require(all(effects[key] == 0 for key in ("runlist", "fifo", "mc_stall")), effects)
    return {"instance": instance, "control": control, "enabled": bool(control & 1),
            "neighbor_words": neighbor_words, "sampled_effects": effects, "irq": irq}


def run_channel(channel, enabled):
    n = r.Native(f"r74-{'state' if enabled else 'default'}-{channel}")
    if enabled:
        n.argv += ["-global", f"driver=tegra.gpu,property={PROPERTY},value=on"]
    instance, control = addresses(channel)
    bound = 0xA0080020 + channel
    with n:
        require(n.cmd("qom-get", {"path": n.gpu, "property": PROPERTY}) is enabled, "R74 opt-in")
        rows = {"initial": sample(n, channel, None, 0, 0)}
        if not enabled:
            rows["raw_bind"] = sample(n, channel, lambda: n.wr(instance, bound), bound, 0)
            rows["raw_set"] = sample(n, channel, lambda: n.wr(control, SET), bound, SET)
            rows["raw_clear"] = sample(n, channel, lambda: n.wr(control, CLEAR), bound, CLEAR)
            rows["raw_unbind"] = sample(n, channel, lambda: n.wr(instance, 0), 0, CLEAR)
            return rows

        transitions = (
            ("enable_unbound", control, SET, 0, 0),
            ("wrong_aperture", instance, bound ^ 0x10000000, 0, 0),
            ("wrong_instance", instance, bound ^ 0x800, 0, 0),
            ("bind", instance, bound, bound, 0),
            ("status_forgery", control, 1, bound, 0),
            ("enable", control, SET, bound, 1),
            ("disable", control, CLEAR, bound, 0),
            ("enable_again", control, SET, bound, 1),
            ("clear_with_status_echo", control, CLEAR | 1, bound, 0),
            ("second_enable", control, SET, bound, 1),
            ("dual_command", control, SET | CLEAR, bound, 1),
            ("status_clear_forgery", control, 0, bound, 1),
            ("unbind", instance, 0, 0, 0),
            ("repeat_unbind", instance, 0, 0, 0),
            ("bind_for_reset", instance, bound, bound, 0),
            ("enable_for_reset", control, SET, bound, 1),
        )
        for label, address, word, expected_instance, expected_control in transitions:
            rows[label] = sample(n, channel, lambda: n.wr(address, word), expected_instance, expected_control)
        def subword():
            require(n.send(f"writeb {control + 1:#x} 0x8") == "OK", "subword transport")
        rows["subword_clear"] = sample(n, channel, subword, bound, 1)
        n.cmd("system_reset")
        require(n.cmd("query-status")["running"] is False, "CPU resumed after reset")
        rows["after_reset"] = sample(n, channel, None, 0, 0)
        return rows


def main():
    r.OUT.mkdir(exist_ok=True)
    rows = {"default": run_channel(7, False)}
    rows.update({str(channel): run_channel(channel, True) for channel in CHANNELS})
    receipt = {"schema": "cre.gpu.r74.native-channel-state/1",
               "binary_sha256": hashlib.sha256(Path("qemu").read_bytes()).hexdigest(),
               "rows": rows, "native_cpu_paused": True, "opt_in_default_off": True,
               "context_admission": False, "channel_execution": False,
               "actual_driver_executed": False, "physical_equivalence": False}
    r.write_json("r74-receipt.json", receipt)
    print("R74_NATIVE_PASS", json.dumps({"profiles": len(rows), "steps": sum(map(len, rows.values())),
                                        "binary_sha256": receipt["binary_sha256"]}, sort_keys=True))


if __name__ == "__main__":
    main()
