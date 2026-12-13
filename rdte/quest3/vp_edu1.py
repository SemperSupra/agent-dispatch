#!/usr/bin/env python3
"""Public-only QEMU ARM64 virt + EDU PCI MMIO/IRQ/DMA instrumented CRE experiment.

The EDU PCI device is an upstream QEMU educational fixture. No Meta firmware,
Quest device, hardware identity or private input is involved. QTest actuates;
QMP separately reads guest RAM; neither is an independent physical device.
"""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

SCHEMA = "quest3-vp-edu1/v1"
SCOPE = "synthetic-arm64-virt-edu-pci"
EVENTS = ("PCI_ID", "BAR_IDENT", "LIVENESS", "IRQ_RAISE", "IRQ_ACK",
          "RAM_SOURCE", "DMA_TO_DEVICE", "DMA_TO_RAM", "DMA_BAD_RANGE",
          "QMP_INDEPENDENT_READBACK", "OWNER_RETIREMENT")
QTEST_EVENTS = set(EVENTS) - {"QMP_INDEPENDENT_READBACK", "OWNER_RETIREMENT"}
BAR = 0x10000000     # QEMU ARM virt PCI MMIO aperture; not Meta SoC mapping
ECAM = 0x3f000000    # QEMU ARM virt PCI ECAM aperture; not Meta SoC mapping
PCI = ECAM + (1 << 15)  # guestless bus 0, device 1, function 0
SRC, DST, GUARD = 0x40001000, 0x40002000, 0x40003000
PAYLOAD = bytes((i * 13 + 19) & 255 for i in range(64))
ZERO = bytes(len(PAYLOAD))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def validate(d):
    """Admit a bounded typed receipt, never substitute for original-byte replay."""
    if not isinstance(d, dict) or set(d) != {
        "schema", "scope", "events", "effect", "device", "process", "qemu_binary_sha256"
    } or d["schema"] != SCHEMA or d["scope"] != SCOPE:
        raise ValueError("unrecognized envelope")
    e = d["events"]
    if not isinstance(e, list) or len(e) != len(EVENTS):
        raise ValueError("missing/duplicate event")
    for idx, (entry, expected) in enumerate(zip(e, EVENTS)):
        producer = ("qtest" if expected in QTEST_EVENTS else
                    "qmp" if expected == "QMP_INDEPENDENT_READBACK" else "host-process")
        if not isinstance(entry, dict) or set(entry) != {"event", "vantage", "pass"} or (
                entry["event"], entry["vantage"], entry["pass"]) != (expected, producer, True):
            raise ValueError(f"false, reordered or misattributed event {idx}")
    if d["device"] != {"vendor": 0x1234, "device": 0x11e8, "bar": BAR}:
        raise ValueError("wrong device identity")
    if d["process"] != {"exit_code": 0, "retired": True, "network_enabled": False}:
        raise ValueError("process did not retire safely")
    effect = d["effect"]
    if not isinstance(effect, dict) or set(effect) != {
        "source", "qtest_destination", "qmp_destination", "qmp_source",
        "bad_range_guard", "transfer_size"
    } or effect["transfer_size"] != len(PAYLOAD):
        raise ValueError("invalid effect envelope")
    if any(effect[k] != sha(PAYLOAD) for k in (
            "source", "qtest_destination", "qmp_destination", "qmp_source")) or (
            effect["bad_range_guard"] != sha(ZERO)):
        raise ValueError("missing independent DMA effect or changed guard")
    h = d["qemu_binary_sha256"]
    if not isinstance(h, str) or len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
        raise ValueError("missing exact installed QEMU binary hash")
    return True


def example():
    return {
        "schema": SCHEMA, "scope": SCOPE,
        "events": [{"event": n, "vantage": "qtest" if n in QTEST_EVENTS else
                   "qmp" if n == "QMP_INDEPENDENT_READBACK" else "host-process",
                   "pass": True} for n in EVENTS],
        "device": {"vendor": 0x1234, "device": 0x11e8, "bar": BAR},
        "effect": {"source": sha(PAYLOAD), "qtest_destination": sha(PAYLOAD),
                   "qmp_destination": sha(PAYLOAD), "qmp_source": sha(PAYLOAD),
                   "bad_range_guard": sha(ZERO), "transfer_size": len(PAYLOAD)},
        "process": {"exit_code": 0, "retired": True, "network_enabled": False},
        "qemu_binary_sha256": "a" * 64
    }


def selftest():
    baseline = example()
    assert validate(baseline)
    mutated = []
    for i in range(len(EVENTS)):
        m = copy.deepcopy(baseline)
        del m["events"][i]
        mutated.append(m)
        m = copy.deepcopy(baseline)
        m["events"][i]["vantage"] = "invented-sensor"
        mutated.append(m)
        m = copy.deepcopy(baseline)
        m["events"][i]["pass"] = False
        mutated.append(m)
    for k in ("source", "qtest_destination", "qmp_destination", "qmp_source", "bad_range_guard"):
        m = copy.deepcopy(baseline)
        m["effect"][k] = "0" * 64
        mutated.append(m)
    for field, value in (("exit_code", 1), ("retired", False), ("network_enabled", True)):
        m = copy.deepcopy(baseline)
        m["process"][field] = value
        mutated.append(m)
    for k, value in (("schema", "other"), ("scope", "quest-native"),
                     ("qemu_binary_sha256", "bad")):
        m = copy.deepcopy(baseline)
        m[k] = value
        mutated.append(m)
    m = copy.deepcopy(baseline)
    m["device"]["bar"] = 0
    mutated.append(m)
    m = copy.deepcopy(baseline)
    m["events"][0], m["events"][1] = m["events"][1], m["events"][0]
    mutated.append(m)
    m = copy.deepcopy(baseline)
    m["events"].append(copy.deepcopy(m["events"][-1]))
    mutated.append(m)
    m = copy.deepcopy(baseline)
    m["effect"]["transfer_size"] += 1
    mutated.append(m)
    m = copy.deepcopy(baseline)
    m["raw_private_binary"] = "x"
    mutated.append(m)
    for i, bad in enumerate(mutated):
        try:
            validate(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"negative {i} was accepted")
    print(f"VP_EDU1_OFFLINE_ORACLE:PASS one positive/{len(mutated)} negatives")


class LineSocket:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(8)
        until = time.monotonic() + 15
        while True:
            try:
                self.socket.connect(str(path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() > until:
                    raise TimeoutError("QEMU Unix socket unavailable")
                time.sleep(0.1)
        self.file = self.socket.makefile("rwb", buffering=0)

    def send(self, line):
        self.file.write((line + "\n").encode())

    def recv(self):
        raw = self.file.readline(65536)
        if not raw:
            raise EOFError("unexpected QEMU socket EOF")
        return raw.decode("utf-8", "replace").strip()

    def close(self):
        self.file.close()
        self.socket.close()


class QTest(LineSocket):
    def __init__(self, path):
        super().__init__(path)
        self.trace = []

    def cmd(self, command):
        self.send(command)
        while True:
            line = self.recv()
            if line.startswith("IRQ "):
                self.trace.append({"async_irq": line})
                continue
            self.trace.append({"command": command, "reply": line})
            if not line.startswith("OK"):
                raise RuntimeError(f"qtest rejected {command.split()[0]}: {line[:160]}")
            return line.split(" ", 1)[1] if " " in line else ""

    def rd(self, addr):
        return int(self.cmd(f"readl {addr:#x}"), 0)

    def wr(self, addr, value):
        self.cmd(f"writel {addr:#x} {value:#x}")

    def rd64(self, addr):
        return int(self.cmd(f"readq {addr:#x}"), 0)

    def wr64(self, addr, value):
        self.cmd(f"writeq {addr:#x} {value:#x}")

    def put(self, addr, b):
        self.cmd(f"b64write {addr:#x} {len(b)} {base64.b64encode(b).decode()}")

    def get(self, addr, size):
        return base64.b64decode(self.cmd(f"b64read {addr:#x} {size}"), validate=True)



class QMP(LineSocket):
    def __init__(self, path):
        super().__init__(path)
        hello = json.loads(self.recv())
        if "QMP" not in hello:
            raise ValueError("no QMP greeting")
        self.trace = [{"type": "greeting", "version": hello["QMP"].get("version")}]
        self.cmd("qmp_capabilities")

    def cmd(self, command, arguments=None):
        msg = {"execute": command}
        if arguments is not None:
            msg["arguments"] = arguments
        self.send(json.dumps(msg, separators=(",", ":")))
        while True:
            obj = json.loads(self.recv())
            if "event" in obj:
                self.trace.append({"type": "event", "event": obj["event"]})
                continue
            self.trace.append({"type": "command", "name": command, "arguments": {k: (Path(v).name if k == "filename" else v) for k, v in (arguments or {}).items()}, "reply": obj})
            if "error" in obj:
                raise RuntimeError(f"QMP {command}: {str(obj['error'])[:200]}")
            if "return" not in obj:
                raise ValueError("missing QMP reply")
            return obj["return"]


def require(got, expected, message):
    if got != expected:
        raise AssertionError(f"{message}: got={got!r} expected={expected!r}")


def advance_virtual(qm):
    """Bound QEMU TCG virtual-time progress via QMP; QTest clocks require qtest accel."""
    require(qm.cmd("query-status").get("running"), False, "DMA precondition paused")
    qm.cmd("cont")
    require(qm.cmd("query-status").get("running"), True, "QEMU failed to resume")
    time.sleep(0.5)
    qm.cmd("stop")
    require(qm.cmd("query-status").get("running"), False, "QEMU failed to re-pause")


def run(out):
    out.mkdir(parents=True, exist_ok=True)
    exe = shutil.which("qemu-system-aarch64")
    if not exe:
        raise RuntimeError("qemu-system-aarch64 unavailable")
    exe = Path(exe).resolve()
    binary_hash = sha(exe.read_bytes())
    version = subprocess.check_output([str(exe), "--version"], text=True, timeout=10).splitlines()[0]
    with tempfile.TemporaryDirectory(prefix="quest3-vp-edu1-") as work:
        scratch = Path(work)
        qtest_socket, qmp_socket = scratch / "qtest.sock", scratch / "qmp.sock"
        argv = [str(exe), "-machine", "virt,highmem-ecam=off", "-cpu", "cortex-a57", "-m", "256M",
                "-accel", "tcg", "-nodefaults", "-display", "none", "-monitor", "none",
                "-serial", "none", "-nic", "none", "-S",
                "-device", "edu,id=edu0,addr=0x1,dma_mask=0xffffffffffffffff",
                "-qtest", f"unix:path={qtest_socket},server=on,wait=off",
                "-qmp", f"unix:path={qmp_socket},server=on,wait=off"]
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        qt = qm = None
        steps = []

        def observed(name):
            steps.append({"event": name,
                          "vantage": "qtest" if name in QTEST_EVENTS else
                          "qmp" if name == "QMP_INDEPENDENT_READBACK" else "host-process",
                          "pass": True})
        try:
            qt, qm = QTest(qtest_socket), QMP(qmp_socket)
            if qm.cmd("query-status").get("running") is not False:
                raise AssertionError("guestless QEMU not paused")
            # Do not silently assume PCI bus/device placement: require a real
            # QTest ECAM ID and independently retain the QMP device topology.
            topo = qm.cmd("query-pci")
            (out / "qmp-pci-topology.json").write_text(
                json.dumps(topo, sort_keys=True, indent=2) + "\n")
            scan, matches = [], []
            for bus in (0, 1):
                for slot in range(32):
                    addr = ECAM + (bus << 20) + (slot << 15)
                    value = qt.rd(addr)
                    if value not in (0, 0xffffffff):
                        scan.append({"bus": bus, "slot": slot,
                                     "ecam_address": addr, "vendor_device": value})
                    if value == 0x11e81234:
                        matches.append(addr)
            (out / "qtest-pci-scan.json").write_text(
                json.dumps({"nonempty": scan, "edu_matches": matches},
                           sort_keys=True, indent=2) + "\n")
            if len(matches) != 1:
                raise AssertionError(f"expected exactly one QTest EDU PCI ID; found {len(matches)}")
            pci_base = matches[0]
            require(qt.rd(pci_base), 0x11e81234, "EDU PCI identity")
            observed("PCI_ID")
            qt.wr(pci_base + 0x10, BAR)
            qt.cmd(f"writew {pci_base + 4:#x} 0x6")
            require(qt.rd(BAR), 0x010000ed, "EDU MMIO identity")
            observed("BAR_IDENT")
            qt.wr(BAR + 4, 0x11223344)
            require(qt.rd(BAR + 4), 0xeeddccbb, "liveness inverse")
            observed("LIVENESS")
            qt.wr(BAR + 0x60, 0x20)
            require(qt.rd(BAR + 0x24), 0x20, "IRQ status asserted")
            observed("IRQ_RAISE")
            qt.wr(BAR + 0x64, 0x20)
            require(qt.rd(BAR + 0x24), 0, "IRQ status lowered")
            observed("IRQ_ACK")
            qt.put(SRC, PAYLOAD)
            qt.put(DST, ZERO)
            qt.put(GUARD, ZERO)
            require(qt.get(SRC, len(PAYLOAD)), PAYLOAD, "RAM source")
            require(qt.get(DST, len(PAYLOAD)), ZERO, "destination initial zero")
            observed("RAM_SOURCE")
            for register, value in ((0x80, SRC), (0x88, 0x40000),
                                    (0x90, len(PAYLOAD)), (0x98, 1)):
                qt.wr64(BAR + register, value)
            advance_virtual(qm)
            require(qt.rd64(BAR + 0x98) & 1, 0, "RAM->EDU DMA did not retire")
            observed("DMA_TO_DEVICE")
            for register, value in ((0x80, 0x40000), (0x88, DST),
                                    (0x90, len(PAYLOAD)), (0x98, 3)):
                qt.wr64(BAR + register, value)
            advance_virtual(qm)
            require(qt.rd64(BAR + 0x98) & 1, 0, "EDU->RAM DMA did not retire")
            seen = qt.get(DST, len(PAYLOAD))
            require(seen, PAYLOAD, "DMA RAM effect differs")
            observed("DMA_TO_RAM")
            for register, value in ((0x80, 0x40000), (0x88, GUARD),
                                    (0x90, 4097), (0x98, 3)):
                qt.wr64(BAR + register, value)
            advance_virtual(qm)
            require(qt.rd64(BAR + 0x98) & 1, 0, "invalid DMA command pending")
            require(qt.get(GUARD, len(PAYLOAD)), ZERO, "invalid DMA corrupted guard")
            observed("DMA_BAD_RANGE")
            results = {}
            for name, addr in (("source", SRC), ("destination", DST), ("guard", GUARD)):
                filename = scratch / f"qmp-{name}.bin"
                qm.cmd("pmemsave", {"val": addr, "size": len(PAYLOAD), "filename": str(filename)})
                results[name] = filename.read_bytes()
            require(results["source"], PAYLOAD, "QMP source")
            require(results["destination"], PAYLOAD, "QMP independent DMA effect")
            require(results["guard"], ZERO, "QMP guard")
            observed("QMP_INDEPENDENT_READBACK")
            qm.cmd("quit")
            ret = proc.wait(timeout=10)
            require(ret, 0, "owned QEMU exit")
            observed("OWNER_RETIREMENT")
            receipt = {
                "schema": SCHEMA, "scope": SCOPE, "events": steps,
                "device": {"vendor": 0x1234, "device": 0x11e8, "bar": BAR},
                "effect": {"source": sha(PAYLOAD), "qtest_destination": sha(seen),
                           "qmp_destination": sha(results["destination"]),
                           "qmp_source": sha(results["source"]),
                           "bad_range_guard": sha(results["guard"]),
                           "transfer_size": len(PAYLOAD)},
                "process": {"exit_code": ret, "retired": True, "network_enabled": False},
                "qemu_binary_sha256": binary_hash}
            validate(receipt)
            (out / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
            (out / "qtest.json").write_text(json.dumps(qt.trace, sort_keys=True, indent=2) + "\n")
            (out / "qmp.json").write_text(json.dumps(qm.trace, sort_keys=True, indent=2) + "\n")
            (out / "qmp-destination.bin").write_bytes(results["destination"])
            (out / "provenance.json").write_text(json.dumps({
                "qemu_version": version, "binary_sha256": binary_hash,
                "upstream_source_reference": "qemu/qemu@4fc49f46dc95d4a27de2509e7fceb2931e91faeb",
                "upstream_source_is_not_installed_package": True,
                "hardware_equivalence": False, "scope": SCOPE}, sort_keys=True, indent=2) + "\n")
            print("VP_EDU1_NATIVE:PASS")
            print(json.dumps({"qemu_version": version, "events": len(steps),
                              "dma_sha256": sha(PAYLOAD), "qemu_sha256": binary_hash}, sort_keys=True))
        except Exception as exc:
            if qt:
                (out / "qtest-first-failure.json").write_text(
                    json.dumps(qt.trace, sort_keys=True, indent=2) + "\n")
            if qm:
                (out / "qmp-first-failure.json").write_text(
                    json.dumps(qm.trace, sort_keys=True, indent=2) + "\n")
            (out / "first-failure.json").write_text(json.dumps({
                "failure": type(exc).__name__, "detail": str(exc)[:1200],
                "completed_events": [x["event"] for x in steps],
                "qemu_version": version}, sort_keys=True, indent=2) + "\n")
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            if proc.stderr:
                stderr = proc.stderr.read(8192).decode("utf-8", "replace")
                if stderr:
                    (out / "qemu-stderr.txt").write_text(stderr)
                proc.stderr.close()
            if qt:
                qt.close()
            if qm:
                qm.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("selftest", "run"))
    parser.add_argument("--out", type=Path, default=Path("out/quest3-vp-edu1"))
    args = parser.parse_args()
    if args.action == "selftest":
        selftest()
    else:
        run(args.out)


if __name__ == "__main__":
    main()
