#!/usr/bin/env python3
"""Public synthetic QEMU ARM virt PL011 MMIO QTest / QMP qualification.

This is not a Quest/Eureka board or real firmware experiment.
Only fixed, allowlisted PL011 registers and controlled ASCII test bytes
can be written; no caller-supplied arbitrary MMIO address or guest image.
"""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

UART_BASE = 0x09000000
DR = UART_BASE
FR = UART_BASE + 0x18
CR = UART_BASE + 0x30
PID0 = UART_BASE + 0xfe0
READS = frozenset((FR, CR, PID0))
WRITES = {DR: frozenset((0x51, 0x52)), CR: frozenset((0x300, 0x301))}
MARKERS = ("QMP_GREETING", "QMP_PAUSED", "PL011_IDENT", "CR_ENABLE",
           "TX_Q_EFFECT", "CR_CHANGE", "RESET_EVENT", "CR_RESTORED",
           "NO_PHANTOM_TX", "TX_R_EFFECT", "OWNED_QUIT", "END")
SCHEMA = "quest3-vpmmio1-qtest-pl011/v1"
LIMIT = 2 * 1024 * 1024


class Reject(ValueError):
    pass


def require(good, detail):
    if not good:
        raise Reject(detail)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def allowed_read32(address):
    require(type(address) is int and address in READS,
            "read address denied by CRE test allowlist")
    return "readl " + hex(address)


def allowed_write32(address, value):
    require(type(address) is int and address in WRITES,
            "write address denied by CRE test allowlist")
    require(type(value) is int and value in WRITES[address],
            "write value denied by CRE test allowlist")
    return "writel " + hex(address) + " " + hex(value)


def strict_qtest_reply(command, reply):
    require(isinstance(command, str) and command.split(" ")[0]
            in ("readl", "writel"), "unsupported qtest operation")
    require(isinstance(reply, str) and len(reply) <= 64,
            "bad qtest response size")
    tokens = reply.strip().split()
    if command.startswith("readl "):
        require(len(tokens) == 2 and tokens[0] == "OK" and
                tokens[1].startswith("0x"), "malformed qtest read")
        try:
            value = int(tokens[1], 16)
        except ValueError as exc:
            raise Reject("nonhex qtest read") from exc
        require(0 <= value <= 0xffffffff, "qtest read overflow")
        return value
    require(tokens == ["OK"], "qtest write did not acknowledge")
    return None


def strict_chain(record):
    require(isinstance(record, dict) and record.get("schema") == SCHEMA,
            "wrong evidence schema")
    require(record.get("scope") == "public-qemu-arm-virt-pl011",
            "wrong machine scope")
    steps = record.get("steps")
    require(isinstance(steps, list) and len(steps) == len(MARKERS) and
            [x.get("name") for x in steps if isinstance(x, dict)] ==
            list(MARKERS), "missing or duplicated evidence")
    require(all(set(s) == {"name", "pass"} and s["pass"] is True
                for s in steps), "failed or malformed evidence")
    require(record.get("serial_hex") == b"QR".hex(),
            "observed external UART output mismatched")
    require(record.get("reset_event") is True,
            "no independent QMP RESET event")
    require(record.get("qemu_exit") == 0, "QEMU not retired cleanly")
    cr = record.get("cr")
    require(isinstance(cr, dict) and set(cr) ==
            {"initial", "changed", "restored"}, "missing CR readback")
    require(all(type(v) is int and 0 <= v <= 0xffffffff
                for v in cr.values()), "invalid register readback")
    require(cr["changed"] != cr["initial"] and
            cr["restored"] == cr["initial"], "no register reset effect")
    return True


def selftest():
    assert allowed_read32(FR) == "readl 0x9000018"
    assert allowed_write32(DR, 0x51) == "writel 0x9000000 0x51"
    assert strict_qtest_reply("readl 0x9000018", "OK 0x00000090") == 0x90
    assert strict_qtest_reply("writel 0x9000000 0x51", "OK") is None
    r = {"schema": SCHEMA, "scope": "public-qemu-arm-virt-pl011",
         "steps": [{"name": x, "pass": True} for x in MARKERS],
         "serial_hex": b"QR".hex(), "reset_event": True, "qemu_exit": 0,
         "cr": {"initial": 0x300, "changed": 0x301, "restored": 0x300}}
    assert strict_chain(r)
    rejects = [
        lambda: allowed_read32(DR), lambda: allowed_read32(0x08000000),
        lambda: allowed_read32(CR + 1), lambda: allowed_read32(True),
        lambda: allowed_write32(0x08000000, 0x51),
        lambda: allowed_write32(DR, 0x53),
        lambda: allowed_write32(DR, -1),
        lambda: allowed_write32(CR, 0xdeadbeef),
        lambda: allowed_write32(CR, True),
        lambda: strict_qtest_reply("readl 0x9000018", "OK"),
        lambda: strict_qtest_reply("readl 0x9000018", "OK nope"),
        lambda: strict_qtest_reply("writel 0x9000000 0x51", "OK 0x51"),
        lambda: strict_qtest_reply("readl 0x9000018", "OK 0x100000000"),
    ]
    import copy
    for mutate in (
        lambda x: x["steps"].pop(),
        lambda x: x["steps"].append(x["steps"][-1]),
        lambda x: x["steps"][4].update(**{"pass": False}),
        lambda x: x["steps"][5].update(name="TX_Q_EFFECT"),
        lambda x: x.update(serial_hex=b"Q".hex()),
        lambda x: x.update(reset_event=False),
        lambda x: x.update(qemu_exit=1),
        lambda x: x["cr"].update(restored=0x301),
        lambda x: x["cr"].update(changed=0x300),
        lambda x: x.update(scope="meta-eureka"),
    ):
        def probe(m=mutate):
            a = copy.deepcopy(r)
            m(a)
            return strict_chain(a)
        rejects.append(probe)
    for i, fn in enumerate(rejects):
        try:
            fn()
        except Reject:
            pass
        else:
            raise AssertionError("false admission in negative " + str(i))
    print("VP-MMIO1 HOST 1 POSITIVE / " + str(len(rejects)) +
          " NEGATIVES: PASS")


def connect(path, end):
    while time.monotonic() < end:
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(4.0)
        try:
            sock.connect(str(path))
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            time.sleep(.04)
    raise Reject("QEMU Unix socket unavailable")


class Channel:
    def __init__(self, path, deadline):
        self.socket = connect(path, deadline)
        self.file = self.socket.makefile("rwb", buffering=0)
        self.received = []
        self.sent = []

    def read(self):
        raw = self.file.readline(LIMIT + 1)
        require(0 < len(raw) <= LIMIT, "missing or unbounded protocol response")
        line = raw.decode("utf-8").strip()
        self.received.append(line)
        return line

    def send(self, line):
        require(len(line) <= 4096 and "\n" not in line,
                "unsafe protocol payload")
        self.sent.append(line)
        self.file.write((line + "\n").encode())

    def close(self):
        self.file.close()
        self.socket.close()


class QMP(Channel):
    def __init__(self, path, deadline):
        super().__init__(path, deadline)
        greet = json.loads(self.read())
        require(isinstance(greet, dict) and "QMP" in greet,
                "absent QMP greeting")
        self.events = []
        self.command("qmp_capabilities")

    def command(self, name):
        require(name in ("qmp_capabilities", "query-status",
                         "system_reset", "quit"), "QMP command denied")
        self.send(json.dumps({"execute": name}, separators=(",", ":")))
        for _ in range(50):
            obj = json.loads(self.read())
            if "event" in obj:
                self.events.append(obj["event"])
                continue
            require("return" in obj and "error" not in obj,
                    "QMP command refused")
            return obj["return"]
        raise Reject("QMP response missing or flooded by async events")

    def await_reset(self):
        if "RESET" in self.events:
            return True
        for _ in range(25):
            obj = json.loads(self.read())
            if "event" in obj:
                self.events.append(obj["event"])
                if obj["event"] == "RESET":
                    return True
            else:
                raise Reject("unsolicited QMP response")
        return False


class QTest(Channel):
    def call(self, cmd):
        require(cmd.startswith("readl ") or cmd.startswith("writel "),
                "QTest command denied")
        self.send(cmd)
        for _ in range(40):
            reply = self.read()
            if reply.startswith("IRQ "):
                continue
            return strict_qtest_reply(cmd, reply)
        raise Reject("QTest unexpected async flood")

    def readl(self, address):
        return self.call(allowed_read32(address))

    def writel(self, address, value):
        return self.call(allowed_write32(address, value))


def wait_serial(path, target):
    for _ in range(40):
        if path.exists() and path.read_bytes() == target:
            return True
        time.sleep(.05)
    return False


def run(out):
    require(not out.exists(), "refuse output overwrite")
    out.mkdir(parents=True, mode=0o700)
    steps = []
    def mark(name, passed):
        require(len(steps) < len(MARKERS) and MARKERS[len(steps)] == name,
                "invalid marker order")
        steps.append({"name": name, "pass": bool(passed)})
        require(passed, name + " effect failed")
    with tempfile.TemporaryDirectory(prefix="vpmmio1-public-") as work:
        d = Path(work)
        serial = d / "serial.bin"
        qmp_path = d / "qmp.sock"
        qtest_path = d / "qtest.sock"
        # QEMU system package on public runner may omit the option-ROM files
        # requested by default network devices. This experiment needs none.
        # Avoid implicit network and other unrelated default devices entirely.
        cmd = ["qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a57",
               "-accel", "tcg", "-m", "256M", "-smp", "1",
               "-nodefaults", "-nic", "none",
               "-S", "-display", "none", "-monitor", "none",
               "-serial", "file:" + str(serial),
               "-qmp", "unix:" + str(qmp_path) + ",server=on,wait=off",
               "-qtest", "unix:" + str(qtest_path) + ",server=on,wait=off"]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        qmp = None
        qtest = None
        events = []
        initial = changed = restored = None
        try:
            end = time.monotonic() + 15
            qmp = QMP(qmp_path, end)
            mark("QMP_GREETING", True)
            status = qmp.command("query-status")
            mark("QMP_PAUSED", isinstance(status, dict) and
                 status.get("running") is False and
                 status.get("status") in ("prelaunch", "paused"))
            qtest = QTest(qtest_path, end)
            pid0 = qtest.readl(PID0)
            fr = qtest.readl(FR)
            initial = qtest.readl(CR)
            mark("PL011_IDENT", pid0 not in (0, 0xffffffff) and
                 0 <= fr <= 0xffffffff and 0 <= initial <= 0xffffffff)
            qtest.writel(CR, 0x301)
            enabled = qtest.readl(CR)
            mark("CR_ENABLE", enabled == 0x301)
            require(not serial.exists() or serial.read_bytes() == b"",
                    "unexpected UART output at baseline")
            qtest.writel(DR, 0x51)
            mark("TX_Q_EFFECT", wait_serial(serial, b"Q"))
            alter = 0x300 if initial != 0x300 else 0x301
            qtest.writel(CR, alter)
            changed = qtest.readl(CR)
            mark("CR_CHANGE", changed == alter and changed != initial)
            qmp.command("system_reset")
            mark("RESET_EVENT", qmp.await_reset())
            restored = qtest.readl(CR)
            mark("CR_RESTORED", restored == initial)
            mark("NO_PHANTOM_TX", serial.read_bytes() == b"Q")
            qtest.writel(CR, 0x301)
            qtest.writel(DR, 0x52)
            mark("TX_R_EFFECT", wait_serial(serial, b"QR"))
            qmp.command("quit")
            proc.wait(timeout=8)
            mark("OWNED_QUIT", proc.returncode == 0)
            mark("END", True)
            receipt = {"schema": SCHEMA, "scope": "public-qemu-arm-virt-pl011",
                       "steps": steps, "cr": {"initial": initial,
                       "changed": changed, "restored": restored},
                       "pid0": pid0, "fr": fr,
                       "reset_event": "RESET" in qmp.events,
                       "serial_hex": serial.read_bytes().hex(),
                       "qemu_exit": proc.returncode,
                       "qtest_request_count": len(qtest.sent),
                       "qmp_request_count": len(qmp.sent),
                       "limits": ["generic-virt-only", "not-eureka-uart-geni",
                                  "no-actual-quest-firmware", "no-GIC-IRQ-DMA",
                                  "no-physical-hardware", "no-guest-os",
                                  "not-connected-CRE-admission"]}
            strict_chain(receipt)
            (out / "qmp-received.jsonl").write_text(
                "\n".join(qmp.received) + "\n", encoding="utf-8")
            (out / "qmp-sent.jsonl").write_text(
                "\n".join(qmp.sent) + "\n", encoding="utf-8")
            (out / "qtest-received.txt").write_text(
                "\n".join(qtest.received) + "\n", encoding="utf-8")
            (out / "qtest-sent.txt").write_text(
                "\n".join(qtest.sent) + "\n", encoding="utf-8")
            (out / "serial-effect.bin").write_bytes(serial.read_bytes())
            receipt["raw_sha256"] = {x.name: sha(x.read_bytes())
                for x in out.iterdir() if x.is_file()}
            (out / "receipt.json").write_text(
                json.dumps(receipt, sort_keys=True, indent=2) + "\n",
                encoding="utf-8")
            print("VP-MMIO1 QEMU QTEST PL011 NATIVE EFFECT PASS")
            print(json.dumps({"pid0": pid0, "cr": receipt["cr"],
                              "qtest_requests": receipt["qtest_request_count"],
                              "serial_hex": receipt["serial_hex"]}))
        except Exception:
            (out / "NOT_ACCEPTED.txt").write_text(
                "No native verdict: retain provider first failure, do not promote.\n",
                encoding="utf-8")
            raise
        finally:
            if qtest: qtest.close()
            if qmp: qmp.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=4)
            # Startup before QMP did not supply a protocol transcript. Retain the
            # actual native QEMU process diagnostics in the failed public artifact.
            # Do not publish host paths/command-line details as target data.
            if (out / "NOT_ACCEPTED.txt").exists():
                stdout, stderr = proc.communicate(timeout=3)
                (out / "qemu-first-failure-stdout.txt").write_bytes(stdout[:8192])
                (out / "qemu-first-failure-stderr.txt").write_bytes(stderr[:8192])
                (out / "qemu-first-failure-exit.txt").write_text(
                    str(proc.returncode) + "\\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("selftest")
    native = sub.add_parser("run")
    native.add_argument("--out", type=Path, required=True)
    a = parser.parse_args()
    if a.command == "selftest":
        selftest()
    else:
        run(a.out)


if __name__ == "__main__":
    main()
