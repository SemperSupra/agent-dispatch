#!/usr/bin/env python3
"""Public-only Pi2/Pi3 paused QEMU cross-vantage reset baseline; no target media."""
import argparse
import hashlib
import json
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path


class Refusal(Exception):
    pass


def require(ok, why):
    if not ok:
        raise Refusal(why)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def qualified(x):
    """Independent, narrow evidence predicate; never a boot qualification."""
    return (x.get("media_count") == 0 and x.get("initial_paused") is True
            and x.get("final_paused") is True and x.get("cpu_count", 0) >= 1
            and x.get("qtest_pl011_before") == x.get("qtest_pl011_after")
            and isinstance(x.get("qtest_pl011_before"), int)
            and x.get("gdb_pc") is not None
            and x.get("host_reset_command_ns", 0) > 0
            and x.get("observer_reset_event_ns", 0) >= x.get("host_reset_command_ns", 0)
            and x.get("observer_reset_event") == "RESET"
            and x.get("observer_guest_origin") is False
            and x.get("observer_reset_reason") == "host-qmp-system-reset"
            and x.get("process_exit") == 0 and x.get("quit_ack") is True)


def selftest():
    good = dict(media_count=0, initial_paused=True, final_paused=True,
                cpu_count=4, qtest_pl011_before=144, qtest_pl011_after=144,
                gdb_pc=32768, host_reset_command_ns=10, observer_reset_event_ns=11,
                observer_reset_event="RESET", observer_guest_origin=False,
                observer_reset_reason="host-qmp-system-reset", process_exit=0, quit_ack=True)
    require(qualified(good), "positive control failed")
    tests = [dict(media_count=1), dict(initial_paused=False), dict(final_paused=False),
             dict(cpu_count=0), dict(qtest_pl011_after=145), dict(gdb_pc=None),
             dict(host_reset_command_ns=0), dict(observer_reset_event_ns=9),
             dict(observer_reset_event="STOP"), dict(observer_guest_origin=True),
             dict(observer_reset_reason=None), dict(observer_reset_reason="guest-reset"),
             dict(process_exit=1), dict(quit_ack=False)]
    for i, patch in enumerate(tests):
        require(not qualified(dict(good, **patch)), "negative control accepted: %s" % i)
    require(bool(re.fullmatch(r"OK 0x[0-9a-fA-F]+", "OK 0x00000090")), "QTest positive")
    for bad in ("FAIL 0x90", "OK hi", "OK 0x90\nOTHER", ""):
        require(re.fullmatch(r"OK 0x[0-9a-fA-F]+", bad) is None, "QTest refusal")
    print("PI-VP1 HOST ORACLE 1 positive / 18 negative: PASS")


def connect_unix(path, child):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        require(child.poll() is None, "QEMU exited during socket startup")
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(4)
        try:
            s.connect(str(path))
            return s
        except OSError:
            s.close()
            time.sleep(.05)
    raise Refusal("QEMU socket startup deadline")


class QMP:
    def __init__(self, path, child, name, tape):
        self.s = connect_unix(path, child)
        self.s.settimeout(5)
        self.buf = b""
        self.seq = 0
        self.events = []
        self.name = name
        self.tape = tape
        require("QMP" in self.frame(), "QMP greeting missing")
        self.call("qmp_capabilities")

    def write(self, data):
        require(len(data) <= 8192, "outbound command oversized")
        self.tape.append(dict(channel=self.name, direction="send",
                              ns=time.monotonic_ns(), raw=data.decode()))
        self.s.sendall(data)

    def frame(self):
        deadline = time.monotonic() + 5
        while b"\n" not in self.buf:
            require(time.monotonic() < deadline, "QMP frame deadline")
            part = self.s.recv(4096)
            require(part, "QMP terminal before complete frame")
            self.buf += part
            require(len(self.buf) < 32768, "QMP frame oversized")
        line, self.buf = self.buf.split(b"\n", 1)
        require(len(line) <= 8192, "QMP frame oversize")
        msg = json.loads(line)
        require(isinstance(msg, dict), "QMP non-object frame")
        self.tape.append(dict(channel=self.name, direction="recv",
                              ns=time.monotonic_ns(), raw=line.decode()))
        return msg

    def call(self, operation):
        self.seq += 1
        identity = "%s-%d" % (self.name, self.seq)
        self.write((json.dumps(dict(execute=operation, id=identity)) + "\n").encode())
        for _ in range(40):
            frame = self.frame()
            if "event" in frame:
                self.events.append(frame)
                continue
            require(frame.get("id") == identity and "error" not in frame
                    and "return" in frame, "QMP reply identity / error")
            return frame["return"]
        raise Refusal("QMP reply starvation")

    def event(self, expected):
        for _ in range(40):
            frame = self.frame()
            if "event" in frame:
                self.events.append(frame)
                if frame["event"] == expected:
                    return frame, self.tape[-1]["ns"]
            else:
                raise Refusal("unexpected unsolicited QMP reply")
        raise Refusal("QMP event starvation")


def qtest_readl(sock, address, tape):
    request = ("readl 0x%x\n" % address).encode()
    tape.append(dict(channel="qtest", direction="send", ns=time.monotonic_ns(), raw=request.decode().strip()))
    sock.sendall(request)
    data = b""
    while b"\n" not in data:
        part = sock.recv(256)
        require(part and len(data) < 1024, "QTest response missing/oversized")
        data += part
    line, tail = data.split(b"\n", 1)
    require(not tail, "QTest trailing bytes")
    line = line.decode()
    tape.append(dict(channel="qtest", direction="recv", ns=time.monotonic_ns(), raw=line))
    require(re.fullmatch(r"OK 0x[0-9a-fA-F]+", line), "QTest read refused")
    return int(line[5:], 16)


def gdb_snapshot(port, out):
    args = ["gdb-multiarch", "-nx", "-q", "-batch", "-ex", "set pagination off",
            "-ex", "set confirm off", "-ex", "target remote 127.0.0.1:%s" % port,
            "-ex", "p/x $pc", "-ex", "disconnect"]
    proc = subprocess.run(args, text=True, capture_output=True, timeout=16)
    (out / "gdb.txt").write_text(proc.stdout + "\nSTDERR:\n" + proc.stderr)
    require(proc.returncode == 0, "GDB remote sampling failed")
    m = re.search(r"\$\d+\s*=\s*(0x[0-9a-fA-F]+)", proc.stdout)
    require(m, "GDB PC sample absent")
    return int(m.group(1), 16)


def reserve_loopback_port():
    with socket.socket(socket.AF_INET) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def trial(board, out):
    out.mkdir(parents=True, exist_ok=True)
    exe = "qemu-system-arm" if board == "raspi2b" else "qemu-system-aarch64"
    version = subprocess.run([exe, "--version"], capture_output=True,
                             text=True, check=True).stdout.splitlines()[0]
    binary = subprocess.run(["which", exe], text=True, capture_output=True,
                            check=True).stdout.strip()
    result = dict(schema="cre-pi-vp1/v1", board=board,
                  classification="public synthetic no-media",
                  verdict="EXECUTED_FAILED", qemu_version=version,
                  source_sha256=sha(__file__), executable_sha256=sha(binary))
    tape = []
    child = None
    clients = []
    try:
        with tempfile.TemporaryDirectory(prefix="pi-vp1-") as temporary:
            root = Path(temporary)
            cmd_path, obs_path, test_path = [root / n for n in
                                              ("qmp-cmd", "qmp-obs", "qtest")]
            port = reserve_loopback_port()
            argv = [exe, "-machine", board, "-accel", "tcg,thread=single", "-S",
                    "-nodefaults", "-display", "none", "-monitor", "none",
                    "-serial", "null", "-net", "none",
                    "-qmp", "unix:%s,server=on,wait=off" % cmd_path,
                    "-qmp", "unix:%s,server=on,wait=off" % obs_path,
                    "-qtest", "unix:%s,server=on,wait=off" % test_path,
                    "-gdb", "tcp:127.0.0.1:%d" % port]
            result["argv"] = argv
            with (out / "qemu-stderr.txt").open("w") as stderr:
                child = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=stderr)
                cmd = QMP(cmd_path, child, "command", tape)
                obs = QMP(obs_path, child, "observer", tape)
                clients.extend([cmd.s, obs.s])
                test = connect_unix(test_path, child)
                test.settimeout(5)
                clients.append(test)
                result["initial_paused"] = cmd.call("query-status").get("running") is False
                cpus = cmd.call("query-cpus-fast")
                require(isinstance(cpus, list), "QMP cpu inventory invalid")
                result["cpu_count"] = len(cpus)
                blocks = cmd.call("query-block")
                result["media_count"] = len([x for x in blocks if x.get("inserted")])
                result["qtest_pl011_before"] = qtest_readl(test, 0x3f201018, tape)
                result["host_reset_command_ns"] = time.monotonic_ns()
                cmd.call("system_reset")
                ev, ev_ns = obs.event("RESET")
                result["observer_reset_event_ns"] = ev_ns
                result["observer_reset_event"] = ev["event"]
                result["observer_guest_origin"] = ev.get("data", {}).get("guest")
                result["observer_reset_reason"] = ev.get("data", {}).get("reason")
                result["qtest_pl011_after"] = qtest_readl(test, 0x3f201018, tape)
                result["gdb_pc"] = gdb_snapshot(port, out)
                result["final_paused"] = cmd.call("query-status").get("running") is False
                result["quit_ack"] = cmd.call("quit") == {}
                result["process_exit"] = child.wait(timeout=10)
                require(qualified(result), "cross-vantage qualification predicate refused")
                result["verdict"] = "EXECUTED_PASSED"
    except Exception as e:
        result["error"] = type(e).__name__ + ": " + str(e)
    finally:
        for s in clients:
            s.close()
        if child is not None and child.poll() is None:
            child.kill()
            result["forced_kill"] = True
            child.wait(timeout=5)
        else:
            result["forced_kill"] = False
        (out / "qmp-tape.jsonl").write_text("".join(
            json.dumps(x, sort_keys=True) + "\n" for x in tape))
        (out / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: result.get(k) for k in (
        "board", "verdict", "error", "cpu_count", "gdb_pc",
        "qtest_pl011_before", "qtest_pl011_after")}, sort_keys=True))
    require(result["verdict"] == "EXECUTED_PASSED", "native qualification failed")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("command", choices=("selftest", "run"))
    p.add_argument("--board", choices=("raspi2b", "raspi3b"))
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    if args.command == "selftest":
        selftest()
    else:
        require(args.board and args.out, "run requires --board and --out")
        trial(args.board, args.out)
