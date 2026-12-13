#!/usr/bin/env python3
"""VP-GDB1: native QEMU ARM64 GDB/QMP/UART readback on public synthetic fixture.

Composes unchanged accepted B04B2-CG1 guest/source. GDB is a privileged
unauthenticated socket; this harness binds a private Unix socket, permits
only a handful of explicit operations, and never opens a public listener.
It does NOT qualify a generic QEMU debugger authorization boundary.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import socket
import subprocess
import time

FIXTURE_BLOB = "7bc848fc7d0afccd0d9bda4f33251c7a1d7a333b"
GDB_ALLOWED = frozenset(("qSupported", "?", "g", "p20", "s", "D"))


def need(pred, message):
    if not pred:
        raise RuntimeError(message)


def git_blob(data):
    return hashlib.sha1(("blob %d\0" % len(data)).encode() + data).hexdigest()


def fixture():
    path = pathlib.Path(__file__).with_name("b04b2_cgroup_native.py")
    need(path.is_file() and git_blob(path.read_bytes()) == FIXTURE_BLOB,
         "exact qualified B04B2-CG1 source not present at pinned blob")
    spec = importlib.util.spec_from_file_location("quest3_cgroup", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rsp_frame(payload):
    need(payload in GDB_ALLOWED, "GDB mutating/unknown command refused locally")
    raw = payload.encode("ascii")
    return b"$" + raw + b"#" + ("%02x" % (sum(raw) % 256)).encode()


def rsp_packet(s, command, transcript):
    s.sendall(rsp_frame(command))
    need(s.recv(1) == b"+", "GDB packet missing explicit ACK")
    while True:
        marker = s.recv(1)
        need(marker, "GDB disconnected before reply")
        if marker == b"$":
            break
        need(marker == b"+", "unexpected GDB response frame")
    content = bytearray()
    while True:
        ch = s.recv(1)
        need(ch, "GDB disconnected mid-packet")
        if ch == b"#":
            break
        content.extend(ch)
        need(len(content) < 1024 * 1024, "GDB oversized packet")
    trailer = s.recv(2)
    need(len(trailer) == 2, "truncated GDB checksum")
    checksum = ("%02x" % (sum(content) % 256)).encode()
    need(trailer.lower() == checksum, "invalid GDB packet checksum")
    s.sendall(b"+")
    decoded = content.decode("ascii")
    transcript.append({"tx": command, "rx": decoded[:1024],
                       "rx_bytes": len(content), "checksum": checksum.decode()})
    return decoded


def pc_register(raw):
    need(len(raw) == 16, "ARM64 GDB PC is not eight bytes")
    try:
        return int.from_bytes(bytes.fromhex(raw), "little")
    except ValueError as exc:
        raise RuntimeError("invalid ARM64 GDB PC hex encoding") from exc


def qmp_readline(s):
    buf = bytearray()
    while True:
        b = s.recv(1)
        need(b, "QMP disconnected")
        if b == b"\n":
            return json.loads(buf)
        buf.extend(b)
        need(len(buf) < 1024 * 1024, "QMP oversized packet")


def qmp_command(s, operation, serial, transcript):
    serial[0] += 1
    request = {"execute": operation, "id": "vp-%d" % serial[0]}
    s.sendall((json.dumps(request) + "\n").encode())
    for _ in range(32):
        response = qmp_readline(s)
        transcript.append({"tx": request, "rx": response})
        if "event" in response:
            continue
        need(response.get("id") == request["id"], "uncorrelated QMP response")
        need("return" in response and "error" not in response,
             "QMP command failed " + json.dumps(response))
        return response["return"]
    raise RuntimeError("QMP response limit exceeded")


def connect_owned(path, proc):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        need(proc.poll() is None, "QEMU exited before sensor connection")
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(8)
        try:
            s.connect(str(path))
            return s
        except (ConnectionRefusedError, FileNotFoundError):
            s.close()
            time.sleep(.05)
        except Exception:
            s.close()
            raise
    raise RuntimeError("QEMU listener not ready: " + str(path))


def selftest():
    src = fixture()
    src.selftest()  # Original 1 positive + 36 adversarial refusals.
    positives = 0
    for cmd in sorted(GDB_ALLOWED):
        f = rsp_frame(cmd)
        assert f.startswith(b"$") and f[-3:-2] == b"#"
        positives += 1
    negatives = 0
    for cmd in ("M40000000,1:ff", "X40000000,1:X", "P20=0000000000000000",
                "Z0,40000000,4", "z0,40000000,4", "c", "k",
                "qRcmd,636f6e74696e7565", ""):
        try:
            rsp_frame(cmd)
        except RuntimeError:
            negatives += 1
    assert negatives == 9
    for bad in ("", "123", "gg"*8, "ff"*9, "00"*7):
        try:
            pc_register(bad)
        except RuntimeError:
            negatives += 1
    assert negatives == 14
    assert pc_register("0400004000000000") == 0x40000004
    print(json.dumps({"scope": "standalone GDB RSP/authorization oracle",
                      "positive_commands": positives, "refused": negatives,
                      "fixture_blob": FIXTURE_BLOB, "result": "PASS"}, sort_keys=True))


def native(root):
    root.mkdir(parents=True, exist_ok=True)
    fx = fixture()
    cfile = root / "init.c"
    cfile.write_text(fx.GUEST_C)
    exe = root / "init"
    subprocess.run(["aarch64-linux-gnu-gcc", "-static", "-O2",
                    "-Wall", "-Wextra", "-Werror", str(cfile), "-o", str(exe)], check=True)
    image = root / "initramfs.cpio"
    image.write_bytes(fx.initramfs(exe.read_bytes()))
    kernel = root / "linux-arm64"
    if not kernel.exists():
        import urllib.request
        with urllib.request.urlopen(fx.KERNEL_URL, timeout=90) as r, kernel.open("wb") as w:
            while True:
                chunk = r.read(1024 * 1024)
                if not chunk:
                    break
                w.write(chunk)
    values = {"kernel": hashlib.sha256(kernel.read_bytes()).hexdigest(),
              "guest": hashlib.sha256(exe.read_bytes()).hexdigest(),
              "initramfs": hashlib.sha256(image.read_bytes()).hexdigest()}
    need(values["kernel"] == fx.KERNEL_SHA256, "exact public kernel digest mismatch")
    sock_qmp, sock_gdb = root / "qmp.sock", root / "gdb.sock"
    serial = root / "serial.log"
    trace = root / "translated-blocks.log"
    command = [
        "qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a57",
        "-smp", "2", "-m", "1024", "-nodefaults", "-nic", "none",
        "-display", "none", "-no-reboot", "-monitor", "none", "-S",
        "-kernel", str(kernel), "-initrd", str(image),
        "-append", "console=ttyAMA0 rdinit=/init loglevel=4",
        "-serial", "file:%s" % serial,
        "-qmp", "unix:%s,server=on,wait=off" % sock_qmp,
        "-chardev", "socket,path=%s,server=on,wait=off,id=vp_gdb" % sock_gdb,
        "-gdb", "chardev:vp_gdb",
        "-d", "in_asm,guest_errors", "-D", str(trace),
    ]
    gdb_rows, qmp_rows = [], []
    qmp_serial = [0]
    state = {"fixture_blob": FIXTURE_BLOB,
             "claim": "native scoped synthetic QEMU read-only GDB sensor plus one step",
             "gdb_permission": "single-run private Unix socket; client side command allowlist only",
             "trace_semantics": "QEMU in_asm translation, NOT proof of execution"}
    p = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        with connect_owned(sock_qmp, p) as q, connect_owned(sock_gdb, p) as g:
            q.settimeout(8)
            need("QMP" in qmp_readline(q), "QMP greeting missing")
            qmp_command(q, "qmp_capabilities", qmp_serial, qmp_rows)
            initial = qmp_command(q, "query-status", qmp_serial, qmp_rows)
            need(initial.get("running") is False, "QEMU -S not paused")
            capabilities = rsp_packet(g, "qSupported", gdb_rows)
            need(len(capabilities) > 0 and not capabilities.startswith("E"),
                 "GDB feature negotiation failed")
            stopped = rsp_packet(g, "?", gdb_rows)
            need(stopped.startswith(("S", "T")), "GDB initial stopped signal missing")
            regs = rsp_packet(g, "g", gdb_rows)
            need(len(regs) >= 128 and not regs.startswith("E"),
                 "GDB registers not read")
            pc_before = pc_register(rsp_packet(g, "p20", gdb_rows))
            stepped = rsp_packet(g, "s", gdb_rows)
            need(stepped.startswith(("S", "T")), "GDB one-instruction step did not stop")
            pc_after = pc_register(rsp_packet(g, "p20", gdb_rows))
            need(pc_after != pc_before,
                 "one GDB step did not advance ARM64 program counter")
            paused = qmp_command(q, "query-status", qmp_serial, qmp_rows)
            need(paused.get("running") is False,
                 "QMP not paused after exact GDB step")
            cpus = qmp_command(q, "query-cpus-fast", qmp_serial, qmp_rows)
            need(len(cpus) == 2 and all("qom-path" in x for x in cpus),
                 "QMP CPU-vantage identity missing")
            state.update({"gdb_pc_before": "0x%x" % pc_before,
                          "gdb_pc_after": "0x%x" % pc_after,
                          "one_gdb_step_observed": True,
                          "qmp_initial_paused": True,
                          "qmp_post_step_paused": True,
                          "qmp_cpu_count": len(cpus)})
            detached = rsp_packet(g, "D", gdb_rows)
            need(detached == "OK", "GDB detach not acknowledged")
            status = qmp_command(q, "query-status", qmp_serial, qmp_rows)
            if status.get("running") is False:
                qmp_command(q, "cont", qmp_serial, qmp_rows)
            status = qmp_command(q, "query-status", qmp_serial, qmp_rows)
            need(status.get("running") is True,
                 "QMP guest did not resume after owned step")
            state["qmp_resumed_running"] = True
        stdout, stderr = p.communicate(timeout=150)
    except Exception as exc:
        if p.poll() is None:
            p.kill()
        stdout, stderr = p.communicate()
        (root / "first-failure.json").write_text(json.dumps({
            "error_type": type(exc).__name__, "error": str(exc),
            "qemu_exit_code": p.returncode,
            "state": state, "sha256": values}, indent=2, sort_keys=True))
        (root / "qemu.stderr").write_bytes(stderr)
        (root / "qemu.stdout").write_bytes(stdout)
        print("VP_GDB1_FIRST_FAILURE:" + stderr.decode(errors="replace")[-4096:], flush=True)
        raise
    finally:
        for path in (sock_qmp, sock_gdb):
            if path.exists():
                path.unlink()
        (root / "gdb.json").write_text(json.dumps(gdb_rows, sort_keys=True, indent=2))
        (root / "qmp.json").write_text(json.dumps(qmp_rows, sort_keys=True, indent=2))
    (root / "qemu.stderr").write_bytes(stderr)
    (root / "qemu.stdout").write_bytes(stdout)
    log = serial.read_text(errors="replace") if serial.exists() else ""
    actual_guest = fx.verify_console(log, True, p.returncode)
    trace_len = trace.stat().st_size if trace.exists() else 0
    qualified = actual_guest and state.get("one_gdb_step_observed") and trace_len > 50
    result = {"scope": "synthetic ARM64 linux QEMU, not stock Horizon OS",
              "status": "EXECUTED_PASSED" if qualified else "EXECUTED_FAILED",
              "state": state, "guest_markers": {n: log.count("B04B2CG:%s:PASS" % n)
                                               for n in fx.MARKERS},
              "qemu_exit_code": p.returncode, "sha256": values,
              "qemu_asm_translation_log_bytes": trace_len}
    (root / "receipt.json").write_text(json.dumps(result, indent=2, sort_keys=True))
    print(json.dumps(result, sort_keys=True), flush=True)
    if not qualified:
        print("VP_GDB1_GUEST_TAIL:" + log[-5000:], flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("selftest", "native"))
    ap.add_argument("--out", default="out/quest3-vpgdb1")
    args = ap.parse_args()
    if args.mode == "selftest":
        selftest()
    else:
        native(pathlib.Path(args.out).resolve())
