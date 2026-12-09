#!/usr/bin/env python3
"""Exercise one stock virtual USB tablet in a disposable, paused QEMU."""
import argparse
import json
import pathlib
import queue
import subprocess
import threading
import time

DEVICE = "fixture-tablet"


def observed(objects, inventory, expected):
    if not isinstance(objects, list) or not isinstance(inventory, str):
        raise ValueError("unexpected inventory response")
    ids = sum(isinstance(item, dict) and item.get("name") == DEVICE for item in objects)
    tablets = inventory.casefold().count("qemu usb tablet")
    return ids == expected and tablets == expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    argv = ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg",
            "-m", "128", "-nodefaults", "-S", "-display", "none",
            "-serial", "none", "-monitor", "none", "-nic", "none",
            "-device", "qemu-xhci,id=xhci", "-qmp", "stdio"]
    result = {"scope": "stock virtual USB model inventory only; no guest execution or physical device",
              "argv": argv, "checks": [], "status": "NOT_RUN",
              "forced_cleanup": False, "exit_code": None}
    proc = None
    with (args.out / "qmp.jsonl").open("w", encoding="utf-8") as trace, \
         (args.out / "stderr.txt").open("w", encoding="utf-8") as stderr:
        def record(direction, value):
            trace.write(json.dumps({"direction": direction, "value": value}) + "\n")
            trace.flush()
        try:
            result["version"] = subprocess.check_output(
                ["qemu-system-x86_64", "--version"], text=True, timeout=5)
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=stderr, text=True, bufsize=1)
            incoming = queue.Queue()
            def reader():
                try:
                    for line in proc.stdout:
                        incoming.put(json.loads(line))
                except Exception as exc:
                    incoming.put({"reader_error": str(exc)})
                finally:
                    incoming.put(None)
            threading.Thread(target=reader, daemon=True).start()

            def receive(deadline):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("QMP response deadline")
                value = incoming.get(timeout=remaining)
                record("receive", value)
                if value is None or "reader_error" in value:
                    raise RuntimeError("QMP stream ended or invalid")
                return value

            greeting = receive(time.monotonic() + 8)
            if "QMP" not in greeting:
                raise RuntimeError("missing QMP greeting")
            seq = 0

            def call(command, arguments=None):
                nonlocal seq
                seq += 1
                request = {"execute": command, "id": seq}
                if arguments is not None:
                    request["arguments"] = arguments
                record("send", request)
                proc.stdin.write(json.dumps(request) + "\n")
                proc.stdin.flush()
                deadline = time.monotonic() + 5
                while True:
                    message = receive(deadline)
                    if "event" in message:
                        continue
                    if message.get("id") != seq or "return" not in message or "error" in message:
                        raise RuntimeError("unexpected QMP response")
                    return message["return"]

            call("qmp_capabilities")

            def check(label, expected):
                deadline = time.monotonic() + 5
                while True:
                    objects = call("qom-list", {"path": "/machine/peripheral"})
                    inventory = call("human-monitor-command", {"command-line": "info usb"})
                    if observed(objects, inventory, expected):
                        result["checks"].append({"case": label, "expected": expected,
                                                 "status": "PASS"})
                        return
                    if time.monotonic() >= deadline:
                        result["checks"].append({"case": label, "expected": expected,
                                                 "status": "FAIL"})
                        raise RuntimeError("inventory did not converge: " + label)
                    time.sleep(0.1)

            check("initially_absent", 0)
            for cycle in (1, 2):
                call("device_add", {"driver": "usb-tablet", "id": DEVICE, "bus": "xhci.0"})
                check("attached_" + str(cycle), 1)
                call("device_del", {"id": DEVICE})
                check("detached_" + str(cycle), 0)
            call("quit")
            result["exit_code"] = proc.wait(timeout=5)
            if result["exit_code"] != 0:
                raise RuntimeError("QEMU exit nonzero")
            result["status"] = "PASS"
        except Exception as exc:
            result["status"] = "FAIL" if proc is not None else "NOT_RUN"
            result["error"] = type(exc).__name__ + ": " + str(exc)
        finally:
            if proc is not None and proc.poll() is None:
                result["forced_cleanup"] = True
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                result["exit_code"] = proc.returncode
            (args.out / "result.json").write_text(json.dumps(result, indent=2) + "\n",
                                                  encoding="utf-8")
    print(json.dumps(result))
    return 0 if result["status"] == "PASS" and not result["forced_cleanup"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
