#!/usr/bin/env python3
"""R20 independently exercise real PTY host UART reads with negative cases.

Public Linux pseudo terminals are NOT Jetson serial hardware. Synthetic
message text cannot prove a physical Nano or authorize CRE actuators.
"""
import importlib.util
import json
import os
from pathlib import Path
import pty
import stat
import tempfile
import threading
import time

ME=Path(__file__).with_name("local_uart.py")
spec=importlib.util.spec_from_file_location("jfl_r20_uart",ME)
UART=importlib.util.module_from_spec(spec);spec.loader.exec_module(UART)

def must_refuse(action):
    try:action()
    except (ValueError,OSError):return True
    return False

def run_fixture(root,name,chunks,maxbytes=4096):
    master,slave=pty.openpty()
    path=Path(os.ttyname(slave))
    result={}
    def sender():
        time.sleep(0.15)
        for block in chunks:
            os.write(master,block)
            time.sleep(0.05)
    t=threading.Thread(target=sender,daemon=True)
    t.start()
    try:
        result=UART.capture(path,1,maxbytes,root/name,"synthetic-pty")
        t.join(timeout=1)
    finally:
        os.close(slave);os.close(master)
    return result

def main():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        original=(
          b"U-Boot 2026.10\n"
          b"SoC: tegra210\n"
          b"Model: NVIDIA Jetson Nano Developer Kit\n"
          b"Linux version 6.12.0-jfl\n"
          b"JFL source-controlled PID1 jfl-mvp-r12 (arm64) online\n"
          b"jetson login:\n"
        )
        positive=run_fixture(root,"positive",[original])
        assert positive["pass"] and positive["raw_uart_bytes"]==len(original)
        assert positive["mode"]=="synthetic-pty"
        assert not positive["physical_jetson_boot_qualified"]
        assert not positive["remote_cre_vhe_runtime_connected"]
        assert positive["transport_byte_loss"]=="UNKNOWN"
        names={e["event"] for e in positive["events"]}
        for required in ("u_boot_banner","t210_soc_claim","nvidia_board_claim",
                         "linux_kernel_banner","source_controlled_pid1_claim","login_prompt"):
            assert required in names,required
        assert (root/"positive"/"raw-uart.bin").read_bytes()==original
        assert stat.S_IMODE((root/"positive"/"raw-uart.bin").stat().st_mode)==0o600
        assert stat.S_IMODE((root/"positive").stat().st_mode)==0o700
        assert must_refuse(lambda:UART.capture(Path("/dev/pts/99999"),1,4096,
                                                root/"wrong-endpoint","physical"))
        assert must_refuse(lambda:UART.capture(Path("/dev/null"),1,4096,
                                                root/"unapproved","physical"))
        assert must_refuse(lambda:UART.capture(Path("/dev/null"),1,4096,
                                                root/"unapproved","synthetic-pty"))
        assert must_refuse(lambda:UART.capture(Path("/dev/null"),500,4096,
                                                root/"overlong","synthetic-pty"))
        assert must_refuse(lambda:UART.capture(Path("/dev/null"),1,4096,
                                                root/"positive","synthetic-pty"))
        # Spoofed target-provided "successful" UART bytes are still UNTRUSTED.
        mimic=run_fixture(root,"spoofed",[b"JFL source-controlled PID1 spoofed here\n"])
        assert mimic["pass"]
        assert mimic["physical_jetson_boot_qualified"] is False
        assert {e["source"] for e in mimic["events"]}=={"UNTRUSTED_UART_GUEST_OUTPUT"}
        bad=run_fixture(root,"wrong-board",[b"Unrelated machine says ready\n"])
        assert bad["pass"] and not bad["events"]
        trunc=run_fixture(root,"overflow",[original*10],maxbytes=80)
        assert not trunc["pass"] and trunc["truncated_or_over_budget"]
        assert trunc["raw_uart_bytes"]==80
        receipt=json.loads((root/"positive"/"uart-observation.json").read_text())
        assert receipt["raw_uart_sha256"]==positive["raw_uart_sha256"]
        assert receipt["host_duration_ns"]>=0 and receipt["clock_domain"].startswith("LOCAL_HOST")
        print(json.dumps({
          "pass":True,"test_scope":"ACTUAL_LINUX_PTY_NOT_OWNER_UART",
          "positive_untrusted_uart_bytes":positive["raw_uart_bytes"],
          "source_indicators":len(names),
          "real_host_pty_read":True,"bounded_cpu_time_and_bytes":True,
          "private_0600_raw_and_receipt":True,"unapproved_endpoint_refused":True,
          "overlong_capture_refused":True,"evidence_overwrite_refused":True,
          "fake_boot_claim_not_certified":True,
          "wrong_platform_has_no_milestones":True,
          "over_budget_not_passed":True,
          "physical_jetson_tested":False,"actual_cre_vhe_importer":False
        },indent=2))
if __name__=="__main__":
    main()
