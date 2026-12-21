"""Non-authorizing, deadline-bounded supervisor lifecycle helper for BCE guest qualification."""
import argparse
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_guest_qual as qual
import bce_guest_session as session_mod
import bce_host as host
import placement

ADMISSION = "HELD"


def _check_positive_finite(value, label):
    host.check(
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0,
        label,
    )
    return float(value)


def wait_for_qmp_and_observe(
    session_dir,
    witness_module,
    *,
    timeout_s=30.0,
    poll_interval_s=0.1,
    monotonic=time.monotonic,
    sleep=time.sleep,
):
    """Wait for QEMU pidfile and QMP socket, then observe via witness_module."""
    host.check(session_dir is not None, "missing_session_dir")
    session = Path(session_dir)
    host.check(
        witness_module is not None and callable(getattr(witness_module, "observe", None)),
        "invalid_witness_module",
    )
    timeout = _check_positive_finite(timeout_s, "invalid_qmp_timeout")
    poll_interval = _check_positive_finite(poll_interval_s, "invalid_poll_interval")

    pidfile = session / session_mod.PIDFILE_NAME
    qmp_sock = session / session_mod.QMP_SOCKET_NAME
    deadline = monotonic() + timeout

    while not (pidfile.is_file() and qmp_sock.exists()):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("qmp_ready_timeout")
        sleep(min(poll_interval, remaining))

    observed = {}
    witness_module.observe(session, observed)
    return observed


def _cleanup_process(proc):
    """Terminate or kill a still-running supervised process and close its pipes."""
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        for stream_name in ("stdin", "stdout", "stderr"):
            stream = getattr(proc, stream_name, None)
            if stream is not None and callable(getattr(stream, "close", None)):
                stream.close()


def run_supervised_session(
    *,
    manifest_path,
    session_dir,
    state_dir,
    unit_name,
    witness_module,
    stock_module,
    consume_cmd,
    observe_cmd,
    http=18080,
    https=18443,
    deadline_s=3000.0,
    qmp_timeout_s=30.0,
    popen=subprocess.Popen,
    qual_runner=None,
):
    """Validate inputs, launch supervised guest unit, observe QMP, and run qualification."""
    session = session_mod.validate_session_dir(session_dir)
    manifest = qual.validate_manifest(manifest_path)
    image_info = session_mod.validate_image_path(
        manifest["image"], expected_sha256=manifest["image_sha256"]
    )
    stock_selection = session_mod.resolve_stock_executable(stock_module)
    host.check(state_dir is not None, "missing_state_dir")
    state = Path(state_dir).resolve(strict=True)
    host.check(state.is_dir(), "invalid_state_dir")
    deadline = _check_positive_finite(deadline_s, "invalid_deadline")

    runtime_max_sec = max(session_mod.DEFAULT_RUNTIME_MAX_SEC, int(math.ceil(deadline)))
    cmd = session_mod.build_session_unit_command(
        unit_name,
        image_info["path"],
        session,
        runtime_max_sec=runtime_max_sec,
        http=http,
        https=https,
        stock_module=stock_module,
        expected_sha256=image_info["sha256"],
    )

    proc = popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        observed = wait_for_qmp_and_observe(
            session, witness_module, timeout_s=qmp_timeout_s
        )
        client = qual.Client(consume_cmd, observe_cmd, deadline_s=deadline)
        leaf = host.ROOT / "system.slice" / unit_name
        runner = qual_runner or qual.run_qualification
        code, report = runner(
            manifest_path=manifest_path,
            state_dir=state,
            http=http,
            https=https,
            deadline_s=deadline,
            client=client,
            session=session,
            leaf=leaf,
            witness=witness_module,
            stock=stock_module,
            state=state,
            cleanup_steps=qual._build_cleanup_steps(session, state, unit_name),
        )
        result = dict(report)
        result["admission"] = ADMISSION
        result["qmp_observed"] = observed
        result["unit_name"] = unit_name
        result["stock_executable"] = stock_selection["executable"]
        return code, result
    finally:
        _cleanup_process(proc)


def main(argv=None):
    """Parse CLI arguments, run supervised guest qualification, and print JSON report."""
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--session-dir", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--unit-name", type=str, default=None)
    parser.add_argument("--witness-module", type=Path, required=True)
    parser.add_argument("--stock-module", type=Path, required=True)
    parser.add_argument("--consume-cmd", action="append", required=True)
    parser.add_argument("--observe-cmd", action="append", required=True)
    parser.add_argument("--http-port", type=int, default=18080)
    parser.add_argument("--https-port", type=int, default=18443)
    parser.add_argument("--deadline-s", type=float, default=qual.Client.DEFAULT_DEADLINE_S)
    parser.add_argument("--qmp-timeout-s", type=float, default=30.0)
    args = parser.parse_args(argv)

    try:
        state_dir = (
            args.state_dir
            if args.state_dir is not None
            else Path(os.environ.get("RUNNER_TEMP", "."))
        )
        unit_name = args.unit_name if args.unit_name is not None else placement.unit()
        witness_module = qual._load_module("cre_qmp_witness", args.witness_module)
        stock_module = qual._load_module("truenas_outer_qemu_profile", args.stock_module)
        consume_cmd = qual._parse_cmd(args.consume_cmd)
        observe_cmd = qual._parse_cmd(args.observe_cmd)
        code, report = run_supervised_session(
            manifest_path=args.manifest,
            session_dir=args.session_dir,
            state_dir=state_dir,
            unit_name=unit_name,
            witness_module=witness_module,
            stock_module=stock_module,
            consume_cmd=consume_cmd,
            observe_cmd=observe_cmd,
            http=args.http_port,
            https=args.https_port,
            deadline_s=args.deadline_s,
            qmp_timeout_s=args.qmp_timeout_s,
        )
    except (ValueError, KeyError, OSError, TimeoutError, subprocess.SubprocessError) as exc:
        report = {
            "admission": ADMISSION,
            "launch_authorized": False,
            "guest_started": False,
            "status": "HOLD",
            "failure": type(exc).__name__,
        }
        if str(exc).isascii() and str(exc):
            report["reason"] = str(exc)[:64]
        code = 2
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
