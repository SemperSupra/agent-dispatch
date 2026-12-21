"""Public-safe guest qualification entrypoint wiring for BCE host checks."""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_host as host
import placement

RETAINED_ROUTE = "bce-retained"
GUEST_PORTS = (80, 443, host.PORT)
DEFAULT_DEADLINE_S = 3000.0
MIN_DEADLINE_S = 3000.0
MAX_DEADLINE_S = 3600.0


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_manifest(manifest_path):
    host.check(manifest_path is not None, "missing_guest_manifest")
    path = Path(manifest_path)
    host.check(path.is_file(), "missing_guest_manifest")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid_guest_manifest") from exc
    host.check(isinstance(manifest, dict), "invalid_guest_manifest")
    host.check(manifest.get("approved") is True, "unapproved_guest_manifest")
    occurrence = manifest.get("occurrence_id")
    host.check(isinstance(occurrence, str) and bool(occurrence.strip()), "missing_occurrence_id")
    host.check(manifest.get("capsule_route") == RETAINED_ROUTE, "unapproved_capsule_route")
    image_raw = manifest.get("image")
    expected_sha = manifest.get("image_sha256")
    host.check(isinstance(image_raw, str) and bool(image_raw), "missing_guest_image")
    host.check(isinstance(expected_sha, str) and len(expected_sha) == 64, "invalid_image_sha256")
    image = Path(image_raw)
    host.check(image.is_file() and image.stat().st_size > 0, "missing_guest_image")
    host.check(sha256_file(image) == expected_sha.lower(), "image_sha256_mismatch")
    return manifest


def check_retained_route(route, http, https):
    host.check(route == RETAINED_ROUTE, "unapproved_capsule_route")
    netdev = host.netdev(http, https)
    expected = [f"hostfwd=tcp:127.0.0.1:{src}-:{dst}"
                for src, dst in zip(host.ports(http, https), GUEST_PORTS, strict=True)]
    host.check(all(item in netdev for item in expected), "netdev_mismatch")
    host.check(all(host.port_free(port) for port in host.ports(http, https)), "ports_in_use")
    return {"route": route, "netdev": netdev, "ports": list(host.ports(http, https))}


def unit_service_args(name, *, runtime_max_sec=3600, command=None):
    args = placement.service_args(name, runtime_max_sec=runtime_max_sec, command=command)
    host.check("--property=DeviceAllow=/dev/kvm rw" in args
               and "--property=PrivateDevices=no" in args, "kvm_device_policy")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        host.check("--property=SupplementaryGroups=kvm" in args, "kvm_group_policy")
    return args


class Client:
    """Deadline-bounded out-of-process consume/observe runner client."""

    DEFAULT_DEADLINE_S = DEFAULT_DEADLINE_S

    def __init__(self, consume_cmd, observe_cmd, *, deadline_s=DEFAULT_DEADLINE_S, runner=subprocess.run):
        host.check(isinstance(deadline_s, (int, float)) and not isinstance(deadline_s, bool)
                   and math.isfinite(deadline_s) and deadline_s > 0, "invalid_deadline")
        self._consume_cmd = list(consume_cmd)
        self._observe_cmd = list(observe_cmd)
        self._runner = runner
        self._deadline = time.monotonic() + float(deadline_s)

    def remaining(self):
        rem = self._deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("deadline_expired")
        return rem

    def _run(self, cmd, extra_args=(), *, timeout_s=None):
        rem = self.remaining()
        if timeout_s is not None:
            host.check(isinstance(timeout_s, (int, float)) and not isinstance(timeout_s, bool)
                       and math.isfinite(timeout_s) and timeout_s > 0, "invalid_timeout")
            bounded = min(rem, float(timeout_s))
        else:
            bounded = rem
        result = self._runner(list(cmd) + list(extra_args), timeout=bounded, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            payload = json.loads(result.stdout)
        except (ValueError, TypeError, UnicodeDecodeError) as exc:
            raise ValueError("invalid_runner_output") from exc
        host.check(isinstance(payload, dict), "invalid_runner_output")
        return payload

    def consume(self, target, *, timeout_s=None):
        host.check(isinstance(target, str) and bool(target.strip()), "invalid_consume_target")
        data = self._run(self._consume_cmd, ["--target", target], timeout_s=timeout_s)
        host.check(data.get("consumed") is True, "consume_refused")
        return data

    def observe(self, *, timeout_s=None):
        data = self._run(self._observe_cmd, timeout_s=timeout_s)
        host.check(isinstance(data.get("items"), list), "invalid_inventory")
        return data


def verify_empty_inventory(client):
    inv = client.observe()
    host.check(len(inv["items"]) == 0 and inv.get("count", 0) == 0, "non_empty_inventory")
    return inv


def run_cleanup_steps(acquired):
    retired_order = []
    first_error = None
    for name, cleanup in reversed(list(acquired)):
        try:
            cleanup()
            retired_order.append(name)
        except Exception as exc:  # noqa: BLE001 - continue retiring remaining resources
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise first_error
    return retired_order


def retire_reverse_order(acquired, binding):
    retired_order = run_cleanup_steps(acquired)
    retire = host.retirement(binding)
    host.check(retire["host_retired"] is True, "host_retirement_failed")
    return {"order": retired_order, "host_retirement": retire}


def run_qualification(*, manifest_path=None, state_dir=None, preflight_only=False,
                      http=18080, https=18443, deadline_s=Client.DEFAULT_DEADLINE_S,
                      client=None, session=None, leaf=None, witness=None,
                      stock=None, state=None, cleanup_steps=()):
    report = dict(launch_authorized=False, guest_started=False, status="HOLD")
    try:
        host.check(isinstance(deadline_s, (int, float)) and not isinstance(deadline_s, bool)
                   and math.isfinite(deadline_s)
                   and MIN_DEADLINE_S <= float(deadline_s) <= MAX_DEADLINE_S,
                   "invalid_deadline")
        report["deadline_s"] = float(deadline_s)
        home = Path(state_dir or os.environ.get("RUNNER_TEMP", ".")).resolve(strict=True)
        report["preflight"] = host.preflight(home)
        host.check(not report["preflight"]["failed"], "preflight")
        if preflight_only:
            report["status"] = "PREFLIGHT_ONLY"
            return 0, report
        manifest = validate_manifest(manifest_path)
        report["manifest"] = {"occurrence_id": manifest["occurrence_id"],
                              "capsule_route": manifest["capsule_route"]}
        report["route"] = check_retained_route(manifest["capsule_route"], http, https)
        host.check(all(x is not None for x in (client, session, leaf, witness, stock, state)),
                   "guest_runtime_unconfigured")
        binding, observed = host.attach(session, http, https, leaf, witness, stock, state=state)
        report["guest_started"] = True
        report["launch_authorized"] = True
        report["live"] = observed
        consumed = False
        try:
            report["consume"] = client.consume(manifest["occurrence_id"])
            consumed = True
        finally:
            try:
                retired_order = run_cleanup_steps(cleanup_steps)
                if consumed:
                    report["observer"] = verify_empty_inventory(client)
            finally:
                retire = host.retirement(binding)
                if consumed:
                    host.check(retire["host_retired"] is True, "host_retirement_failed")
                    report["retirement"] = {"order": retired_order, "host_retirement": retire}
        report["status"] = "QUALIFIED"
        return 0, report
    except (ValueError, KeyError, OSError, TimeoutError, subprocess.SubprocessError) as exc:
        report["failure"] = type(exc).__name__
        if str(exc).isascii() and str(exc):
            report["reason"] = str(exc)[:64]
        return 2, report


def _parse_cmd(values):
    if not values:
        return None
    if len(values) == 1:
        raw = values[0].strip()
        host.check(bool(raw), "invalid_command")
        if raw.startswith("["):
            try:
                parsed = json.loads(raw)
            except ValueError as exc:
                raise ValueError("invalid_command") from exc
            host.check(isinstance(parsed, list) and len(parsed) > 0
                       and all(isinstance(part, str) and bool(part) for part in parsed),
                       "invalid_command")
            return parsed
        parts = shlex.split(raw)
        host.check(len(parts) > 0 and all(isinstance(part, str) and bool(part) for part in parts),
                   "invalid_command")
        return parts
    host.check(all(isinstance(part, str) and bool(part) for part in values), "invalid_command")
    return list(values)


def _load_module(name, path):
    resolved = Path(path).resolve(strict=True)
    host.check(resolved.is_file(), "missing_runtime_module")
    spec = importlib.util.spec_from_file_location(name, resolved)
    host.check(spec is not None and spec.loader is not None, "invalid_runtime_module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _remove_tree(path):
    if path.exists():
        shutil.rmtree(path)


def _stop_unit(unit_name):
    if shutil.which("systemctl"):
        subprocess.run(["sudo", "-n", "systemctl", "stop", unit_name],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _build_cleanup_steps(session, state, unit_name):
    return [
        ("scratch_state", lambda: _remove_tree(state)),
        ("unit_process", lambda: _stop_unit(unit_name)),
        ("guest_session", lambda: _remove_tree(session)),
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--http-port", type=int, default=18080)
    parser.add_argument("--https-port", type=int, default=18443)
    parser.add_argument("--deadline-s", type=float, default=Client.DEFAULT_DEADLINE_S)
    parser.add_argument("--consume-cmd", action="append", default=None)
    parser.add_argument("--observe-cmd", action="append", default=None)
    parser.add_argument("--session-dir", type=Path, default=None)
    parser.add_argument("--witness-module", type=Path, default=None)
    parser.add_argument("--stock-module", type=Path, default=None)
    args = parser.parse_args(argv)
    runtime_flags = (
        args.consume_cmd,
        args.observe_cmd,
        args.session_dir,
        args.witness_module,
        args.stock_module,
    )
    kwargs = {}
    if not args.preflight_only and all(flag is not None for flag in runtime_flags):
        try:
            consume_cmd = _parse_cmd(args.consume_cmd)
            observe_cmd = _parse_cmd(args.observe_cmd)
            client = Client(consume_cmd, observe_cmd, deadline_s=args.deadline_s)
            session = Path(args.session_dir)
            unit_name = placement.unit()
            leaf = host.ROOT / "system.slice" / unit_name
            witness = _load_module("cre_qmp_witness", args.witness_module)
            stock = _load_module("truenas_outer_qemu_profile", args.stock_module)
            state = (Path(args.state_dir) if args.state_dir is not None
                     else Path(os.environ.get("RUNNER_TEMP", ".")))
            kwargs.update(
                client=client,
                session=session,
                leaf=leaf,
                witness=witness,
                stock=stock,
                state=state,
                cleanup_steps=_build_cleanup_steps(session, state, unit_name),
            )
        except (ValueError, KeyError, OSError, TimeoutError, subprocess.SubprocessError) as exc:
            report = dict(launch_authorized=False, guest_started=False, status="HOLD",
                          failure=type(exc).__name__)
            if str(exc).isascii() and str(exc):
                report["reason"] = str(exc)[:64]
            print(json.dumps(report, sort_keys=True))
            return 2
    code, report = run_qualification(
        manifest_path=args.manifest,
        state_dir=args.state_dir,
        preflight_only=args.preflight_only,
        http=args.http_port,
        https=args.https_port,
        deadline_s=args.deadline_s,
        **kwargs,
    )
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
