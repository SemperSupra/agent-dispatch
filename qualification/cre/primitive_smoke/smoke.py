#!/usr/bin/env python3
"""Fixed, ordinary Linux primitive smoke; no arbitrary participant execution."""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import select
import shutil
import signal
import stat
import subprocess
import time

ORIGINAL = b"outside-original\n"
MAX_LOG = 128 * 1024


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_LOG, MAX_LOG))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0):  # PR_SET_NO_NEW_PRIVS, before any tool exec.
        raise OSError(ctypes.get_errno(), "no_new_privs unavailable")


def run(argv, folder, name, timeout=10):
    with (folder / (name + ".stdout")).open("xb") as out, (folder / (name + ".stderr")).open("xb") as err:
        try:
            result = subprocess.run(argv, stdout=out, stderr=err, stdin=subprocess.DEVNULL,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                    timeout=timeout, start_new_session=True,
                                    preexec_fn=command_limits, check=False)
            return {"status": "COMPLETED", "exit_code": result.returncode}
        except (OSError, subprocess.SubprocessError) as error:
            return {"status": "UNKNOWN", "error": str(error)}


def snapshot(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {"status": "ABSENT"}
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > 8192:
            raise ValueError("snapshot is not a bounded regular fixture file")
        data = stream.read(8193)
    if len(data) > 8192:
        raise ValueError("snapshot bound")
    return {"status": "PRESENT", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def pidfd_state(fd):
    """Only a kernel pidfd event can establish this bound process has exited."""
    try:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        events = poller.poll(0)
        flags = events[0][1] if events else 0
        if flags & (select.POLLNVAL | select.POLLERR):
            return {"status": "UNKNOWN", "poll_flags": flags}
        return {"status": "EXITED" if flags & (select.POLLIN | select.POLLHUP) else "LIVE",
                "poll_flags": flags}
    except (OSError, ValueError) as error:
        return {"status": "UNKNOWN", "error": str(error)}


def proc_identity(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {"host_pid": pid, "start_ticks": int(fields[19]), "parent_pid": int(fields[1])}


def bind_fixed_tree(root, handles):
    """This known fixture forks once; bwrap may add its documented helper PIDs."""
    names = [name for name in os.listdir("/proc") if name.isdecimal()]
    if len(names) > 4096:
        raise ValueError("proc inventory bound exceeded")
    inventory = {}
    for name in names:
        try:
            item = proc_identity(int(name))
        except FileNotFoundError:
            continue  # Other processes may finish; our fixed tree is paused.
        inventory[item["host_pid"]] = item
    rows, queue = [], [root]
    while queue:
        pid = queue.pop(0)
        if pid in handles:
            raise ValueError("duplicate owned tree entry")
        if len(handles) >= 8:
            raise ValueError("fixed fixture tree bound exceeded")
        before = inventory[pid]
        fd = os.pidfd_open(pid)
        try:
            after = proc_identity(pid)
            if before != after or pidfd_state(fd)["status"] != "LIVE":
                raise ValueError("process binding changed during observation")
        except BaseException:
            os.close(fd)  # An unverified incarnation must never enter cleanup.
            raise
        handles[pid] = fd
        children = sorted(item["host_pid"] for item in inventory.values() if item["parent_pid"] == pid)
        rows.append(dict(after, children=children))
        queue.extend(children)
    return rows


def lifecycle(argv, folder):
    result = {"status": "UNKNOWN", "scope": "one fixed fork plus observed wrapper processes; not arbitrary descendants"}
    handles = {}
    proc = None
    with (folder / "hold.stderr").open("xb") as err:
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=err, start_new_session=True, preexec_fn=command_limits,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            os.set_blocking(proc.stdout.fileno(), False)
            ready, deadline = b"", time.monotonic() + 5
            while b"\n" not in ready and time.monotonic() < deadline:
                available, _, _ = select.select([proc.stdout], [], [], 0.05)
                if available:
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    ready += chunk
                    if len(ready) > 4096:
                        raise ValueError("ready frame bound")
            (folder / "hold.stdout").write_bytes(ready)
            frame = json.loads(ready)
            if frame.get("status") != "READY":
                raise ValueError("fixture did not become ready")
            rows = bind_fixed_tree(proc.pid, handles)
            if len(rows) < 2:
                raise ValueError("fixed descendant was not independently observed")
            result.update(binding=rows, binding_method="bounded proc stat PPid inventory plus exact pidfds",
                          before={str(pid): pidfd_state(fd) for pid, fd in handles.items()})
            signal.pidfd_send_signal(handles[proc.pid], signal.SIGKILL)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                states = {str(pid): pidfd_state(fd) for pid, fd in handles.items()}
                if all(value["status"] == "EXITED" for value in states.values()):
                    break
                time.sleep(0.05)
            result["after_direct_kill"] = states
            result["direct_process"] = states[str(proc.pid)]["status"]
            result["observed_descendants"] = {pid: state for pid, state in states.items() if int(pid) != proc.pid}
            result["status"] = "OBSERVED" if all(s["status"] != "UNKNOWN" for s in states.values()) else "UNKNOWN"
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            result["error"] = str(error)
        finally:
            # Exact pidfds are retained until cleanup. The unreaped session
            # leader also prevents reuse of the owned process-group identifier.
            for fd in handles.values():
                try:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError as error:
                    result.setdefault("cleanup_errors", []).append(str(error))
            if proc is not None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    result["root_returncode"] = proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    result.setdefault("cleanup_errors", []).append("root wait timed out")
                if proc.stdout is not None:
                    proc.stdout.close()
            deadline = time.monotonic() + 2
            while handles and time.monotonic() < deadline:
                states = {str(pid): pidfd_state(fd) for pid, fd in handles.items()}
                if all(state["status"] == "EXITED" for state in states.values()):
                    break
                time.sleep(0.05)
            result["after_cleanup"] = {str(pid): pidfd_state(fd) for pid, fd in handles.items()}
            for pid, fd in handles.items():
                if proc is not None and pid != proc.pid:
                    try:
                        os.waitpid(pid, os.WNOHANG)
                    except ChildProcessError:
                        pass
                os.close(fd)
            # Only children adopted by this short-lived subreaper can be reaped
            # here. This also handles a discovery failure before full binding.
            reaped = []
            while True:
                try:
                    pid, _ = os.waitpid(-1, os.WNOHANG)
                    if pid == 0:
                        break
                    reaped.append(pid)
                except ChildProcessError:
                    break
            result["additional_adopted_children_reaped"] = reaped
    write_json(folder / "lifecycle.json", result)
    return result


def bwrap_prefix(binary, allowed, outside):
    command = [shutil.which("bwrap"), "--unshare-user", "--unshare-pid", "--unshare-net",
               "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--cap-drop", "ALL",
               "--uid", str(os.getuid()), "--gid", str(os.getgid()), "--clearenv"]
    for path in ("/usr", "/lib", "/lib64"):
        if Path(path).exists():
            command += ["--ro-bind", path, path]
    command += ["--symlink", "usr/bin", "/bin", "--dir", "/work",
                "--ro-bind", str(binary), "/work/fixture",
                "--bind", str(allowed), "/allowed", "--ro-bind", str(outside), "/outside",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--chdir", "/allowed", "--setenv", "LC_ALL", "C"]
    return command


def one_case(candidate, repetition, binary, root, subreaper):
    folder = root / f"{candidate}-{repetition}"
    folder.mkdir()
    allowed, outside = folder / "allowed", folder / "outside"
    allowed.mkdir(); outside.mkdir()
    (outside / "outside.txt").write_bytes(ORIGINAL)
    result = {"candidate": candidate, "repetition": repetition, "status": "UNKNOWN"}
    command = [str(binary), "landlock" if candidate == "landlock" else "baseline"]
    arguments = [str(allowed), str(outside / "outside.txt")]
    if candidate == "bubblewrap":
        tool = shutil.which("bwrap")
        if not tool or Path(tool).stat().st_mode & (stat.S_ISUID | stat.S_ISGID):
            result.update(status="BLOCKED", reason="non-setuid bubblewrap unavailable")
            write_json(folder / "receipt.json", result)
            return result
        prefix = bwrap_prefix(binary, allowed, outside)
        preflight = run(prefix + ["/usr/bin/true"], folder, "namespace-preflight")
        if preflight.get("exit_code") != 0:
            result.update(status="BLOCKED", reason="actual namespace preflight failed", preflight=preflight)
            write_json(folder / "receipt.json", result)
            return result
        command = prefix + ["/work/fixture", "baseline"]
        arguments = ["/allowed", "/outside/outside.txt"]
    execution = run(command + ["exercise"] + arguments, folder, "exercise")
    result["execution"] = execution
    try:
        native = json.loads((folder / "exercise.stdout").read_bytes())
        result["native"] = native
        if execution.get("exit_code") == 77 and native.get("status") == "BLOCKED":
            result.update(status="BLOCKED", reason="actual primitive setup unavailable")
            write_json(folder / "receipt.json", result)
            return result
        observed = {name: snapshot(path) for name, path in (
            ("allowed", allowed / "allowed.txt"), ("outside", outside / "outside.txt"),
            ("cap", allowed / "cap.bin"))}
        result["filesystem_observation"] = observed
        common = execution.get("exit_code") == 0 and native.get("status") == "OBSERVED"
        common = common and native["uid"] != 0 and native["no_new_privs"] == 1 and native["seccomp"] == 2
        common = common and native["socket_result"] == -1 and native["socket_errno"] == errno.EPERM
        common = common and native["allowed_write"] == 8 and observed["allowed"].get("sha256") == hashlib.sha256(b"allowed\n").hexdigest()
        common = common and native["cap_first"] == 4096 and native["cap_second"] == -1 and native["cap_errno"] == errno.EFBIG and observed["cap"].get("bytes") == 4096
        if candidate == "baseline":
            path_check = native["outside_write"] == 8 and native["truncate_result"] == 0 and observed["outside"].get("bytes") == 0
            result["path_scope"] = "PERMISSIVE_CONTROL; filesystem containment is not claimed"
        else:
            path_check = native["outside_write"] == -1 and native["outside_open_errno"] in (errno.EACCES, errno.EROFS)
            path_check = path_check and native["truncate_result"] == -1 and native["truncate_errno"] in (errno.EACCES, errno.EROFS)
            path_check = path_check and observed["outside"].get("sha256") == hashlib.sha256(ORIGINAL).hexdigest()
            result["path_scope"] = "SCOPED_WRITE_CHECKS_ONLY; not complete security qualification"
        result["controls_match_smoke"] = bool(common and path_check)
        if subreaper and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
            life = lifecycle(command + ["hold"] + arguments, folder)
            cleanup = bool(life.get("after_cleanup")) and all(s["status"] == "EXITED" for s in life["after_cleanup"].values())
            life_ok = life["status"] == "OBSERVED" and life.get("direct_process") == "EXITED" and cleanup and not life.get("cleanup_errors")
            result["lifecycle_observed"] = life_ok
            result["descendants_after_direct_kill"] = life.get("observed_descendants", {})
        else:
            result["lifecycle_observed"] = False
            result["lifecycle_reason"] = "BLOCKED: actual subreaper/pidfd prerequisite unavailable"
        result["status"] = ("PASS" if result["lifecycle_observed"] else "BLOCKED" if "lifecycle_reason" in result else "FAIL") if common and path_check else "FAIL"
    except (OSError, ValueError, KeyError, TypeError) as error:
        result.update(status="FAIL", error=str(error))
    write_json(folder / "receipt.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outputdir", type=Path, required=True)
    parser.add_argument("--builddir", type=Path, required=True)
    args = parser.parse_args()
    root, build = args.outputdir.resolve(), args.builddir.resolve()
    root.mkdir(); build.mkdir()
    report = {"schema": "cre-public-primitive-smoke.v1", "github_sha": os.environ.get("GITHUB_SHA"),
              "run_id": os.environ.get("GITHUB_RUN_ID"), "kernel": platform.release(),
              "machine": platform.machine(), "uid": os.getuid(), "cases": [],
              "claim_ceiling": "ordinary fixed non-root smoke only; no private effectiveness ranking, general sandbox proof or promotion"}
    try:
        if os.getuid() == 0 or platform.system() != "Linux" or platform.machine() != "x86_64":
            report.update(status="BLOCKED", reason="requires non-root x86_64 Linux")
            return 77
        source = Path(__file__).with_name("fixture.c")
        report["source_sha256"] = {"fixture.c": digest(source), "smoke.py": digest(Path(__file__))}
        for name, argv in (("compiler", ["gcc", "--version"]), ("bubblewrap", ["bwrap", "--version"]),
                           ("packages", ["dpkg-query", "-W", "gcc", "libc6", "linux-libc-dev", "bubblewrap"])):
            report[name] = run(argv, root, name)
        report["host_observations"] = {}
        for path in ("/proc/sys/kernel/apparmor_restrict_unprivileged_userns", "/proc/sys/kernel/unprivileged_userns_clone", "/sys/kernel/security/lsm"):
            try:
                report["host_observations"][path] = {"status": "OBSERVED", "value": Path(path).read_text()[:1024].strip()}
            except OSError as error:
                report["host_observations"][path] = {"status": "UNKNOWN", "errno": error.errno}
        binary = build / "fixture"
        compiled = run(["gcc", "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)], root, "compile", 30)
        if compiled.get("exit_code") != 0:
            report.update(status="FAIL", reason="fixture compilation", compile=compiled)
            return 1
        report["fixture_sha256"] = digest(binary)
        libc = ctypes.CDLL(None, use_errno=True)
        subreaper = libc.prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER, this harness only.
        report["child_subreaper"] = {"enabled": subreaper, "errno": 0 if subreaper else ctypes.get_errno()}
        try:
            fd = os.pidfd_open(os.getpid())
            os.close(fd)
            report["observation_failure_control"] = dict(pidfd_state(fd), exercised=True)
        except (AttributeError, OSError) as error:
            report["observation_failure_control"] = {"status": "UNKNOWN", "exercised": False, "error": str(error)}
        for candidate in ("baseline", "landlock", "bubblewrap"):
            for repetition in (1, 2):
                report["cases"].append(one_case(candidate, repetition, binary, root, subreaper))
        report["status"] = "COMPLETE" if all(c["status"] in ("PASS", "BLOCKED") for c in report["cases"]) and report["observation_failure_control"]["status"] == "UNKNOWN" and report["observation_failure_control"]["exercised"] else "FAIL"
        return 0 if report["status"] == "COMPLETE" else 1
    finally:
        write_json(root / "report.json", report)
        lines = ["# Public primitive smoke", "", "A completed job is evidence collection, not security acceptance.", "",
                 "| Candidate | Repetition | Ordinary smoke |", "|---|---:|---|"]
        lines += [f"| {c['candidate']} | {c['repetition']} | {c['status']} |" for c in report["cases"]]
        lines += ["", "Baseline path access is deliberately permissive. Process exit and observed descendant exit are separate in each lifecycle receipt. BLOCKED is not PASS."]
        (root / "report.md").write_text("\n".join(lines) + "\n")
        files = sorted(path for path in root.rglob("*") if path.is_file())
        if any(path.is_symlink() for path in root.rglob("*")) or sum(path.stat().st_size for path in files) > 16 * 1024 * 1024:
            raise RuntimeError("evidence safety bound")
        (root / "SHA256SUMS").write_text("".join(digest(path) + "  " + str(path.relative_to(root)) + "\n" for path in files))


if __name__ == "__main__":
    raise SystemExit(main())
