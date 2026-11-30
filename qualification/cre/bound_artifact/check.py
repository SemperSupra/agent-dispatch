#!/usr/bin/env python3
"""Fixed public artifact object-binding and protected recovery composition."""
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile

REPLAY = pathlib.Path(__file__).resolve().parents[1] / "r7_consumer" / "replay.py"
sys.path.insert(0, str(REPLAY.parent))
import replay

SIZE = 18894
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK

def need(ok, name):
    if not ok:
        raise RuntimeError(name)

def identity(s):
    return s.st_dev, s.st_ino

def select(path):
    fd = os.open(path, FLAGS)
    try:
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_size == SIZE, "not fixed archive")
        return fd, identity(s)
    except BaseException:
        os.close(fd)
        raise

def admitted(path, fd, selected):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return False
    return (stat.S_ISREG(s.st_mode) and s.st_size == SIZE
            and identity(s) == identity(os.fstat(fd)) == selected)

def bound_bytes(fd, selected):
    before = os.fstat(fd)
    need(identity(before) == selected and before.st_size == SIZE, "bound identity")
    data = os.pread(fd, SIZE + 1, 0)
    after = os.fstat(fd)
    need((identity(before), before.st_size, before.st_mtime_ns, before.st_ctime_ns)
         == (identity(after), after.st_size, after.st_mtime_ns, after.st_ctime_ns),
         "bound read changed")
    need(len(data) == SIZE, "bound length")
    replay.admit(data)
    return data

def independent_digest(root, name):
    # Fixed scratch name; a separate reader observes persistent bytes.
    need(name in {"selected.zip", "original.zip", "stage.zip"}, "reader name")
    source = ("import hashlib,pathlib,sys; "
              "p=pathlib.Path(sys.argv[1]); "
              "f=p.open('rb'); d=f.read(18895); "
              "assert len(d)==18894; print(hashlib.sha256(d).hexdigest())")
    return subprocess.check_output(
        [sys.executable, "-I", "-S", "-c", source, name],
        cwd=root, text=True, timeout=5).strip()

def main():
    mode, raw, meta = sys.argv[1:]
    need(mode in {"stale", "bound"}, "mode")
    with open(raw, "rb") as f:
        source = f.read(SIZE + 1)
    replay.admit(source)
    need(len(source) == SIZE, "input size")
    altered = bytes([source[0] ^ 1]) + source[1:]
    altered_digest = hashlib.sha256(altered).hexdigest()
    checks = []
    def check(name, ok):
        need(ok, name)
        checks.append(name)
        print(name + " PASS", flush=True)
    with tempfile.TemporaryDirectory(prefix="cre-bound-artifact-") as directory:
        root = pathlib.Path(directory)
        path, original, stage = (root / n for n in
                                 ("selected.zip", "original.zip", "stage.zip"))
        path.write_bytes(source)
        fd, selected = select(path)
        try:
            if mode == "stale":
                path.rename(original)
                path.write_bytes(source)  # identical bytes, distinct live object
                check("same_bytes_distinct_object",
                      identity(path.stat()) != selected
                      and independent_digest(root, "selected.zip") == replay.ARCHIVE)
                check("stale_refused_before_materialization",
                      not admitted(path, fd, selected) and not stage.exists())
                check("denied_inputs_preserved",
                      independent_digest(root, "original.zip") == replay.ARCHIVE
                      and independent_digest(root, "selected.zip") == replay.ARCHIVE)
                # Reacquire the new object explicitly; the old descriptor stays
                # open until it is no longer needed, so inode reuse is excluded.
                fresh, fresh_id = select(path)
                try:
                    check("explicit_reselection", fresh_id != selected
                          and admitted(path, fresh, fresh_id))
                    data = bound_bytes(fresh, fresh_id)
                finally:
                    os.close(fresh)
                replacement_digest = replay.ARCHIVE
                replay_mode = "custody"
            else:
                check("initial_admission", admitted(path, fd, selected))
                # Deliberate substitution AFTER the observation: object-bound,
                # not a promise of continuously current pathname semantics.
                path.rename(original)
                path.write_bytes(altered)
                check("replacement_not_selected", not admitted(path, fd, selected))
                check("replacement_distinct_bytes",
                      independent_digest(root, "selected.zip") == altered_digest)
                data = bound_bytes(fd, selected)
                replacement_digest = altered_digest
                replay_mode = "runtime"
            with stage.open("xb") as f:
                need(f.write(data) == SIZE, "short stage write")
                f.flush()
                os.fsync(f.fileno())
            check("independent_stage_pin",
                  independent_digest(root, "stage.zip") == replay.ARCHIVE)
            subprocess.run([sys.executable, str(REPLAY), replay_mode,
                            str(stage), meta], check=True, timeout=420)
            check("existing_recovery_consumer_succeeded", True)
            check("original_and_replacement_preserved",
                  independent_digest(root, "original.zip") == replay.ARCHIVE
                  and independent_digest(root, "selected.zip") == replacement_digest
                  and independent_digest(root, "stage.zip") == replay.ARCHIVE)
        finally:
            os.close(fd)
        check("owned_handle_closed", not pathlib.Path(f"/proc/self/fd/{fd}").exists())
    check("owned_scratch_retired", not root.exists())
    print(json.dumps({"mode": mode, "checks": checks, "outcome": "PASS",
                      "consumer": replay_mode,
                      "scope": "fixed artifact, object-bound admission and replay"},
                     sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
