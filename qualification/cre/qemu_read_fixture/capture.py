"""Strict public-safe projection of source-known fixture trace records only."""
import re

LIMIT = 1024 * 1024
PATH = re.compile(r"/tmp/cre-qemu-[a-z0-9_]{8}/(?:read|missing|denied)\Z")
PID = r"([1-9][0-9]{0,9}) +"
FLAGS = r"O_RDONLY(?:\|(?:O_LARGEFILE|O_CLOEXEC))*"
FD = r"[0-9]{1,6}"

def capture(trace, path, arm, rc, effect):
    path = str(path)
    result = {"arm": arm, "path": path if PATH.fullmatch(path) else None,
              "captureStatus": "UNKNOWN", "records": [], "traceBytes": len(trace),
              "guestExit": rc, "fixtureUnchanged": effect}
    if not PATH.fullmatch(path) or not trace or len(trace) >= LIMIT:
        return result
    try:
        lines = trace.decode("ascii").splitlines()
    except UnicodeError:
        return result
    p = re.escape(path)
    target = re.compile(
        PID + r"(?:open(?:at)?\((?:AT_FDCWD, )?\"" + p + r"\", " + FLAGS +
        r"\) += (?:[0-9]{1,6}<" + p + r">|-1 (?:ENOENT \(No such file or directory\)|EACCES \(Permission denied\)))"
        r"|read\(" + FD + r"<" + p + r">, \"CRE-QEMU\", 8\) += 8"
        r"|close\(" + FD + r"<" + p + r">\) += 0)\Z")
    terminal = re.compile(PID + r"exit_group\([0-9]{1,3}\) += \?\Z")
    target_pids = set()
    for line in lines:
        if path in line:
            m = target.fullmatch(line)
            if not m:
                # No unknown text is retained.
                return result
            target_pids.add(m.group(1))
    selected = []
    for line in lines:
        t = target.fullmatch(line)
        e = terminal.fullmatch(line)
        if t or (e and e.group(1) in target_pids):
            selected.append(line)
    if not 0 < len(selected) <= 16:
        return result
    result["records"] = selected
    result["captureStatus"] = "PROJECTED"
    return result
