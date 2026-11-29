# Ordinary Linux primitive smoke

This deliberately selected public smoke exercises a fixed harmless C fixture
on non-root x86_64 Linux. It is not a general execution manager, complete
sandbox profile, private effectiveness evaluation or release gate.

Three configurations run the same operations twice in fresh directories:

| Configuration | Fixed controls |
|---|---|
| Baseline | Resource limits, `no_new_privs`, and one seccomp socket denial. File access is deliberately permissive. |
| Landlock | Baseline plus write restrictions outside the owned allowed directory. Actual ABI 3 or later is required for the truncate check. |
| bubblewrap | Baseline inside unprivileged user/PID/network/IPC/UTS namespaces, minimal read-only runtime mounts, a writable allowed directory and read-only outside fixture. |

The C program attempts one allowed file write, an outside append and truncate,
one IPv4 socket creation and a bounded file-size-limit operation. A separate
Python observer reads the resulting files and retains hashes. No connection to
an external destination is attempted. The seccomp filter only demonstrates a
single deny rule; it is intentionally not a comprehensive syscall allowlist.

For lifecycle observation, the fixed fixture forks one sleeping child. The
observer binds its direct process and the bounded observed helper/descendant
tree to Linux pidfds, kills only the direct process, and records direct and
descendant states separately. It then cleans up all bound fixture processes
and reaps adopted children. A kernel pidfd exit event proves that process has
exited; it does not prove general process-tree absence or external-effect
cleanup. The observation-error control closes an actual pidfd and requires an
UNKNOWN result instead of an absence claim.

## Run

Prerequisites: Linux x86_64, a non-root account, Python 3 with pidfd interfaces,
GCC and Linux UAPI headers. Distribution bubblewrap is optional; an unavailable
or denied namespace preflight is retained as BLOCKED. Setuid/setgid bubblewrap
is refused. No kernel, sysctl, AppArmor or host permission changes are made by
the fixture to enable a candidate.

```sh
python3 qualification/cre/primitive_smoke/smoke.py \
  --outputdir new-evidence --builddir new-build
```

Both directories must be new. Only this checked-in C fixture is compiled and
executed; the command does not accept another program. The public workflow
uses standard Ubuntu runners and distribution packages, immutable existing
Action revisions, read-only repository permission and no private inputs.

`report.json`, individual case/lifecycle receipts, raw stdout/stderr, fixture
files, tool versions and SHA256SUMS are retained. Public output describes
ordinary observations, not rankings or specialized acceptance criteria.

- PASS means the named ordinary smoke checks matched, including independently
  observed direct-process exit and cleanup. Read the separate descendant
  observations; PASS never means arbitrary descendants were contained.
- BLOCKED means the actual prerequisite could not be used. It is not PASS.
- UNKNOWN means observation was insufficient; it cannot establish absence.
- COMPLETE means evidence collection finished with PASS/BLOCKED cases. It is
  not a security or product qualification verdict.

## Scope and upstream interfaces

The baseline does not restrict path access. Landlock adds restrictions to the
existing system policy and requires runtime ABI negotiation; it does not
retroactively revoke all previously opened descriptors or cover every file
metadata operation. bubblewrap's protection depends on its exact arguments and
on permitted user namespaces. This smoke does not modify an existing product
participant's authority or broaden a default-deny profile.

Primary interface documentation:

- [Linux seccomp filter API](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [Linux Landlock ABI and limitations](https://docs.kernel.org/6.18/userspace-api/landlock.html)
- [bubblewrap source and security model](https://github.com/containers/bubblewrap)
- [Python pidfd interfaces](https://docs.python.org/3/library/os.html#os.pidfd_open)

The existing `qualification/cre/retirement.py` owns Docker container retirement.
This host-process smoke does not invoke Docker or duplicate that helper's
container identity/removal contract.
