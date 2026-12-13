# Source-known MIPS read observation

A bounded independent experiment using QEMU user-mode, a fixed original freestanding static
MIPS O32 program (no libc startup or FPU dependency), and host strace. Run as an ordinary non-root user on Ubuntu 24.04
with Python 3.12, gcc-mips-linux-gnu, libc6-dev-mips-cross, qemu-user-static and
strace. Run `python3 qualification/cre/qemu_read_fixture/observe.py --receipt /tmp/receipt.json`.
By default only the fixed summary is retained; the full trace and binary are disposable. The CI replay mode retains a strict fixture-only projection, never the full trace.

Expected: real read of eight known bytes, an actual missing-file ENOENT, and an
actual permission-denied EACCES with a non-root parent. Host trace must identify
the exact open and read or errno. The parent independently checks fixture bytes
before and after. Withholding each trace is an explicitly injected observation
loss: the classifier must report UNKNOWN, not a positive claim. This is not a
test of live transport loss or a claim of whole-process trace completeness.
A timeout or missing observation cannot pass. No firmware or stock service
execution, physical parity, native CRE session, network or product authority.
The trace is host syscall evidence from QEMU, not a direct guest syscall ABI
or device trace. The source-known control is an incremental adapter qualification
fixture, not a new runtime or catalog.

The initial libc-linked build returned SIGILL for all three arms on CPU 24KEc.
This is an observed failure, not proof of the instruction responsible. The
freestanding replacement removes libc/FPU startup as a variable; fresh native
qualification is required.

## Independent replay (R06)
CI runs the same fixture with `--evidence /tmp/cre-qemu-trace.json`, then runs
`replay.py --evidence /tmp/cre-qemu-trace.json --expected-sha "$GITHUB_SHA" --receipt /tmp/cre-qemu-replay.json`.
The producer emits only exact allowlisted syscall lines for the fixed synthetic
fixture and corresponding exit; unknown target lines suppress the projection.
The verifier independently requires a single trace PID, unique temporary fixture
path, ordered open/read/close/exit with the same FD, or the exact expected errno
and exit; it also checks the parent byte oracle and source/tool identifiers.
It tests withheld, truncated, reordered, foreign-PID, wrong-FD, duplicate,
contradictory errno, mismatched path/effect/exit, capture-loss and injected timeout.
A separate actual host deadline uses a fixed local FIFO without a writer; the
observer terminates its process group and must report UNKNOWN, not success.
This is a bounded invocation correlation, not OS process-incarnation attestation.
No full raw trace, environment, runner path outside the fixed synthetic directory,
firmware, target service semantics or product authority is retained or inferred.

The observer uses the fixed synthetic directory as the child cwd, so strace
may resolve AT_FDCWD to that same known directory without revealing an
external runner path. Rejected target lines produce a vocabulary-only shape
(no unknown words, paths, or numbers) to troubleshoot the strict allowlist.
The first R06 run passed the existing observation and real deadline but all
three projections were rejected; retain that failure. The cwd correction is a
hypothesis to be tested, not a claim of the exact previous trace format.
