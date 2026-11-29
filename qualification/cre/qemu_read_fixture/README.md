# Source-known MIPS read observation

A bounded independent experiment using QEMU user-mode, a fixed original freestanding static
MIPS O32 program (no libc startup or FPU dependency), and host strace. Run as an ordinary non-root user on Ubuntu 24.04
with Python 3.12, gcc-mips-linux-gnu, libc6-dev-mips-cross, qemu-user-static and
strace. Run `python3 qualification/cre/qemu_read_fixture/observe.py --receipt /tmp/receipt.json`.
Only the fixed summary is retained; the synthetic trace and binary are disposable.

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
