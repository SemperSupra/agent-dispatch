# Live recovery control qualification

Companion to ../renewable_recovery/operate.py, not a second runtime or
scheduler. It reuses the admitted original MIPS recovery source, exact
QEMU-user base image, existing source preflight and CPA cgroup observer.

On an independently admitted disposable Linux AMD64 host with a local
default Docker daemon, Python, Go and cross-binutils:

    python3 qualification/cre/live_recovery_control/live_control.py describe
    python3 qualification/cre/live_recovery_control/live_control.py exercise \
      --admitted-disposable --checkout "$CHECKOUT" --run-id "$RUN_ID" \
      --run-attempt "$ATTEMPT" --output "$FRESH_ABSOLUTE_OUTPUT"

The acknowledgement is not an authorization grant. The controller builds
only the fixed original guest, holds two actual guest reads at distinct
FIFO gates, samples the exact provider/process/cgroup incarnation from
separate trusted host processes, refuses foreign and stale STOP requests,
stops one owned body, proves scoped retirement and no output effect, and
releases the other to produce the known recovery bytes. It retains a
structured receipt and removes its exact owned bodies and image tag.
The pinned base can remain cached. The independent workflow audits actual
output bytes and receipt fields. Fresh output only; do not blindly retry
a failed or uncertain run or infer host-wide cleanup.

The internal control helper is exercised by separate processes on the
same trusted host; it is not an authenticated control service, a generic
CRE API, or a new authority boundary. The owner nonce and exact identity
are scoped fixture safeguards, not credentials. The caller must own the
disposable Docker venue. No arbitrary workload, remote daemon, crash
recovery, resume, hostile containment or private CRE qualification.
Live observation is independent of the blocked guest; recorded receipts
are not live observations after the run. Exit 0: pass; 1: execution or
retirement failed; 2: admission or control refused/unknown.

## Optional attempted-access detector

Append `--detect-denial` to the same admitted exercise command. It adds
QEMU-user syscall trace to the unchanged, source-known guest and observes
the actual denied write-open of the immutable input before either FIFO
is released. The provider container, image, live PID/start/cgroup and
scratch bytes are checked before accepting the observation. Missing,
ambiguous or unexpected results are refused before input release. A
separate retained observation per body records the guest syscall vantage,
actual errno, bounded trace line, exact body identity and scratch oracle.
The ordinary STOP and sibling success/retirement controls still run.

This detects an already-denied attempted access; QEMU tracing is not a
host-kernel audit, event hold, causal intent inference or additional
enforcement. It does not broaden permissions. The sibling is a separate
fresh body, not a restored checkpoint. The two public CI matrix arms
exercise the original mode and the detector mode separately.

## Observer-failure qualification

The fixed qualification-only options `--detect-denial --observer-fault follower-exit`
and `--detect-denial --observer-fault missing-trace` exercise different
failure mechanisms. The former establishes an actual Docker log-follow
process, observes a real denial trace, terminates that owned observer and
confirms its exit; the stale observation is not accepted as a current gate.
The latter starts the owned guest without tracing and observes a real
missing-evidence deadline, while the independent sibling is still traced.
In both arms the owned FIFO remains unreleased, scratch bytes unchanged,
and the existing scoped STOP and retirement checks run. The healthy
sibling must retain independent denial evidence, recover and retire.
The receipt distinguishes the intentionally injected fault from unexpected
qualification failures. These are bounded scenario tests, not automatic
monitoring recovery, observer failover, a universal provider deadline,
actual syscall hold, or hostile containment. No authority is added.
