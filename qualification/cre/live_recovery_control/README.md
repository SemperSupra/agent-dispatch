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

## Resumable control and unavailable-observation cases

With the same admitted exercise command and `--detect-denial`, choose one:

- `--freeze-resume` verifies actual Docker pause/unpause and cgroup.events
  frozen=1 then frozen=0 on the same live sibling incarnation. Independent
  checks refuse foreign/stale pause and thaw, preserve the other body, and
  verify the resumed sibling later produces the expected recovery bytes.
  This is scoped freeze/thaw while FIFO-gated, not held syscall or checkpoint
  restoration. A successful provider acknowledgement alone is not proof.
- `--missing-trace` runs the owned guest without QEMU trace while its sibling
  is traced. The actual live missing event reaches a bounded timeout; the
  owned gate is not released, identity and unchanged output are observed,
  the existing scoped STOP runs, and the sibling completes. This tests an
  unavailable instrumentation vantage, not a sensor crash, malicious event
  suppression, or provider transport failure.

Both modes retain separate observation fields and use the existing independent
output/retirement oracle. A failing run is not promoted; cleanup uncertainty
remains explicit. CI runs plain, detector, freeze and missing_trace separately.
No additional host policy, arbitrary target, remote control service or new
execution authority is provided.
