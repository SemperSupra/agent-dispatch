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
recovery, checkpoint restoration, hostile containment or private CRE qualification.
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
fresh body, not a restored checkpoint. Public CI exercises the original mode and the detector mode separately.

## Resumable control and unavailable-observation cases

With the same admitted exercise command and `--detect-denial`, choose the fixed controls below.

- `--freeze-resume` verifies actual Docker pause/unpause and cgroup.events
  frozen=1 then frozen=0 on the same live sibling incarnation. Independent
  checks refuse foreign/stale pause and thaw, preserve the other body, and
  verify the resumed sibling later produces the expected recovery bytes.
  This is scoped freeze/thaw while FIFO-gated, not held syscall or checkpoint
  restoration. A successful provider acknowledgement alone is not proof.
- `--missing-trace` runs the owned guest without QEMU trace while its sibling
  is traced. The actual live missing event reaches a two-second observation deadline; the
  owned gate is not released, identity and unchanged output are observed,
  the existing scoped STOP runs, and the sibling completes. This tests an
  unavailable instrumentation vantage, not a sensor crash, malicious event
  suppression, or provider transport failure.

`--observer-fault follower-exit` connects an actual owned Docker log follower,
observes a real denied guest write-open, terminates that observer and checks its
exit status. The prior trace is not accepted as current gate evidence.
The owned body stays gated, is stopped with existing exact-identity controls,
and the independently traced sibling completes recovery. This is intentional
observer termination, not spontaneous service outage or automatic failover.

`--observer-fault missing-trace` is equivalent to `--missing-trace`. One fault
may be composed with `--freeze-resume`; the independently healthy sibling is
paused and thawed, then completes recovery, while the affected owned gate
remains closed. These controls do not establish that the denied syscall was
held or that arbitrary guest execution can be resumed.

All modes retain separate observation fields and use the existing independent
output/retirement oracle. Missing trace and follower termination use one
`observer_fault` record, including configured `deadline_ms=2000` for missing
trace; historical R18 receipts remain immutable and scoped to their original
source. A failing run is not promoted; cleanup uncertainty remains explicit.
CI retains seven success modes: plain, detector, freeze, follower_exit, missing_trace,
freeze_follower_exit, and freeze_missing_trace. The compound arms are separate
actual executions, not inferred compositions of earlier evidence.
No additional host policy, arbitrary target, remote control service or new
execution authority is provided.

## Scoped retirement after an injected pre-release abort

On the same admitted disposable venue, run the base exercise with
`--cleanup-fault identity` or `--cleanup-fault identity-paused` instead
of the detector and observer flags. Both real FIFO-gated bodies are
observed before an intentional abort. The second mode first pauses the
same sibling incarnation. No input record is released to either body.

The controller deliberately supplies an incorrect fixture owner to the
actual identity reader for its own first body. This pre-mutation refusal
is retained, the independent sibling is safely retired (after confirmed
thaw if paused), and the first body is retried once with its original
identity. A real ambiguous provider mutation is not retried. Each body
has a separate attempt receipt with inventory and observed process/cgroup
retirement checks; the exact image tag is removed only after the known
dependent bodies are independently retired. Gate descriptors stay open
through all cleanup attempts. Failure is never converted to success:
the exercise exits 1 with FAIL_OR_BLOCKED, while independently
confirmed fixture retirement is recorded separately.

CI qualifies both fault modes on actual fixed workloads and checks the
attempt order, identity, unchanged scratch bytes, container inventory,
observed process/cgroup absence and exact image-tag absence independently.
The identity refusal is intentionally induced, not a spontaneous provider
failure. Unexpected incomplete acquisition, ambiguous mutation, missing
identity or unsuccessful retirement remain unqualified; no host-wide,
controller-crash or generic workload cleanup claim is made.

### Disconnected read-only cleanup transport

The fixed `--cleanup-fault transport` arm aborts before FIFO release. It creates
an isolated, private, non-listening Unix socket and observes actual ECONNREFUSED
and a nonzero Docker read-only inspect response. No mutating request is sent
there; the admitted default Docker daemon is neither changed nor stopped.
The original owned retirement attempt records the refusal, sibling retirement
continues independently, and one exact-incarnation re-observed owned attempt
uses the original admitted daemon. Operation failure remains distinct from
confirmed scoped fixture retirement. This does not qualify daemon outages,
ambiguous mutation acknowledgements, general transport retries, or recovery of
arbitrary workloads. The existing independent workflow audit checks the actual
scratch bytes, exact body identities, process/cgroup retirement and image tag.
