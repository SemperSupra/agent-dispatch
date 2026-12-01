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
