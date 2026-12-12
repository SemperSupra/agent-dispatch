# rdte-nodectl — ephemeral node lifecycle toolbelt (R01)

A deliberately small **Go standard-library** GitHub Actions adapter for **humans,
automation and agents**. It is not a new job scheduler, provider registry,
permission broker or TrueNAS control plane. Agent Dispatch, its immutable
DLE, the TrueNAS batch queue, and the coordinator remain the authorities.
GitHub Actions owns actual public job/run identity and
the exclusive `agent-dispatch-heavyweight-rdte` job group.

## Supported lifecycle

```text
SUBMITTED -> HELD | READY -> CLAIMED -> START_REQUESTED -> QUEUED
  -> NATIVE_RUNNING -> TERMINAL -> EVIDENCE_RECONCILED -> RETIRED_VERIFIED
                         \-> RETIREMENT_UNKNOWN / NOT_EXECUTED
```

Successful observations produce versioned JSON for a CLI, web UI or thin MCP
facade. R01 reads exact public GitHub Actions PR-open one-shot workflows in
`SemperSupra/agent-dispatch`.

| Operation | Exact contract |
|---|---|
| `describe` | Read-only typed discovery and limitations |
| `start` | Check the local plan against `--coordinator-source-issue` from the operator record, compare the pinned public branch SHA, and check for an existing PR or matching run. A successful response is `PUBLIC_START_PREVIEW_ONLY` with `claim_record_verified: false` and `execution_authorized: false`. `--apply` exits 2 before provider access. |
| `status` | Read one native Actions run and fail closed on repo/workflow/head SHA/attempt drift. |
| `watch` | Bounded read-only status polling (at most 30 observations). Not a daemon. |
| `stop` | Preview the exact pinned Actions run. A completed run returns `ALREADY_TERMINAL_NO_NEW_EFFECT`. An active run returns `ACTIVE_CANCELLATION_UNAVAILABLE`; `--apply` on an active run exits 2. |
| `evidence` | Read jobs for the exact run attempt and verify every job's run ID, attempt and source. Artifact listings are run-scoped metadata. Actual artifact bytes, attempt binding, digests and independent retirement require separate trusted verification. |

The plan is locally held `rdte-ephemeral-node-claim/v1` JSON with a reference to
the claim comment. It supplies comparison pins. The existing private operator checks the exact canonical claim record and coordinator login outside
this public CLI. A login match identifies a record author and cannot establish
current execution authority on its own. Keep private records and credentials
in the trusted operator environment.

```bash
cd tools/rdte-nodectl
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test -race -count=2 ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build -trimpath -o /tmp/rdte-nodectl .

./rdte-nodectl describe
# Set COORDINATOR_SOURCE_ISSUE to the positive issue number from the operator record.
# GET-only commands; use exact plan JSON prepared locally:
./rdte-nodectl start --plan unused-claim.json --coordinator-source-issue "$COORDINATOR_SOURCE_ISSUE"
./rdte-nodectl status --plan claim.json --run-id 48793815879
./rdte-nodectl watch --plan claim.json --run-id 48793815879 --count 6 --every-seconds 10
./rdte-nodectl evidence --plan claim.json --run-id 48793815879
./rdte-nodectl stop --plan claim.json --run-id 48793815879
```

The example run ID is an already-launched one-shot **to observe, never replay**.
Public CI reports deterministic contract/build results separately from its
anonymous readback of that completed fixture. An HTTP 403 or 429 leaves the
transport check failed and states any numeric rate-limit and retry metadata
provided by GitHub. Missing or nonnumeric metadata is `unknown`. A blocked
readback never becomes a contract failure or an automatic retry.

## Authority and safety

- A future start operation must bind the current unconsumed authority to
  immutable source and workflow identity at the effect boundary. A branch
  read and an issue comment each provide observations. The heavyweight
  concurrency group limits overlap and does not establish that binding.
- Before a one-shot launch, validate the exact admission manifest, runtime
  target, registered provider, source/artifact digest, and resource budget
  separately. A claim authorizing infrastructure smoke does **not**
  authorize product capsules or arbitrary guest commands.
- No automatic retries of failed, cancelled or ambiguous Actions runs.
  New source/target after a claim requires a new request, branch and claim.
- Status `completed/success` describes GitHub executor completion only.
  TrueNAS health, product acceptance, cleanup, retirement and evidence custody
  require their own observations.
- GitHub cancellation accepts a run ID without verifying the expected attempt.
  `stop` is read-only even with the legacy `--ack-ambiguous-retirement` flag.
  Active cancellation requires an operation that binds the expected attempt
  atomically and a current owner-authorized recovery scope.
- The client allows GET only in the fixed public repository and refuses
  redirects. Its public CI fixture uses anonymous readback. A local token is
  optional for public reads and must have no private or write privileges.
- R01 has no arbitrary shell, network pivot, production/HIL mutation,
  cross-repository job placement, secret storage, implicit promotion or
  persistent background service.
- Preserve portable ASCII, slash-separated repository paths and
  hyphen-separated filenames, without spaces, across Windows/macOS/Linux.

## Next adapters (not present in R01)

Reuse the same identity, state, evidence and authority schema for
OCI/Colab/Kaggle jobs, KVM/QEMU CRE, Hyper-V, and sovereign TrueNAS/Wyse
workcells. GARM owns self-hosted GitHub runner capacity, not a second
work scheduler. The existing Agent Dispatch MCP and BrowserParity/Observatory
receipts should be consumers, not a parallel registry or transport.

Integrate a typed MCP facade and a read-only three-audience UI only after
the equivalent exact-run refusal, read-only recovery preview and retention tests pass.
