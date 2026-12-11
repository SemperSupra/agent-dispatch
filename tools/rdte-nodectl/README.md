# rdte-nodectl — ephemeral node lifecycle toolbelt (R01)

A deliberately small **Go standard-library** GitHub Actions adapter for **humans,
automation and agents**. It is not a new job scheduler, provider registry,
permission broker or TrueNAS control plane. Agent Dispatch, its immutable
DLE, the private TrueNAS batch queue (issue #986),
and coordination authority (issue #480)
remain the authorities; GitHub Actions owns actual public job/run identity and
the exclusive `agent-dispatch-heavyweight-rdte` job group.

## Supported lifecycle

```text
SUBMITTED -> HELD | READY -> CLAIMED -> START_REQUESTED -> QUEUED
  -> NATIVE_RUNNING -> TERMINAL -> EVIDENCE_RECONCILED -> RETIRED_VERIFIED
                         \-> RETIREMENT_UNKNOWN / NOT_EXECUTED
```

All commands produce versioned JSON, suitable for a CLI, web UI or thin MCP
facade. R01 supports **only exact public GitHub Actions PR-open one-shot
workflows** in `SemperSupra/agent-dispatch`:

| Operation | Exact contract |
|---|---|
| `describe` | Read-only typed discovery and limitations |
| `start` | Validate a live original immutable owner/coordinator claim from a private issue, verify pinned source branch SHA, reject replay, then create one draft PR on `--apply`. The PR is the execution trigger, not proof of guest boot. |
| `status` | Read one native Actions run and fail closed on repo/workflow/head SHA/attempt drift. |
| `watch` | Bounded read-only status polling (at most 30 observations). Not a daemon. |
| `stop` | Preview the exact pinned Actions run. A completed run returns `ALREADY_TERMINAL_NO_NEW_EFFECT`. An active run returns `ACTIVE_CANCELLATION_UNAVAILABLE`; `--apply` on an active run exits 2. |
| `evidence` | Read jobs for the exact run attempt and verify every job's run ID, attempt and source. Artifact listings are run-scoped metadata. Actual artifact bytes, attempt binding, digests and independent retirement require separate trusted verification. |

The plan is a **locally held** JSON copy of the authoritative claim body.
Add the `claim_comment_id` from the exact unedited GitHub comment.
The comment must be authored by the owner, contain a fenced versioned
`rdte-ephemeral-node-claim/v1` object, and agree exactly with the local plan.
Do not place private issue bodies, credentials or protected artifacts in
the public repository or runner.

```bash
cd tools/rdte-nodectl
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test -race -count=2 ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build -trimpath -o /tmp/rdte-nodectl .

./rdte-nodectl describe
# GET-only commands; use exact frozen claim JSON prepared locally:
./rdte-nodectl start --plan claim.json
./rdte-nodectl start --plan claim.json --apply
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
Set `RDTE_AUTHORITY_REPO`, `RDTE_COORDINATOR_LOGIN`, and a scoped
`GITHUB_TOKEN` only in the invoking trusted local environment; never put
these values in shell history, public CI, committed files or guest inputs.

## Authority and safety

- An owner GitHub issue comment does **not** create an atomic cross-repository
  lease. The coordinator must establish an exclusive claim before launch.
  The central Actions repository's single heavyweight concurrency group is
  the final within-repository mutual-exclusion membrane.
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
- This module uses the GitHub REST API via `GITHUB_TOKEN` only on the
  invoking client. Private issue read access is needed for `start`;
  minimal `pull_requests:write` for starting. No token, private data or
  privileged agent session is sent to public workflow jobs.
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
