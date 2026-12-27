# agent-dispatch

Minimal public control plane for dispatching bounded engineering tasks to hosted coding agents while keeping GitHub as the durable source/result plane.

## Purpose

This repository intentionally contains only the public-safe implementation and operating contract for the dispatcher. Detailed experiment history, private target metadata, provider/model notes, incident details, and future-work research belong in the private companion repository.

## Current design

The public workflow is not a generic repository/prompt relay. It accepts only:

- an opaque approved target ID; and
- an approved task ID from `config/tasks.json`.

The real repository and starting branch are supplied through secret-backed policy. The dispatcher validates both identifiers, loads only registered task files under `tasks/`, resolves the approved target through the provider, creates the asynchronous session, and exits.

The public control plane does not poll long-running sessions and does not expose private result metadata.

## Governed stock T5 receiver

The [stock T5 reservation workflow](.github/workflows/truenas-stock-t5-governed.yml)
exercises a one-use GitHub Actions claim on a standard public hosted runner.
It accepts the first attempt from the admitted App on a reviewed
`ad-rdte-stock-t5-v<major>.<minor>.<patch>` tag and checks the exact source SHA
and active tag ruleset before creating a single immutable claim ref.

Use the admitted controller to dispatch with mode `canary`. Recover the exact
native run, its claim ref and the `truenas-stock-t5-reservation` artifact to
verify the result. If the dispatch response is lost, read back the run and
the claim before making another authority decision. A successful canary alone grants no guest authority.

A separately admitted `guest` dispatch requires the same source and tag and
the successful first-attempt `canary_run_id`. The gate verifies that native
run and the source claim before atomically claiming the guest stage. The
read-only heavyweight job uses the fixed public harness at
`0201c178cb34d6ea8902bbac548dc95d3919b648` for a disposable stock
25.10.7 T5 synthetic application lifecycle. This is a separate checkout from
the protected receiver source. No product input or alternate target is accepted.

Check the run conclusion, reservation and `truenas-stock-t5-guest` report
together. The reservation precedes boot. A missing report, failed job or
ambiguous claim requires manual reconciliation. Never retry a spent stage.
The retirement check covers local VM state and QEMU process absence on the
hosted runner. It cannot certify provider disposal after runner loss.

Offline checks from the repository root require Go 1.24+, Bash and PyYAML.

```sh
(cd tools/truenas-stock-t5-gate && go test -race -count=1 ./... && go vet ./...)
python3 tools/truenas-stock-t5-gate/check_workflow.py
python3 -B tools/truenas-stock-t5-gate/test_run.py
```

The guest emits structured start, heartbeat and exit events correlated by
run ID. The reviewed workflow fixes the interval at 60 seconds (allowed
range 10–300). Each heartbeat includes the last contiguous affirmative stage observed in the
harness files and seconds since that observation advanced. Missing, partial
or negative evidence stops advancement. The sampled stages are install,
middleware, pool, Apps runtime and lifecycle. Short-lived records may disappear
between samples. A stationary counter alone cannot diagnose a stalled VM.
Only the final receipt and retirement checks determine the job outcome. The harness output stays on the runner.

For offline reconciliation, save the original GitHub run JSON, consumed
tag ref JSON and extracted reservation for each stage as
`canary-run.json`, `canary-ref.json`, `canary-reservation.json` and the
corresponding three `guest-` files. Include the extracted `stock-t5.json` and
the three original individual job JSON responses named
`canary-reserve-job.json`, `guest-reserve-job.json` and `guest-guest-job.json`
(stage, then job name). A skipped guest job cannot establish execution.
Supply the independently reviewed receiver SHA, tag and native run IDs.

```sh
python3 tools/truenas-stock-t5-gate/verify_run.py "$EVIDENCE" "$SHA" "$TAG" "$CANARY_ID" "$GUEST_ID"
```

For release evidence add `--archives`. Keep the run, job and ref files above.
Replace the three extracted receipts with the original ZIPs and individual
GitHub artifact metadata responses. Use the stems `canary-reservation`,
`guest-reservation` and `stock-t5` with suffixes `.zip` and `-artifact.json`.
For example, pair `stock-t5.zip` with `stock-t5-artifact.json`.

```sh
python3 tools/truenas-stock-t5-gate/verify_run.py --archives "$EVIDENCE" "$SHA" "$TAG" "$CANARY_ID" "$GUEST_ID"
```

Archive mode requires unabridged native responses. It cross-checks the
workflow, repository IDs, triggering App, attempt, job tag, runner label
and hosted runner group recorded by GitHub.
Each named reservation, lifecycle, retirement and evidence step must appear
once, in workflow order, with a successful conclusion. If these step names
change, review the verifier and the workflow together.

The verifier checks the original size, SHA-256, artifact identity and run
binding before reading the sole expected member in memory. It never falls
back to extracted records. Without the flag only local record consistency
is checked. Independently confirm the provider origin of the metadata and
archive custody. Missing or contradictory evidence requires reconciliation
without retry.

## Task contract

Tasks should be bounded and independently verifiable. Prefer:

- a clear objective;
- explicit constraints;
- deterministic validation commands where practical;
- a clear completion condition;
- no routine corrective prompting.

## Security boundary

See `SECURITY.md` for the public security contract. Core invariants are:

- never commit provider credentials or private target mappings;
- do not accept free-form prompts, repository names, branches, or arbitrary task paths from workflow callers;
- do not execute pull-request/fork-controlled code in a workflow that receives provider credentials;
- public output must not contain private repository names, branches, provider session identifiers/URLs, source identifiers, activities, patches, or private PR metadata;
- expanding authority requires an explicit reviewed policy/task change.

## Phase 0 status

The control path is still experimental. Do not treat the dispatcher as reusable until the documented authorization, branch/ruleset, environment, secret-policy, and public-log controls are active and a hardened end-to-end private-repository round trip has succeeded.

Detailed run history and operational notes are intentionally not maintained in this public repository.

## Scope

This repository is intentionally not a multi-agent platform. Do not add a scheduler, database, queue, routing engine, backend registry, automatic retries, cost optimizer, or broad provider abstraction until experiments demonstrate a concrete need.

## Cedar browser smoke

The [fixed profile](requests/gha/cedar-browser-smoke-v1.json) runs the
[public Cedar counter check](https://github.com/SemperSupra/cedar/tree/6a61f2dbbe95cc5e5378846c65a04db1054c9af4/browser-smoke)
through the typed public CPU workflow on Ubuntu 24.04 x64. It requires an
approved first-attempt assignment, Node 22+ and installed Google Chrome.
The legacy request path is disabled for this profile.

To inspect the fixed plan without launching a browser, run
`python3 -IB tests/test_gha_assignment_execution.py AssignmentExecutionTests.test_cedar_requires_first_typed_attempt`.

<details>
<summary>Execution and evidence</summary>

The [runner](scripts/cedar_browser_profile.py) fetches only three pinned
files and checks their digests before running any code. It uses a temporary
home and a five-minute deadline. Three logic controls precede ten fresh
browser profiles with a 20-second limit per launch. No package installation
or caller-selected URL, command or browser flag is supported.

Review the original typed receipt against the native run and source using
the [assignment verifier](scripts/verify_gha_assignment_receipt.py).
Check versions, counts, fixture digest and retirement. Stop on missing
dependencies, changed input, timeout, failed cleanup or unclear evidence.
Do not rerun an attempted assignment. Offline tests for the runner and
verifier are in `tests/test_cedar_browser_profile.py` and
`tests/test_verify_cedar_receipt.py`.

</details>
