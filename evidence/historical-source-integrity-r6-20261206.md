# R6 — Historical source-integrity method rep (2026-12-06)

## Scope and predeclared hypothesis

This is a distinct source-integrity domain, after R1/R2 packet validation,
R3/R4 runner-template catalog contracts, and R5 assignment-time replay.
The historical subject is the *actual* public CRE recovery workcell operator
`qualification/cre/renewable_recovery/operate.py`:

- Before fix: `0cceff6062825e7b3ca6781eaaf5dafc3294d690`, Git source blob `553a3b56f72e20077d4778bd634c664260b160a4`.
- After fix: `2dae1f3c8178b9a7725170b6b590af97d61d0e0e`, Git source blob `ea8367c62de66877f0a2ecd93b593d09b4ee8dba`.

The test fixture and independently specified oracle were registered in the
owning methodology DLE before executing the cloud comparison. The corrected
historical commit's parent and both source blobs are checked exactly at run
time; no synthetic mutant or production file change is involved.

**Question:** Can a `git status --porcelain`-only clean-tree check falsely
admit a working file whose raw bytes differ from Git's staged blob identity,
when a configured clean/smudge filter makes the materialized file appear
clean? Does the historical correction reject that case while continuing to
accept ordinary clean trees and reject ordinary dirty/untracked changes?

## Independent acceptance oracle

The oracle uses only Git stage-0 index identities and Python's standard-library
hash on physically present file bytes. For a tracked regular file with bytes
`B`, the expected Git SHA-1 object identity is:

`sha1(b"blob " + str(len(B)).encode() + b"\\0" + B)`

The oracle requires this raw identity to match the staged Git blob identity,
plus an empty scoped Git status and valid stage/mode of tracked files.
The raw-byte oracle **does not consume** the historical implementation's
result, accepted/error string or its internal `query` helper. It is
conditioned on this historical repository using Git SHA-1 objects; extending
to a different object format is outside this rep.

## Native results

[R6 run 47617957834](https://github.com/SemperSupra/agent-dispatch/actions/runs/47617957834)
on public standard Ubuntu hosted runners, two complete native jobs.

| Predeclared public synthetic Git fixture | Independent expected | Before fix | After fix |
|---|---|---|---|
| Exact clean tracked file | ACCEPT | ACCEPT | ACCEPT |
| Dirty modified tracked file | DENY | DENY | DENY |
| Filtered clean status, raw working bytes differ from index | DENY | **ACCEPT — false acceptance** | **DENY — source_byte_mismatch** |
| Untracked source-scoped file | DENY | DENY | DENY |

**Ubuntu 24.04 / Python 3.12.3**: baseline conforms 3/4,
historical correction 4/4. The filtered case's raw SHA-1 is
`cd470e619003f5e55999473fec485d85a8601e44`, whereas the
Git index expects `8baef1b4abc478178b004d62031cf7fe6db6f903`.
Git scoped status is clean in that case, validating the intended
counterexample. Native receipt hash
`7ae947acc358a958436c941f484000c017aea444d082e7fa88b54477f86816f6`.

**Ubuntu 22.04 / Python 3.10.12**: same pass/fail results and raw
blob identities. Native receipt hash
`722f18fbb015c39a9fe041839ac78411bdbb6a60581d28fffbb8a30de4da5f31`.

The source-check operation was isolated from the larger CRE workcell;
Docker, MIPS compilation, runtime recovery and its preflight admission
were **not** executed or qualified.

## Costs and qualification limits

The baseline `source_check` used 2 Git query invocations on the exact
clean and filtered-clean fixtures; the corrected implementation used 4.
Both used 2 queries on ordinary dirty/untracked fixtures, because they
failed before raw-byte inspection. The additional Git calls are the
observable incremental cost. Single-run wall times in the native logs are
only descriptive milliseconds and **do not** support a reliable
performance or goodput comparison. The correction's benefit is preventing
one consequential false acceptance.

This is one real historical defect family, with four synthetic cases and
two environment replays, **not** two independent historical defects or
a population sample. It does not show general method superiority,
artifact signature authenticity, production deployment readiness,
or the correctness of any unexercised workcell stage.

## Method learning and next step

R5 and R6 jointly demonstrate that *historical before/after replay with an
independent, domain-specific oracle* can expose important gaps that old
success/clean-state checks miss. In this example, a clean Git status was
not sufficient evidence for exact worktree bytes. The domain-specific
oracle distinguished a genuine false acceptance from ordinary status
behavior, and the historical correction preserved the negative controls.

**Candidate method disposition:** useful-with-bounds for evidence/
source-integrity verification and historical correction studies. It
does **not** automatically become a mandated global ODPAV step or an
agent-harness plugin without an additional cost/benefit rep. Choose a
second independent defect family before seeing its correction details;
predeclare its oracle separately and measure engineering effort as well
as behavior.

Resource envelope: read-only public source and synthetic worktrees only,
standard GitHub-hosted free-tier Ubuntu runners, maximum two simultaneous,
five-minute job bound, no credentials beyond read-only checkout,
no paid compute, packages, secrets, model/provider APIs, real infrastructure,
tunnels, artifact uploads or default-branch changes.
