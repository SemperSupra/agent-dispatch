# R7 — 2×2 method-instrument feasibility cohort

The fixed four-family, two-public-repository cohort and factor definitions were
preregistered under the private methodology DLE before this PR. Cases A1/A2
reuse historical families already exercised behaviorally in R5/R6:
they are **calibration**, not fresh independent evidence. B1/B2 are new
structural contract witnesses in the second public repository.

2×2 factors: single repaired snapshot versus pinned parent/repaired-pair
comparison; lexical token test versus contextual AST/job-scope check.
Each arm uses the same fixed four sources and semantic goals. The paired arms
add a no-change negative control (the repaired version against itself).
Single-snapshot historical-difference results are explicitly N/A.
Elapsed evaluation time and exact probe invocation counts are retained.

**Not a scientific claim of method superiority.** These cases were selected
after reading known corrections; the oracles are not externally independent,
there is no blind actor, and static source structure is not real provider or
product behavior. R7 can establish that this *experiment instrument* works
reproducibly on two native Python environments and reveal its overhead.
It cannot estimate general detection goodput, model efficiency, or causal
effects. Independent review/development cost is not measured (UNKNOWN).

Public historical commits are fetched by exact SHA, parent and blob identity
checked before comparison. Two standard free-tier public Ubuntu runners,
five-minute bound, no user data, secrets, private repos, paid resources,
external models, dependency installation, production operation or tunnel.

Run: `python3 experiments/method_trials_r7/run.py`.

## Evidence and post-result challenge

[The R7/R7b retained analysis](../../evidence/method-factorial-r7-r7b-20261206.md)
and [structured native receipts](../../evidence/method-factorial-r7-r7b-20261206.json)
are kept separately from the executable inputs. R7b is a **post-result**
comment-only decoy challenge; its source-level results do not turn the
original factorial pilot into a blinded or causal-method qualification.

## Source identity gate

The native PR job passes the authenticated event's exact PR-head commit as
`EXPECTED_CANDIDATE_SHA`. The scripts now compare that against the actual
`git rev-parse HEAD`, then compare physical raw bytes against the exact
Git HEAD blob identities for both scripts and their workflow. They record
`GITHUB_SHA` separately as the **event SHA**; on pull requests this may
refer to a synthetic merge commit and must not be used as the checkout.
An explicit mismatched-head negative control must fail closed. Local
untrusted replay can supply `EXPECTED_CANDIDATE_SHA=$(git rev-parse HEAD)`,
but this is self-asserted and is **not native evidence attestation**.
The earlier R7/R7b receipts that mislabeled the event SHA are retained as
superseded measurement failures; acceptance requires native replay of the
corrected exact checkout gate.

The retained evidence JSON uses schema v2: it preserves old, mislabeled
`GITHUB_SHA` receipts in `superseded_records` and uses only actual-head
verified native replay receipts for its current `records`. Do not count
pre-correction runs as admissible source-identity evidence.
