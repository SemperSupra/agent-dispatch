# R7 factorial instrument and R7b adversarial source-decoy challenge

> **Evidence correction:** Earlier R7/R7b experiment receipts recorded
> `GITHUB_SHA` as `native_checkout` or `checkout`, but GitHub PR events
> can supply a synthetic merge SHA. Those original receipt identity claims are
> **superseded / inadmissible**. Corrected [native run 47620596841](https://github.com/SemperSupra/agent-dispatch/actions/runs/47620596841)
> on both Ubuntu environments checked the actual `git rev-parse HEAD`
> equals the separately supplied trusted PR-head SHA
> `b4a26e42937d741f5806d67af85d7764a9a20d36`, verified raw
> worktree/blob identities for both scripts and their workflow, and rejected
> a deliberately incorrect SHA. The revised JSON explicitly retains the
> original misleading records as superseded, alongside corrected receipts.

## Authority and scope

This is **method-instrument feasibility**, not confirmatory methodology efficacy.
The four real historical corrections and the two-factor design were
preregistered under the private method-qualification DLE before coding:
two families from the public Agent Dispatch repository (R5/R6 calibration),
and two families from the public WineBot contract repository (one deployment
gate, one source-level status-code contract). R7b's separate decoys were
registered **after R7 results**, and their evidence has post-result status.

Both runners fetched the exact Git parent/child commits and source-file blob
identities of all four families, using public GitHub and no secrets. Each
native run used standard GitHub-hosted free-tier Ubuntu22/Python3.10 or
Ubuntu24/Python3.12.

## Four-arm R7 pilot

Factor 1: a single repaired source snapshot versus its immutable historical
parent/fix pair. Factor 2: lexical keyword matching versus context-sensitive
Python AST or YAML job-scope analysis. Each arm saw all four families.

| Arm | Fixed sources with expected structure | Historical differentials | No-change controls | Evaluations |
|---|---:|---:|---:|---:|
| Single / lexical | 4/4 | N/A | N/A | 4 |
| Single / contextual | 4/4 | N/A | N/A | 4 |
| Paired / lexical | 4/4 | 4/4 | 4/4 | 12 |
| Paired / contextual | 4/4 | 4/4 | 4/4 | 12 |

[Initial cloud run 47620210289](https://github.com/SemperSupra/agent-dispatch/actions/runs/47620210289):
both native jobs `FEASIBILITY_EXECUTED`, public source hygiene passed.

Pure evaluation elapsed time, excluding public commit fetching, was
approximately 0.035–0.037 ms for lexical arms and 4.5–15.5 ms for
contextual arms, varying with Python version and whether paired checks
ran. Public history fetching took 0.76/1.47 seconds. These are small,
noisy single-job timings and **exclude authoring, review and native
provider costs**. They are not a matched-cost proof of goodput.

**Initial finding:** on the known historical corpus, lexical and contextual
classification yield was identical. Contextual parsing did not earn its
extra evaluation cost *on that chosen corpus alone*.

## Separately registered R7b: artificial source decoys

R7b appended harmless comments to each historical pre-fix source, using
the lexical tokens that represent the missing feature. This changes neither
the relevant Python function nor the YAML deploy-job condition. The
independent expected structural result remains NONCOMPLIANT.

| Adversarial case family | Lexical false positives | Contextual false positives |
|---|---:|---:|
| Assignment native-time parameter comment | 1 | 0 |
| CRE raw Git-byte command comment | 1 | 0 |
| Dashboard deployment-gate variable comment | 1 | 0 |
| Conformance HTTP-status tokens comment | 1 | 0 |
| **Total** | **4/4** | **0/4** |

[Post-result R7b cloud run 47620317041](https://github.com/SemperSupra/agent-dispatch/actions/runs/47620317041):
both Ubuntu environments `EXECUTED_EXPLORATORY`; 24 evaluator calls
per native job; corrected historical sources remain positive controls.
This is a deterministic artificial challenge designed to expose the
weakness of lexical matching, not an unseen naturally occurring defect
sample. No scientific population error rate can be inferred from 4/4.

## Observed engineering tradeoff

- Cheap lexical searching is fit for **candidate prescreening** when false
  positives are tolerated and follow-on verification remains mandatory.
- Contextual AST/job-scope verification can reject basic keyword decoys,
  at additional computation/implementation cost. It is still source-only
  validation, not proof of actual product/provider behavior.
- Historical pairing can show old/fixed structural differences that a
  single repaired snapshot cannot establish. N/A in the single-snapshot
  arms must not be scored as an observed failure or zero discovery.
- Neither R7 nor R7b qualifies independent actors, provider authenticity,
  real sessionless endpoints, deployment authorization, user workflows
  or full ODPAV methodology superiority.

## Disposition and next proper qualification

**R7:** instrument feasibility confirmed, no effect-size/policy inference.
**R7b:** useful negative control showing contextual specificity in a
post-result synthetic challenge. Both are `experimental/useful-with-bounds`
for method selection, not evidence for portfolio-wide adoption.

For a real methodology decision, independently sample *unseen* historical
defects, obtain separately authored adjudication without the authors
seeing fix diffs, measure engineering/review cost and false alarms,
and compare arms under explicit equivalent budgets. Until then use the
simplest method matched to each claim's authority and challenge surface.

No production source/main modifications, code merge, registry update,
private artifacts, paid resources, new tunnel, model API, or live provider
execution occurred under R7/R7b.
