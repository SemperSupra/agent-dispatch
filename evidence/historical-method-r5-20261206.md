# R5: naturally occurring historical verifier regression, 2026-12-06

This is the third distinct component used for the methodology qualification
program. The historical fix is
[commit b50e324](https://github.com/SemperSupra/agent-dispatch/commit/b50e3247bc2c6030b26d91c262b5962c51d37242),
whose single parent is `2f2255ed98bbab5822d4b5b58eee862bbecd59f2`.
That fix changed independent verification of a typed assignment receipt so
that delayed review could use the provider's trusted **native run creation
time**, not the current review clock. R5 used the actual historical source
snapshots, exact Git parent/blob checks, and synthetic fixture inputs. No
deliberate source mutations or current production file changes were made.

## Native results

| Comparison | Ubuntu 22.04 / Python 3.10.12 | Ubuntu 24.04 / Python 3.12.3 |
|---|---|---|
| Before fix + original test suite | 5/5 pass | 5/5 pass |
| Before fix + historical post-fix test suite | 8 run; 3 methods error (7 subtest errors) | 8 run; 3 methods error |
| After fix + post-fix test suite | 8/8 pass | 8/8 pass |
| Before fix + 7 temporal oracles | 2/7 conform; five unsupported native-time inputs produce TypeError | 2/7 conform, same |
| After fix + 7 temporal oracles | 7/7 conform | 7/7 conform |

[R5 native run 47617628202](https://github.com/SemperSupra/agent-dispatch/actions/runs/47617628202)
at checkout `f2045e10cb05d416ae1568d7f3824602b075b13e`.
The original test suite was frozen at the historical pre-fix commit. The
additional three methods came from the real corrective commit, not the
experiment author.

An independent *synthetic* temporal-rule checker, using the pre-fix test
fixture builder for both implementations, supplied the native timestamp
outside the worker receipt. Cases included current-clock verification,
review after expiry, valid native creation time, before issuance, exactly
at expiry, malformed native time, and two conflicting time witnesses.

The original verifier still correctly denied expired assignments when
evaluating with a late current time. It did **not support** the separate
native creation-time input, hence the five TypeErrors in the R5 oracle.
The fix accepts the valid delayed-reconciliation case, and denies all
invalid native times using typed errors.

A before-fix `TypeError` on an unsupported argument is a missing API and
not proof that that version would have accepted a forged timestamp. The
three historical newly failing test methods overlap the same defect
family and are not three independent historical bugs.

## Cost observations

The original 5-method suite took approximately 0.085/0.244 seconds (Python
3.10/3.12). The fixed 8-method suite took 0.060/0.096 seconds in the same
two jobs, while the before-fix implementation with 8 methods took
0.058/0.099 seconds. These are descriptive one-shot wall times on shared
runners, not evidence that the larger suite is faster; there is no
equal-budget development or review time measurement.

## Method-level findings and scope

Historical before/after source and accompanying tests are a stronger
replay witness than hand-selected mutations because the defect and
correction existed before this study. However, the post-fix tests were
co-authored with the fix, and the synthetic temporal checker is an
author-defined oracle rather than independent real GitHub provider time.
The replay proves a **particular** historical regression on two interpreters;
it does not estimate population-wide improvement, independence of actors,
or actual provider-linked historical revalidation.

Retain a task-appropriate combination of original regression tests,
temporal positive/negative controls and provider-observer provenance. Do
not replace production policy or assign broad method qualification from
one case.

## Admission and hygiene

Source/history were fetched from the public GitHub repository by exact
immutable SHA, with a two-commit ancestry and seven relevant blob identity
gates. Trial directories held only public synthetic assignment/receipt
fixtures. Both jobs ran on standard public GitHub-hosted Ubuntu runners,
under a five-minute limit, with read-only checkout credentials disabled,
no paid compute, secrets, package installation, production operation,
private DLE access, model inference, artifact upload or live dispatch.

The existing [public source-hygiene guard](https://github.com/SemperSupra/agent-dispatch/actions/runs/47617628145)
also passed. This experiment is retained in draft
[PR #1454](https://github.com/SemperSupra/agent-dispatch/pull/1454).
No merge, source repair or methodology-policy promotion was performed.

Next qualification rep: select a second independent historical defect,
preferably a different contract domain, and have a challenge oracle
authored from external rules or pre-fix requirements before viewing the
post-fix test implementation. Compare incremental defect detection with
matched authoring/review effort. Preserve defect-family independence.
