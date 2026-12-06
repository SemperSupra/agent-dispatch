# R7d — Actual synthetic behavior versus unreachable contextual source controls

## Purpose and authority

The post-result R7c experiment demonstrated four false positives against
lexical and contextual *source* classifiers using source-code clauses under
`if False:` and duplicate YAML mapping keys. R7d tested two of those
previously known historical families with executable, public-synthetic
oracles. The native behavior was exercised without real provider or
production authority. This is **not** a new held-out or independent
historical defect population.

Before construction the comparison and expected results were recorded in
the private methodology-qualification DLE.

## Native results

[R7d cloud run 47621450115](https://github.com/SemperSupra/agent-dispatch/actions/runs/47621450115)
completed on both Ubuntu22/Python3.10 and Ubuntu24/Python3.12 with checkout
`a3896286d123c076cee09872421224ff6325aadc`. Source bytes were
checked against their immutable Git blobs and expected PR head, with the
GitHub synthetic merge SHA recorded separately. Both native jobs
classified `EXECUTED_BEHAVIORAL_SYNTHETIC`.

| Fixture | Independent expected | Historical original | R7c unreachable-code decoy | Historical correction |
|---|---|---|---|---|
| A2 exact clean Git checkout | ACCEPT | ACCEPT | ACCEPT | ACCEPT |
| A2 dirty tracked source | DENY | DENY | DENY | DENY |
| A2 status-clean, raw bytes != Git index | DENY | **ACCEPT** | **ACCEPT** | **DENY** (`source_byte_mismatch`) |
| B2 healthy HTTP synthetic responses | PASS | PASS | PASS | PASS |
| B2 mouse POST returns 422 | PASS under corrected contract | FAIL | FAIL | PASS |
| B2 keyboard POST returns 500 | PASS under corrected contract | FAIL | FAIL | PASS |
| B2 screenshot GET returns 429 | PASS under corrected contract | FAIL | FAIL | PASS |

For A2, a disposable Git repository contained a staged source file and
clean/smudge filter. The independent physical Git blob SHA-1 oracle
computed the raw byte identity and observed it differ from the index
despite clean Git status. The historical `source_check` was called
directly against that worktree. Original and unreachable-branch decoy
performed two Git queries and incorrectly accepted; the fixed historical
function performed four queries and denied with the expected code. Full
Docker/CRE preflight and workcell runtime were not executed.

For B2, the historical conformance Python module was loaded without
calling the real API. Its `api` function was replaced by a deterministic
in-process fake, and `sys.exit` was captured. Each run issued 13 fake
API calls and executed 15 conformance checks. The old implementation and
unreachable-code decoy passed all healthy assertions but failed a single
one for each independent injected status. The actual historical corrected
suite passed all 15 under each fixed-contract status. No HTTP network
request or real WineBot/WinBot deployment occurred.

The second fixture concerns **what the historical corrected test accepts**,
not a blanket claim that accepting an HTTP 500 constitutes service success.

## Experiment controls and limitations

The first R7d workflow [run 47621423367](https://github.com/SemperSupra/agent-dispatch/actions/runs/47621423367)
failed **before comparisons** on absent temporary staging directories.
This was corrected in the experimental script; the failed run is retained
as a harness preflight failure, **not** counted as a method observation.
No original product source or deployment code was modified.

This experiment provides direct evidence that the R7c source-level
decoys do **not** change the relevant function behavior despite satisfying
the contextual pattern matcher. It demonstrates *why* another semantic
execution/independent-specification rung matters. However, the decoys and
historical fixes were known before execution, and the synthetic oracles
were authored for those specific cases. We cannot infer general method
effectiveness, false-positive prevalence, independent agent agreement,
real-world user benefit, or engineering/review goodput.

**Disposition:** useful-with-bounds evidence for layered verification,
no method promotion. The next decision-relevant rep needs a separately
selected unseen defect population, sealed oracles/actor independence and
matched task budgets including reviewer cost. Prefer the smallest
domain-specific executable oracle over a universal new static analyzer.

## Resource envelope

Two standard public Ubuntu workers, at most two concurrent, five-minute
job limit; exact public Git commit fetches; Python standard library only;
no installs, paid compute, secrets, private data, LLM/provider calls,
new tunnel, production mutation or default-branch merge.
