# R7c — Contextual false positives from dead code and invalid YAML

This is a post-result **falsification** of the R7 source-context classifier,
not confirmatory methodology efficacy and not a naturally sampled defect
cohort. It was separately preregistered in the private method DLE before
constructing its four synthetic cases.

## Native results

[R7c cloud run 47621233348](https://github.com/SemperSupra/agent-dispatch/actions/runs/47621233348):
two standard public GitHub-hosted Ubuntu workers (Ubuntu 22.04/Python 3.10
and Ubuntu 24.04/Python 3.12) completed `EXECUTED_EXPLORATORY` with
checkout `2c3980e4d2621e2d3caeec4f79ce24fe2ec7addb`.
They checked the exact Git checkout against the trusted PR-head SHA, and
raw bytes of the experimental scripts/workflows against the index.
The event merge SHA was recorded separately, never asserted to be checkout.

| Synthetic known pre-fix decoy | Lexical false-positive | Contextual false-positive |
|---|---:|---:|
| A1 unused native timestamp parameter + unreachable validator calls | Yes | Yes |
| A2 unreachable Git index/raw-byte validation calls | Yes | Yes |
| B1 two duplicate deploy-job YAML `if` mappings | Yes | Yes |
| B2 unreachable HTTP conformance test widening | Yes | Yes |
| **Total** | **4/4** | **4/4** |

All eight untouched-original and fixed-positive checks remained calibrated:
both classifiers rejected the original historical source and accepted
the corrected historical source for all four known families, in both
native environments. The crafted pre-fix decoys did **not** implement
the underlying repair. For Python, the inserted changes were checked
reversible to the original source (other than the unused API parameter);
the guards and added assertions were under `if False:`. For YAML,
the same deploy job contains duplicate `if` mapping keys, which
invalidates a unique-key workflow mapping regardless of apparent
lexical conditional text.

The contextual R7 classifier performs a source AST/job-text search, not
reachability analysis or actual execution; R7c shows its specific
false-positive limit. Its improved R7b robustness against comments
does not make it an acceptance oracle.

## What this does—and does not—qualify

Source-level lexical scanning is adequate for low-cost discovery.
Contextual AST/job-scope checking is useful to reject comment decoys,
but still cannot establish active behavior or a valid YAML contract.
Neither should be a final oracle for consequential correctness without
a separate executable/specification witness.

**Evidence posture:** adversarial observation useful-with-bounds,
not a new independent defect population. The same four historical
families were already inspected by the authors. No blinded actors,
matched engineering/reviewer budgets, real provider/service calls,
production source edits or portfolio method promotion occurred.

Independent, bounded *behavioral* reps with public synthetic fixtures
are the next useful qualification rung. Avoid inventing a universal
static analyzer merely to beat synthetic counterexamples.
