# R4 — Post-result asset identity falsification

R4 follows the R3 runner-template contract experiment. All 18 original
probes and both original 11-method test runs remain present. Four new negative
probes change runner agent asset filename/architecture/platform or OCI SHA
syntax while leaving the catalog otherwise valid. The existing original,
R3-derived, and explicitly new R4-derived candidates are evaluated together.

The new negative set was selected **after seeing** R3 outcomes; this is
adversarial regression exploration, not blind independent confirmation.
The candidate deliberately insists on exact runner artifact filenames and a
64-character lowercase hexadecimal OCI digest. This establishes only a
string-level identity contract, not actual downloaded content authenticity.

All source derivations occur in temporary directories, with source/corpus
Git object gates. The public workflow runs at most two free-tier standard
Ubuntu jobs, with no secrets, external packages, external provider calls,
cache or artifacts. No source/catalog/current policy is changed or promoted.

Replay: `python3 experiments/method_trials_r4/run_r4.py`
