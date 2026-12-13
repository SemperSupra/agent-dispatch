# Method transfer R3: runner-template contract

This is a second-component rep, distinct from R1/R2 artifact-packet validation.
The frozen subject is `scripts/runner_runtime_template_contract.py`, its
original tests and the public catalog on `main` at commit
`4ca40e735b522212fa3a5fda4df2ded66683719f`. Git blob identities are
checked before trial execution.

Question: do additional, policy-derived negative probes reveal fail-closed
or lineage enforcement gaps that the existing test methods leave unobserved?
Compare unchanged source and an explicitly derived, temporary guard candidate
against the same original tests and 18 static synthetic probes. The candidate
adds only object-type checks, name/reference architecture consistency,
compatible-base host/architecture checks and nonblank acceptance rung text.
Actual production source, original tests and catalog remain unchanged.

Control: the intact catalog must be accepted by both implementations; both
must pass the complete existing unittest file with at least ten executed tests.
For other probes, an expected rejection is satisfied only by ContractError.
An unhandled exception is recorded as ERROR, never as a successful denial.

The study is exploratory and not blinded: the source influenced the probe and
candidate design, and the same author constructed both. The probes are
policy-derived contract violations, not a held-out historical fault population.
No source-independent authority is claimed for catalog name tokens; the
cross-architecture rule must be reviewed before a project patch is adopted.

Use two bounded public GitHub-hosted Ubuntu runners, at most two at once;
no installations, credentials, network calls, artifacts, paid providers, or
production mutation. One execution per image; differences are environmental
replays, not independent samples. Full receipt prints in native logs.

Replay locally: `python3 experiments/method_trials_r3/run.py`.

Method-qualification authority and evidence handoff remain in the private
governance workset. Public predecessor: agent-dispatch PR #1452. No policy
promotion or automatic merge.
