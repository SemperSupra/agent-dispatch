# R3/R4 method-transfer result — 2026-12-06

## Intent and authority

This is a bounded **second-component transfer** following artifact-packet
method trial PR #1452. The public runner-runtime template validator
(`scripts/runner_runtime_template_contract.py`), its 11-method test suite,
and `config/runner-runtime-templates.json` were frozen at the original main
commit `4ca40e735b522212fa3a5fda4df2ded66683719f`. All three Git blob
identities are checked prior to comparison. Derived candidate implementations
are generated and executed only in temporary test directories. Nothing
changes the production validator, catalog, original tests, or default branch.

This experiment challenges the claim that running the current test suite
suffices to establish fail-closed catalog semantics. Additional negative
probes explicitly require typed `ContractError`; unhandled exceptions do
**not** count as successful denials.

The probes and derived guards are both source-informed. Therefore this is
an exploratory transfer and adversarial improvement rep, **not blinded or
failure-domain-diverse confirmation**, and the observed failure count is
not an estimate of defect prevalence.

## Exact native evidence

| Experiment | Python/environment | Original tests | Probe conformity |
|---|---|---:|---|
| R3 | Ubuntu22 / Python 3.10.12 | 11/11 existing methods pass for both subjects | Original 9/18; derived 18/18 |
| R3 | Ubuntu24 / Python 3.12.3 | 11/11 existing methods pass for both subjects | Original 9/18; derived 18/18 |
| R4 | Ubuntu22 / Python 3.10.12 | 11/11 methods pass for all three subjects | Original 10/23; R3 guard 19/23; R4 guard 23/23 |
| R4 | Ubuntu24 / Python 3.12.3 | 11/11 methods pass for all three subjects | Original 10/23; R3 guard 19/23; R4 guard 23/23 |

- [R3 final-code cloud run 47615592699](https://github.com/SemperSupra/agent-dispatch/actions/runs/47615592699)
- [R4 final-code cloud run 47615592620](https://github.com/SemperSupra/agent-dispatch/actions/runs/47615592620)
- [R3 source/probes](../experiments/method_trials_r3/run.py)
- [R4 learned counterexamples](../experiments/method_trials_r4/run_r4.py)

R3's nine additional nonconformities are:
- four malformed catalog shapes that produce an uncaught `AttributeError`
  or similar error, not the declared `ContractError` denial;
- one cross-host compatible-base inheritance case;
- two cross-architecture reference/base inheritance cases;
- two missing/invalid acceptance-rung description cases.

R4 adds four post-result counterexamples that pass R3's guard but violate
asset-identity or OCI digest-syntax expectations:
- swap Linux x64 and Linux ARM64 runner artifact filenames;
- substitute a Linux runner artifact filename for a Windows runner;
- insert an arbitrary filename containing the pinned version substring;
- use a `sha256:`-prefixed 64-character non-hexadecimal OCI digest.

The R4 guard requires the current six-platform canonical filename pattern
and a lowercase hex OCI digest. This is **string-shape validation only**:
no downloaded runner artifact, signed release, registry manifest or hash of
actual content was accessed. It is not proof of artifact authenticity.

The R3 candidate derives source SHA-256
`938abb144eea56936104c39d735003d1d053d03c630518e4c4d6f7059a961895`.
This and the R4 candidate are reproducible by the respective scripts,
without source mutation in the repository.

## Harness and public-source controls

The first R3 attempted run [47615409316](https://github.com/SemperSupra/agent-dispatch/actions/runs/47615409316)
stopped at a Python receipt-construction syntax error. Its results are
**harness failure; no method observation**. The first R4 run
[47615578452](https://github.com/SemperSupra/agent-dispatch/actions/runs/47615578452)
stopped on a missing sibling-script import; again no measured comparison.
Both were corrected on the experimental branch before the successful runs.

The public-source hygiene guard correctly rejected an early PR metadata
reference that was not suitable for a public repository. The public PR body
and README were sanitized, and the hygiene guard subsequently passed.
The private governance workset retains detailed internal coordination.
Keep additional private repo identities out of this public branch.

Standard public GitHub-hosted runners were used, at most two parallel,
five-minute job timeout, read-only token, no new packages, provider or
model API calls, real hardware, external credentials, paid minutes, cache or
artifact uploads. The logs and source-identity records are the evidence.
Repeated jobs on the same fixtures are replay checks, not independent samples.

## Method qualification findings and disposition

1. **Keep typed denial separate from exceptions.** A unit test passing on
   canonical catalog data cannot establish fail-close behavior on bad shapes.
2. **Challenge real constraint compositions.** Cross-host/arch inheritance and
   artifact identity depend on how fields relate, not merely field presence.
3. **Adversarial challenges can falsify a candidate's coverage claims.** R3
   passed its 18 probes and missed all four later asset-identity negatives.
   R4 is deliberately post-result and cannot retroactively qualify R3.
4. **Do not promote names into universal authority.** R3/R4 infer architecture
   from current profile-name tokens and assume an exact versioned asset
   naming convention. These require explicit schema approval before adoption.
5. **Prefer a narrow project repair and independent cross-component replication**
   over mandatory large generated suites or portfolio-wide governance rules.

Posture: **useful-with-bounds** for this local method-transfer exercise,
**experimental** for the hardened validator itself. No platform, runner,
artifact-authenticity, performance, or policy-qualification claim is made.
No merge/promotion is authorized by a test PASS.

Next independent rep: choose a naturally occurring defect or different
component before authoring treatment probes; use an independently sourced
expected-behavior oracle, and measure authoring/review cost alongside
incremental detection. For project implementation, convert the derived
guards into a small reviewable source/test PR only after catalog identity
semantics are accepted.
