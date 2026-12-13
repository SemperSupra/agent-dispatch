# Packet-validator method trials

This bounded experiment measures the incremental fault detection provided by
generated and metamorphic tests for the existing public artifact-packet
validator. It also checks the measurement pipeline and reduces a reproducible
injected fault. It makes no claim about provider access, model inference, or
general superiority of a development methodology.

## Subject and comparison

The immutable starting component is
[`scripts/provider_packet_contract.py`](../../scripts/provider_packet_contract.py)
at public source commit `4ca40e735b522212fa3a5fda4df2ded66683719f`.
Its SHA-256 is `4050a615c9d2bb7e7e6e64883007f755034efb87d86a5e5000d7865dd2e941de`.
The baseline is the unchanged `tests/test_provider_packet_contract.py`: eleven
test methods, including subtests, rather than eleven distinct input cases.
Production files are not changed by this experiment.

| Lane | Question | Observable result |
|---|---|---|
| Measurement calibration | Can an empty/skipped suite or inconsistent result ledger be mistaken for success? | Those three defective controls are rejected; original and equivalent implementations pass |
| Generated tests and mutation testing | Which frozen faults does each suite detect? | Per-fault outcomes, extra detections, missed faults, invocation counts and elapsed time |
| Delta debugging | Can a known differential be reduced while preserving its exact failure? | Full and reduced witnesses, oracle cost, repeated failure, single-deletion checks |

The generated suite contains exactly 300 top-level parse/verify invocations per
seed: 78 expected accepts and 222 expected denials. It checks legal boundaries,
illegal types and lengths, duplicate fields, provenance bindings, content
digests and meaning-preserving changes to JSON representation. Unexpected
exceptions are reported as errors, not automatically treated as correct denials.

The fault author saw the existing source and baseline tests. Twelve single-site
fault definitions and one explicitly equivalent control were frozen before
the additional-test author saw the faults. The additional-test author inspected
the source but did not inspect the fault set before freezing. This reduces
answer tuning; the authors still share model and source ancestry. It is not
failure-domain-diverse independent corroboration. The reducer was authored
separately against the published interface and a declared duplicate-field fault.

Frozen input hashes:

- `mutants.json`: `bb0aa26db06177388da4759fea2c8a73709afdf031b63602ab42ad8bcf258b00`
- `properties.py`: `07ff040cd5f2b6ce7f41a6270efa09458c91dd40898922f99ec6d79d7136baf2`
- `reduction.py`: `d951b30e3d811f30fbe0243f7f38e3b1e9f2845a454810d49fa24ac184b8ac01`

## Execution and interpretation

Run from the repository root with Python's standard library:

```sh
python3 experiments/method_trials_r1/run.py --seed 101
```

Each source mutation is applied independently in a temporary directory. The
original test file runs unchanged in a fresh subprocess for every variant. The
generated suite also runs in a fresh subprocess. Each subprocess has a 30-second
limit; the overall cloud job has a five-minute limit. A compile failure, worker
failure, incomplete baseline, or invalid ledger is a measurement failure and is
excluded from a successful trial. Mutants are deliberately faulty subjects;
their test failures are recorded detections.

`EXECUTED_PASSED` means the trial ran and its calibration/control/reduction
checks passed. It does **not** assert an improvement: zero additional detected
faults would still be a valid negative result. One equivalent control cannot
establish a population false-positive rate. Surviving faults remain visible;
there is no arbitrary mutation-score threshold used to claim qualification.

The two suites have unequal input counts. The useful comparison is additional
coverage and its measured execution cost. Authoring time is not measured, and
small elapsed-time differences on shared runners are not efficiency evidence.
The 12 hand-selected faults form one fault population on one component. Seeds,
repeat executions and runner environments are not additional independent fault
samples. No confidence interval or global efficacy estimate is claimed.

The reduction domain fixes eight required base fields and removes only the 16
added duplicate-field occurrences. Failure means the original implementation
denies with `DUPLICATE_FIELD` while the injected mutant returns a verified
receipt. A valid baseline must be accepted by both. The result is one-minimal
over optional occurrences; it is not globally minimal JSON or a naturally
discovered production defect. The receipt includes exact full and reduced JSON,
hashes, control observations, per-deletion evidence and total oracle calls.

## Cloud bounds and receipts

The initial path-scoped workflow ran three fixed seeds on two standard Ubuntu
runner images: six replay executions, not six independent studies. The R2
follow-up runs one new seed on each image. At most two jobs run at once.
It uses no secrets, external provider calls, package
installation, cache, artifact uploads, paid runners, schedule or automatic retry.
[GitHub documents standard hosted runner use in public repositories as free](https://docs.github.com/en/actions/concepts/billing-and-usage).

The complete JSON receipt is printed as `METHOD_TRIAL_RECEIPT` in each job log,
with a SHA-256 for its pretty-printed file representation. Receipts include
candidate checkout identity, every input file hash, interpreter/platform and
run identifiers. Property observations retain aggregate counts, bounded failed
examples and a canonical ledger hash; their full ledger is reconstructed by
rerunning the frozen suite with the recorded seed. Native workflow/job metadata must be checked separately before
treating self-reported run identifiers as execution provenance. Material results
can then be retained in the review thread or a small result file, without
depending on expiring artifact storage.

## R2: learned corrections with preserved R1 evidence

The first cloud attempt stopped at its source identity gate: a staging copy had
one extra final newline. The exact GitHub blob bytes were recovered and checked
against their Git blob IDs. The source SHA-256 above is the corrected pin;
the original test SHA-256 is
`b84790c944503c3b64342d1b73cf695ce8fba8b530aea605a53c6e8ad68e885b`.
That stopped batch produced no comparative observations.

The corrected R1 cloud run exposed an original-component robustness defect on
Python 3.10.12: the frozen 2011-byte nested-array case raised `RecursionError`.
Python 3.12.3 denied it normally. The Python 3.10 fault-detection totals are
inadmissible because the unmodified control failed. New receipts explicitly
withhold comparative scores whenever reference or measurement controls fail.

R2 keeps `properties.py`, `mutants.json`, and `reduction.py` frozen. The separate
`properties_r2.py` retains the 300 R1 cases and adds two length-only probes:
declared size changes while the payload and its valid digest remain constant.
Its SHA-256 is `7c09d305aae6d0f959dc4a41edf3bfedb70f9b28078bd8f5c3a182e6be65555e`.
This is a post-result exploratory repair, not held-out efficacy evidence.

The optional `json-depth-guard` reference is derived in a temporary directory by
adding `RecursionError` to the existing JSON-decoding exception tuple. It changes
no production file. The receipt includes the exact before/after expression and
the derived source hash. The full baseline, generated tests, mutations,
equivalent control, and reducer run against that explicitly identified reference.
In each runner, the same nested-array input is also observed against the
unmodified component, retaining its original ERROR as a defect observation.
Successful repaired-reference checks do not relabel that original ERROR as PASS.

```sh
python3 experiments/method_trials_r1/run.py --seed 404 --suite r2 --source-variant json-depth-guard
```

Method references: [mutation-testing concepts](https://pitest.org/quickstart/basic_concepts/)
and [delta debugging](https://www.debuggingbook.org/html/DeltaDebugger.html).
