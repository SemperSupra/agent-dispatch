# Packet-validator method trials — 6 December 2026

The campaign added useful test coverage, found an actual Python 3.10 robustness
defect, and qualified a narrow repair on two native cloud environments. The
results support supplementary boundary testing and calibrated measurement for
this component. They do not establish population-wide method superiority.

## Executed cloud evidence

| Batch | Native environment | Trial jobs | Result |
|---|---|---:|---|
| Initial preflight | Ubuntu 22.04 and 24.04 | 6 | Source identity gate stopped all jobs before comparisons; local staging had added a final newline |
| Corrected R1 | Ubuntu 24.04 / Python 3.12.3 | 3 | Controls pass; baseline detects 9/12 faults, frozen generated suite 11/12; union detects all 12 |
| Corrected R1 | Ubuntu 22.04 / Python 3.10.12 | 3 | Original component raises RecursionError on bounded nested JSON; comparative fault scores are inadmissible |
| R2 learned correction | Both environments, seed 404 | 2 | Repaired reference passes original 11 methods and all 302 generated cases; revised suite detects 12/12 faults |

Native runs:

- [Failed source preflight](https://github.com/SemperSupra/agent-dispatch/actions/runs/47608683221), candidate `7caf97c8bcce90777b8efac92f43c83ed7f23eff`.
- [Corrected R1](https://github.com/SemperSupra/agent-dispatch/actions/runs/47608866784), candidate `3f37cef068be48f1ea5bdf1cc362465a03a98e37`.
- [R2](https://github.com/SemperSupra/agent-dispatch/actions/runs/47609299550), candidate `7201b9d7e612e58e70905576c8e82c8f81b802f8`.

There were eight evidence-producing trial executions after the six stopped
starts. Of those eight, five have admissible comparative scores and three
expose the original-component defect. Separate review checked all native logs,
checkout identities, frozen input hashes, and complete receipt hashes.

The jobs used standard public GitHub-hosted Ubuntu runners, at most two at once,
with five-minute timeouts. They installed no packages and used no secrets,
provider calls, paid runner types, cache or uploaded-artifact storage.

## Findings and resulting changes

**Supplementary tests added three distinct detections.** Existing examples made
34 top-level API calls on the reference. The 300-call generated suite added
checks for a manifest accepted one byte beyond its maximum, an artifact
identifier accepted below its minimum length, and a valid maximum-sized payload
being rejected. These are measurements on one hand-selected set of 12 faults.

**One violated condition can mask another.** R1's generated length-tamper tests
also changed the content digest. Removing length validation still left those
inputs denied by the digest check. R2 adds two cases that change only declared
length while preserving valid payload bytes and their digest. Both added cases
detect the exposed fault. R1 remains frozen; R2 is learned regression coverage,
not an additional held-out efficacy measurement.

**Environment variation found a real component defect.** A 2,011-byte input
containing 1,005 nested arrays raises an unhandled RecursionError on the observed
Python 3.10.12 interpreter. Python 3.12.3 denies that input normally. R2 adds
RecursionError only to the existing JSON-decoding exception tuple. In the same
Ubuntu 22.04 job, the original still raises the error and the repaired reference
returns `Denied("MANIFEST_JSON_INVALID")`. Ubuntu 24.04 retains normal denial.
The successful R2 receipt preserves the original failing observation.

**Measurement controls prevent misleading success.** Executed empty and skipped
baseline controls would have returned unittest success; the harness rejects
them. It also rejects an inconsistent property ledger and confirms that an
unchanged-module pair supplies no differential failure. Comparative scores are
withheld when reference or measurement controls fail. Corrected R1's Ubuntu
22.04 receipts predate that withholding rule: their raw 12/12 totals must not be
used, because an original failure affected all variants.

**Reduction preserves a specific failure.** In all eight completed trials,
delta debugging reduces 16 added duplicate-field occurrences to one using
11 oracle calls. The original validator denies with DUPLICATE_FIELD while the
injected mutant accepts a verified packet. Fresh replay and individual deletion
checks establish one-minimality over optional duplicate occurrences. Eight
required fields remain fixed; no global byte-minimality claim is made.

## Small reviewable repair

[packet-validator-hardening.patch](packet-validator-hardening.patch) contains
the one-line source repair and five compact regression methods covering the
three useful boundary groups, isolated length binding, and deep JSON.
It applies cleanly to the pinned source/test blobs. The resulting 16-test suite
passed locally on Python 3.12.16; the exact same repaired source passed the
original 11 methods and 302 generated cases in both native cloud environments.
The compact 16-method suite itself has not been run on Python 3.10.

The derived source SHA-256 is
`a46647bbfc4a5fcb7970f69bf2b30221e42f3ddcdcb3117d02f7f9d0fa144c99`.
The patch SHA-256 is
`f7255dc5682771b3466c9ff8a0c006c57e8d4ab01aa4ab76f4786713f8b1b06a`.
Production source, original tests and main remain unchanged; the patch is a
reviewable candidate within [draft PR 1452](https://github.com/SemperSupra/agent-dispatch/pull/1452).

## Interpretation and replay

[Machine-readable evidence](packet-method-trials-20261206.json) retains material
receipt excerpts, native run/job locators, full-receipt digests, input hashes,
per-fault outcomes, original/repaired diagnostics and reduction witnesses.
Complete receipts remain in the native logs. Full property ledgers can be
reconstructed from frozen code and seeds using the
[experiment instructions](../experiments/method_trials_r1/README.md).

Fault selection was informed by the existing examples, while the additional
test author froze the new suite before seeing those faults. Separate actors
reviewed the evidence, but share model/source ancestry. Unequal case counts,
one curated fault set, and two observed environments constrain the conclusions.
Seeds and repeated executions are not independent defect populations.

The immediate maintenance value is the small source/test patch. A later
method-efficacy replication should use another naturally selected component
with faults or historical regressions chosen before exposing the new tests.
