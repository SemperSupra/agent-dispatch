# Method receipt gate — deterministic, non-authoritative

This stdlib-only Go CLI validates **experiment-receipt mechanics**: exact
observed checkout, actual supplied source bytes, executed and unskipped
reference controls, typed case results, no-fault calibration, non-empty
and unique cases, explicit oracle-call counts, and non-inflated evidence
lineage.

It is deliberately **not** a policy engine, a research-quality grader, a
provider-attestation system, a DLE authorizer, a model judge or an MCP
service. `ADMISSIBLE_FOR_REVIEW` means the receipt can be considered by
an independent reviewer; it **does not** mean the method is qualified or
that experiments were independently verified. `independence_verified`
is always false because the JSON is self-reported.

The authoritative native observer must supply `-checkout` and the real
`-source` file. Calling this with self-reported values establishes no
independent provenance. Review time uses nullable milliseconds to
distinguish *not measured* from zero. The schema is a small prototype
for repeated method-qualification omissions, not required for all ODPAV
reps.

`go test ./...` under this directory verifies positive and adversarial
controls. No external modules, network activity, secrets, or live
side effects. No product-level adoption until independent review.
