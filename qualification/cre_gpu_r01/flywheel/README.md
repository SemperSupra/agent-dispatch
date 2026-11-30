# CRE GPU R01 — unknown-operation research-case intake

Source-owning [GPU R01 DLE #27](https://github.com/mark-e-deyoung/ghidra-tools/issues/27). This Go standard-library tool consumes a **real failed harness receipt and exact reproducer** from the original synthetic-IR translator and emits one deterministic, deduplicatable `unknown-case.json`. It is not a provider runner, new scheduler, generic VHE importer, source mirror, vendor instruction decoder, or automatic patch authorization.

Usage from public repo root:

```sh
GO111MODULE=off go test ./qualification/cre_gpu_r01/flywheel
GO111MODULE=off go run qualification/cre_gpu_r01/flywheel/main.go \
  --receipt out/unknown/receipt.json --reproducer out/unknown/synthetic-reproducer.json --out out/flywheel
```

The tool refuses changed reproducer bytes, forged execution/acceleration, unsupported producer/schema/identity, missing fail-closed terminal and policy denial misclassified as an unknown semantic. Source-specific actual guest GPU research, live CRE mediation, finding an independent oracle and authorizing implementations remain subsequent work; untrusted vendor/guest/host payloads must be retained privately and screened before public projection.