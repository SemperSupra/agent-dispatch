# R34 reference performance DOE

Question: For a fixed two-guest isolated synthetic read-only NOR workload, what
is the relative wall-time cost of concurrent execution compared with serial
execution on standard public x86_64 GHA allocations? This is not a native-to-VM
virtualization tax estimate and is not a vendor hardware benchmark.

- Four independent requested runner allocations (actual physical separation
  unknown), each builds the byte-identical R33 qualified reference fixture.
- Pair serial and parallel rounds in six blocks per allocation. Each round
  runs the same positive and expected-negative generic guests. Three AB and
  three BA blocks, shuffled by a predeclared deterministic slot seed. One
  excluded warmup per mode. Total 24 measured paired blocks, 48 measured
  rounds, 96 measured guest executions. Each runner has 4 additional warmup
  guest executions; reference qualification before DOE is separate.
- Primary metric: log(parallel batch wall time/serial batch wall time), timed
  only around launch-to-completion (not build, host hashing or log checks).
  Child CPU and runner resource census are secondary descriptive outcomes.
- Accept timings only if both guest outcomes and expected backing hashes pass
  each round. Preserve partial results but do not impute or silently exclude.
- Analysis unit is runner slot: mean of six paired log ratios per slot;
  exponentiated equal-weight mean and t interval (df=3) across four slots.
  Small cluster count and potential shared infrastructure limit external
  inference. No comparison to native physical ARM, no total virtualization tax.
- No networking, physical device, firmware, program/erase or target access.
