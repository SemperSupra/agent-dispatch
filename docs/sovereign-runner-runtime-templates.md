# Public runner runtime-template compatibility contract

The public catalog in `config/runner-runtime-templates.json` contains **only
fictional, non-admitted examples** and GitHub-hosted runner compatibility
references. Actual sovereign host inventories, capability/role relationships,
authorization, and deployment evidence belong to an independently governed,
nonpublic development authority. The public source is not an authoritative
description of a real machine or site.

## Intended consumers

Humans can use the examples to understand the qualification ladder.
Automation can call the existing `runner_runtime_template_contract.py`,
`runner_runtime_template_probe.py`, and `runner_runtime_template_plan.py`
interfaces. Agents can discover the same contracts from these scripts,
their `--help` interfaces, and the repository's existing tests. The default
catalog provides **no owner-approved execution target**.

## Compatibility classes

- **GHA_EQUIVALENT**: the exact OS, architecture, toolchain, and representative
  workload behavior have been independently established.
- **GHA_COMPATIBLE_DELTA**: a materially similar runtime with explicitly
  recorded and independently verified compatibility differences.
- **SOVEREIGN_ENHANCED**: a separately qualified extension of one compatible
  base, never a claim of inherited support from a stronger sibling.

The ten public GHA reference classes remain frozen in the v1 JSON catalog:
Ubuntu 24.04 and 26.04 x64/ARM64, ubuntu-slim x64, macOS 26 ARM64/Intel,
Xcode 27 ARM64, Windows 2025 x64, and Windows 11 ARM64.

The `synthetic-*` candidate IDs are invented for documentation and unit tests.
All examples are in `DISCOVERY`. Synthetic labels, sample capability predicates,
passive platform matches, benchmark numbers, or the `QUALIFIED` status string
are **not** placement admission. No real host class or hardware-to-role map is
published here.

## Qualification ladder

1. **T0** freeze the public reference and separately governed source.
2. **T1** build/materialize an explicitly scoped candidate.
3. **T2** collect a compatible passive census (observation only).
4. **T3** reproduce each required primitive oracle.
5. **T4** reproduce representative workloads under the intended environment.
6. **T5** demonstrate start/restart/retire/rebuild and zero-residue reconciliation.
7. **T6** execute a real authorized, ephemeral runner workload.
8. **T7** independently verify every enhanced capability.
9. **T8** admit only the exact independently accepted candidate and its evidence.

The public probe always returns `placement_admitted: false`, and the public
plan always returns `t8_placement_admission: false`. These are intentional
non-effects. Actual admission and resource placement require a separate
authorized owner decision, protected evidence, and a current target binding.

## Public-safe validation

```bash
python3 scripts/runner_runtime_template_contract.py
python3 -m unittest -v tests/test_runner_runtime_template_contract.py tests/test_runner_runtime_template_probe.py tests/test_runner_runtime_template_plan.py
```

Public CI validates schema shape and synthetic nonadmission controls; a green
CI run does not qualify any actual machine, image, VM, processor, network,
credential, GARM provider, or production workload.

## Publication boundary

Do not publish real machine aliases, role mappings, hardware inventory,
network endpoints, credential paths, private repository identifiers or
candidate-to-host relations in these examples, test fixtures, CI logs, PR
descriptions, branch names, or artifacts. Sanitizing the current public
default-branch source **does not purge Git history, existing issue metadata,
old workflow logs, forks, caches, or expired artifact copies**. Those need
separate custody, containment and verification.
