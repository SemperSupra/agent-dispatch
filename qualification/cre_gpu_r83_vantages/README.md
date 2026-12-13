# R83 — firmware interface vantage qualification

## Scope and evidence grades

This workcell executes selected **original public driver host routines** and a
source-derived projection of their PMU queue-ABI selection against original
synthetic inputs. Neither controller firmware nor a guest kernel is executed.
The source audit compares only the pinned public Tegra QEMU donor. Report
hardware capacities, Falcon revision, actual firmware identity and runtime
compatibility as UNKNOWN until independently observed.

## Proposed CRE firmware vantage contracts

| Vantage | Sensor evidence | Bounded test actuator (isolated emulation only) | Protector / acceptance rule |
|---|---|---|---|
| FECS method | Method/response, selected mailbox, context generation, completion | Submit a source-defined benign context lifecycle test | Reject stale generation, unsupported method, fabricated completion or inconsistent memory effect |
| GPCCS | Readiness, cluster activity, halt and restore observation | Controlled pause/resume of a synthetic context | Bound admitted resources and require matched context identity |
| PMU Falcon | Capability reads, idle/halt, instruction/data memory readiness | Bounded synthetic state transition | Unknown ISA, unobserved readiness or nonadmitted memory ranges prevent execution |
| PMU protocol | Exact specimen identity, app-version binding, queue header, generation, completion | Synthetic initialization and bounded queue message | Validate version, lengths, bounds and generation before dispatch; no silent ABI substitution |
| BPMP | Clock/reset/power-state transitions and mailbox observations | Reversible synthetic domain-state transition | Preserve dependencies, avoid modifying physical device |
| Trusted monitor | Exception-level transitions and SMC request/return pairs | Existing authorized source-built diagnostic calls | Preserve original security policy and reject unsupported operations |
| Bootloader and NETB | Input and output identities, ordered handoff, region provenance | Replay an admitted, unchanged source-built image or synthetic container | Bounds, version, artifact integrity and explicit admission; never forge authentication |
| Peripheral controllers | Command lifecycle, DMA observations and interrupt completion | Bounded original test workload | Ordinary-RAM and ownership constraints, no uncontrolled DMA |

These are proposed contracts, not live CRE sensors or actuator permissions.
A controller-local log is not independent proof of a context update: correlate
driver request, controller observation and separate memory/IRQ readback.
Use occurrence/generation identifiers and observed order; do not infer
cross-clock timing or causation without independent intervention controls.

The prior donor has explicitly dummy context-size mailbox responses and a
duplicated stop/start condition. The audit identifies these as source gaps,
not proven physical behavior. Do not repair by blindly inventing success
or hardware capacities. Require an independently observed source-grounded
effect before promoting any completion.

## Qualification

Run the two independent public Ubuntu jobs from the dedicated pull-request
workflow. Evidence includes exact source fragments' SHA-256, source audit,
compiler results and machine-readable receipts. No guest firmware or
proprietary binaries, physical writes, paid executor, or runtime admission.
The PMU identity fields used in the test fixture are not authentication.
