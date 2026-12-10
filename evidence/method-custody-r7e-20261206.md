# R7e — Role-packet custody and fail-closed independent-actor admission

## Scope and predeclared authority

The [method qualification workset](https://github.com/SemperSupra/agent-dispatch/pull/1462)
contains a **protocol-only** public-synthetic study. The private
methodology DLE preregistered the role projections, salt-bound SHA-256
oracle commitment, source pins, negative controls and admission ceiling
before execution.

The public existing `scripts/sealed_public_execution.py` already contains
bounded capsule validation, safe extraction, execution timeout, result
budgets and encrypted output packaging; R7e did **not** create a duplicate
runner, scheduler, broker, tunnel or MCP service.

The central question is whether an experiment can mechanically keep
oracle/truth data out of least-authority *role projections*, bind those
projections and the assessment to frozen bytes, and fail closed on
manufactured independence. The tests do **not** instantiate an
independent model, actor or evaluator. Public synthetic test data is
not secretly held from the owner of the source process, and same-process
roles do **not** provide a real security or blindness boundary.

## Three implementation iterations

| Candidate | Native stdlib Python tests | New measurement/control finding |
|---|---:|---|
| R1 `feb01b71202f36173e3077a5670b6441af243e08` | 13/13 on 3.10 and 3.12 | Initial role views/commitment tests passed; the assessment function had not actually checked the frozen commitment |
| R2 `9d7a2077983504943f20b9c16bbaf3078871e138` | 17/17 on both | Assessment now rejects changed oracle answer, salt/nonce and requirement identity; role packets could still be substituted with syntactically valid source SHA, budget or oracle-commitment values |
| R3 `33fa259f06443dcf96e0361a75a5ca770e1a9849` | 20/20 on both | Received role packet must be equal to the canonical projection from frozen trial authority; three additional tampering regressions cover source, budget and commitment substitution |

**R3 native cloud receipt:** [run 47627477216](https://github.com/SemperSupra/agent-dispatch/actions/runs/47627477216)
executed 20 test methods with zero skips on Ubuntu22/Python 3.10.12
and Ubuntu24/Python 3.12.3, both PASS. The synthetic runtime smoke
printed `EXECUTED_PACKET_PROTOCOL_ONLY` while the independent
actor status was **`NOT_EXECUTED_RESOURCE_GATE`**. Both native jobs
verified exact Git checkout `33fa259f06443dcf96e0361a75a5ca770e1a9849`
against the trusted PR-head input and compared raw worktree
bytes of the custody source, its tests and the workflow with the
Git HEAD objects.

Python 3.10 job receipt:
- `role_packet_sha256=35dc9b5f8f224a30553b8df81ccbee20d432e4b3298d8054fe506f466951ee5c`
- `source_sha256=a34f29a68b6e22a935b51a0745c5bb4ccdef4dbe6a75f90c7a74fbc25ea6115c`

Python 3.12 job independently computed the same packet/source SHA-256
identities; it is a reproducibility replay of *the same synthetic fixture*,
not an independent agent.

Earlier [R1 run 47627330972](https://github.com/SemperSupra/agent-dispatch/actions/runs/47627330972)
and [R2 run 47627420532](https://github.com/SemperSupra/agent-dispatch/actions/runs/47627420532)
passed their narrower suite versions; those historical PASS results are
**not** retroactive acceptance of missing R3 controls.

## Exact behavior established

- Bounded canonical JSON source and trial identity checks.
- Distinct selector, oracle author, treatment and assessor role projections.
- Oracle contents excluded from treatment packet; fix/diff/candidate outcome
  excluded from oracle-author view; source commitment included where needed.
- Duplicate or unknown object keys and nonfinite numbers rejected.
- Salt-bound SHA-256 oracle commitment; changing oracle truth, nonce or
  requirement after freezing fails assessment.
- Frozen role packets cannot be replaced with syntactically valid but
  different source SHA, budget or oracle commitment.
- Role identity reuse, over-budget or missing task-cost telemetry and
  malformed reviewer-cost reports fail closed.
- A fabricated self-reported `{"verified":true}` provider claim never
  upgrades `INDEPENDENCE_UNKNOWN`; the result is still
  `NOT_EXECUTED_RESOURCE_GATE`.

## What remains unqualified

The test runs all role functions inside one controlled Python process.
The exact oracle answer and salt exist in the full in-process custody
record, and public source/metadata might be accessible to any real
external actor. Consequently the protocol **does not enforce actual
blindness, separate model identity, independent evaluator ancestry, or
custody against an actor with source access**. No real actor task, live
provider, sealed model result, private DLE authentication, external
review or matched-cost method comparison was executed.

A separate Agent Dispatch workset, delegation and assignment must be
explicitly admitted before using the existing execution sidecar or
sealed-public-execution worker. A syntactically distinct actor name is
not that admission. Until then the correct status is
`NOT_EXECUTED_RESOURCE_GATE`.

## Decision and disposition

Keep R7e as an experimental custody test suite and a concrete baton for
a future independently admitted actor. The exact small protocol does
not earn packaging into the Tool Belt/MCP; it must demonstrate marginal
value over existing sealed-public-execution + DLE controls first. Do
not create or promote a general methodology policy from an offline
simulation.

Free-tier public GitHub-hosted Ubuntu runner only, at most two
concurrent five-minute jobs; read-only checkout and stdlib Python,
no external packages, secrets, paid compute, model inference, private
code, tunnel changes, local TrueNAS, or product mutation.
