# R6: historical source-byte integrity replay

A real historical correction to the public CRE recovery workcell operator
is used as a different contract domain from the earlier methods reps.
The original public commit `0cceff6062825e7b3ca6781eaaf5dafc3294d690`
and its corrective child `2dae1f3c8178b9a7725170b6b590af97d61d0e0e`
are fetched by exact SHA. Parent and source Git blob identities are checked
before comparing them.

The independent oracle is the raw **Git SHA-1 blob identity**, computed from
the physically present file bytes with Python's standard library. The
staged index object must match the raw bytes of each tracked regular file,
with clean status and stage-0 index, before source is admitted.

Four predeclared synthetic cases: ordinary clean checkout, dirty tracked
file, Git clean/smudge-filtered file with status clean but raw identity
mismatch, and untracked file in the protected source scope. The historical
`source_check` operation alone is exercised against both immutable sources.
No fixture/native recovery pipeline, Docker workload or other production
component is invoked.

Costs: executed checks, git query counts, elapsed wall time and exact native
source/run identities. Not a blind efficacy trial or a defect population.
Only two standard public free-tier Ubuntu runners (at most two concurrently),
five-minute bound, read-only checkout, no secrets, paid resources, package
installation, provider calls, remote network beyond the exact public commit
fetch, or artifact uploads.

Replay with `python3 experiments/method_trials_r6/run.py`.
