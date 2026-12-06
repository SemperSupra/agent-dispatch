# R7e protocol-only actor/oracle custody

This is **not** an actor launcher, research quality judge, DLE authorization
system or new scheduler. It is a bounded test of *packet shape, separate role
views, oracle commitments, cost and negative admission controls*.

The source is public synthetic only. A salt-bound SHA-256 oracle commitment
is frozen before the mock treatment sees an input. An oracle/selector view
does not include the candidate fix or scoring result. A treatment view does
not reveal the oracle answer. The assessor view receives the sealed
commitment but not the hidden answer until later authorized reconciliation.

Any self-reported actor identity, even with different names or claimed
provider verification, returns `NOT_EXECUTED_RESOURCE_GATE`, because
actual independent native provider evidence is unavailable. The positive
result of this experiment can only be `EXECUTED_PACKET_PROTOCOL_ONLY`.
Unknown reviewer/model costs are not asserted as zero.

Reuse the existing sealed-public-execution worker for future admitted
execution. Do not deploy this protocol as an MCP service or another
scheduler. The private methodology DLE remains authoritative.

The workflow runs 17 stdlib unittest methods and a synthetic smoke with
exact PR-head Git checkout/raw-byte verification on two standard free-tier
Ubuntu images. No secrets, paid compute, packages, models, real actors,
provider operation or private source is involved. Successful CI is not a
blinded or independent method-effect result.

## R7e R2 negative-control finding

Initial protocol tests validated a commitment as a separate unit but
left assessment without the mandatory commitment verification. The R2
candidate makes assessment fail closed on changed oracle contents,
changed salt/nonce, or requirement source identity drift, and rejects
malformed requirement types in role views. The initial native R1 protocol
run is retained as a narrower preliminary test, not retrospectively
presented as proof of the strengthened acceptance path.
