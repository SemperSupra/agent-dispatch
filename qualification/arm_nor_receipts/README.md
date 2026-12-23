# R36: generic NOR receipt and build reproducibility qualification

Two independent requested standard public x86_64 runner allocations. 
Purpose: test fixed kernel metadata and deterministic CPIO input metadata and ordering, and independently inspect per-round backing, exit and parent-observed launch/wait receipts. 
Build and reference oracle preserved; read-only no-NIC synthetic backing, no device firmware or physical access. 
One sample of each mode per slot, not a performance DOE. Parent poll samples do not prove simultaneous child lifetimes or exact guest execution times. Compare both image digests and toolchains; differing digests are HOLD for reproducibility, not a reason to discard valid same-slot functional evidence. 
Expected first artifact arm-nor-receipts-slot-{0,1}; provider SHA256 and complete original archive required before acceptance. 
Acceptance: both baseline positive and expected-negative reference witnesses, both modes and their positive/negative guest witnesses, full before/after hashes for each round expected and matching, zero exit, matched serial digests, valid timestamp ordering, and two toolchain/config/image provenance receipts. Byte reproducibility requires identical image digests at matched toolchains; otherwise HOLD and diagnose. 
No target, native equivalence, networking, program/erase or release. 
