# Pinned public upstream SELinux MDP source donors

These five files are verbatim source snapshots from
[`torvalds/linux` at commit `adc218676eef25575469234709c2d87185ca223a`](https://github.com/torvalds/linux/tree/adc218676eef25575469234709c2d87185ca223a)
(Linux v6.12), originally at `scripts/selinux/mdp/mdp.c` and
`security/selinux/include/{classmap.h,initial_sid_to_string.h,policycap_names.h,policycap.h}`.

Original SPDX identifiers, attribution and notices in each file are preserved.
The parent Linux project's applicable license and copyright notices continue to apply; these
snapshots are public-source fixture inputs, **not Meta firmware, private research or proprietary vendor blobs**.

The owning `../b04b2_selinux_policy_effect.py` validates the exact SHA-256 of each donor
against independently observed original provider bytes before compiling the synthetic policy.
No upstream donor file is changed by the fixture. The generator's *output policy* is explicitly
adapted to checkpolicy v3.5 by removing one unsupported capability and adding a synthetic
deny-labeled procfs target; these transformations are separate from upstream source.

Purpose: eliminate unrelated transient unauthenticated GitHub raw HTTP 429 resource gates on
public standard free-tier R0 runs. This does not establish a general vendor catalog/importer,
trusted production SELinux policy, Android configuration, or Horizon OS identity.
