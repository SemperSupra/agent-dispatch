# Jetson owner-device read-only admission (local execution ONLY)

This is a thin source-adjacent operating contract, not a new fleet manager,
flash tool, credentials workflow, or assertion that a device is accessible.

## Supported audiences

- **Human:** inspect `readonly_hil.py --help`, run it on the physically
  accessible *owned* device only after verifying source provenance and the
  local output directory is private; inspect the resulting local JSON.
- **Deterministic automation:** invoke with explicit `--output` to a
  non-existing private file, read `cre.jfl.owner-device-readonly-inventory/1`,
  check `pass`, `mode`, `soc_candidate`, and every unqualified flag.
  Exit code 2 is a refusal, never a physical acceptance.
- **Reasoning agents:** reconcile the owning Jetson DLE and current source
  before using the collector; ensure authorization and physical host reachability.
  Preserve private evidence locally. Return only sanitized status and artifact
  identities to the private DLE; do not copy host identifiers or binaries to
  public CI or conversations.

## Actual local read-only command

```sh
umask 077
mkdir -p "$HOME/.local/share/jfl-private"
python3 qualification/cre_jfl_r12/readonly_hil.py \
  --output "$HOME/.local/share/jfl-private/nano-readonly-inventory.json"
```

The path is a local example, **not** a prescribed remote device or shared
storage location. The file must not exist; the collector refuses overwrite.
It reads device-tree model/compatible, kernel release, public OS label and
non-sensitive filesystem/block-device **names**. It does not read serial
numbers, MAC addresses, private firmware, security keys or fuse contents;
does not invoke privileged commands, network calls, flash/reboot or device
configuration changes. Output created as mode 0600. The positive
`REAL_ROOT_READONLY_OBSERVATION` indicates observed *filesystem/device-tree
facts*, not independent proof of board ownership or trust-chain loadability.

**Never treat this result alone as real-HIL acceptance.** A qualified local
actor must independently confirm board and carrier revision, stock backup,
supported recovery transport, boot trust/secure-boot configuration,
storage medium and a reversible boot plan before any consequential write.
Those are separate gates owned by the Jetson DLE. Current virtual QEMU
results never satisfy them.

## Free public cloud qualification

The public workflow tests only a **synthetic temporary directory**, with
positive exact parser checks and negative absence/false hardware/overwrite
controls. It cannot connect to the owner's network or Jetson. The native
public runner returns `SYNTHETIC_FIXTURE_ONLY`; no private output may be
uploaded as an artifact.

This is a starting local HIL admission tool, not a complete hardware
attestation system, serial-console capture, signed-boot validator, backup
program, firmware programmer or rollback mechanism.
