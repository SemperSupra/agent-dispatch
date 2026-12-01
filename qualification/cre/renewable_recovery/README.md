# Renewable sealed public recovery

This is a fixed, source-known synthetic MIPS recovery experiment. It exercises native Linux AMD64 descriptor sealing, independent compilation, and bounded Docker/QEMU recovery with positive, refusal, preservation, and retirement checks. It is not a general-purpose sandbox or a private CRE runtime qualification.

## Execution

Use the repository's existing path-scoped `CRE renewable sealed recovery` GitHub Actions workflow on a same-repository pull request. The workflow uses a standard Ubuntu AMD64 hosted runner, publicly available cross-binutils, a pinned public image, and the original MIT fixture source. It builds a new source-derived bundle; it does not depend on a historical expiring artifact.

The workflow retains four JSON receipts and two logs, not the original fixture archive. The audit receipt contains the exact checkout, run ID and attempt, source manifest, bundle identity and reported runtime control count. Native execution and source-byte verification occur in the workflow, not in the offline consumer.

## Fixed workcell operator (human, automation and agent)

The path-scoped workflow now invokes the same code-adjacent operator used by
an admitted local workcell. On a disposable Linux AMD64 host with a local
default Docker daemon, Python 3, Go and cross-binutils already available:

```sh
python3 qualification/cre/renewable_recovery/operate.py describe
python3 qualification/cre/renewable_recovery/operate.py --help
# Supply the independently selected exact checkout and caller-assigned run
# identity, and a fresh absolute output directory outside the checkout.
python3 qualification/cre/renewable_recovery/operate.py preflight \
  --admitted-disposable --checkout "$CHECKOUT" --run-id "$RUN_ID" \
  --run-attempt "$ATTEMPT" --output "$OUTPUT"
python3 qualification/cre/renewable_recovery/operate.py run \
  --admitted-disposable --checkout "$CHECKOUT" --run-id "$RUN_ID" \
  --run-attempt "$ATTEMPT" --output "$OUTPUT"
python3 qualification/cre/renewable_recovery/operate.py status --output "$OUTPUT"
```

The acknowledgement flag is not an authorization grant. Preflight is read-only;
run refuses dirty/mismatched source, nonlocal Docker configuration, and any
existing output directory. It installs nothing. Run orchestrates the original
source build, vet, real sealed-descriptor/Docker/QEMU recovery, independent
audit and evidence critic. It retains a separate atomic lifecycle projection,
logs, and the original evidence contract (six-member ZIP). Existing historical
archive manifests remain accepted by the offline verifier.

Exit 0 means the selected command succeeded, 1 means a run failed, 2 means
admission refusal, unavailable status or invalid CLI. Stored status is not a
live process or provider observation. On failure retain the directory; do not
blindly retry or infer cleanup. No general STOP/resume, arbitrary workload,
remote Docker, host provisioning, or private CRE support is exposed. Only
disposable, independently admitted venues may execute the fixed experiment.
The pinned base may remain cached; scoped owned container/image retirement
does not mean all host resources are absent.

## Offline evidence consumer

Python 3 standard library only. Obtain the evidence ZIP and its SHA-256, run ID, attempt and exact qualification checkout from an independently trusted execution/custody record. A digest calculated from an untrusted ZIP by itself is not a trusted identity pin.

```sh
python3 qualification/cre/renewable_recovery/verify_evidence.py describe
python3 qualification/cre/renewable_recovery/verify_evidence.py --help
python3 qualification/cre/renewable_recovery/verify_evidence.py verify \
  --archive evidence.zip \
  --sha256 "$EXPECTED_ARCHIVE_SHA256" \
  --run-id "$EXPECTED_RUN_ID" \
  --run-attempt "$EXPECTED_ATTEMPT" \
  --checkout "$EXPECTED_CHECKOUT"
```

The same CLI serves operators, scripts and agents: `describe` returns the capability contract; `verify` returns a JSON result and exits 0 on success or 1 on evidence rejection (2 for invalid CLI syntax). The verifier reads a bounded ZIP without extracting members, invoking a target, accessing a network or using provider credentials. It rejects duplicate members and JSON keys, mismatched identities, inconsistent protection observations, missing refusal/retirement controls, and incorrect case outputs. Its positive result is scoped to retained archive identity and receipt consistency. It cannot independently establish provider authenticity, rehash unavailable historical source, or prove new runtime effects.

The workflow exercises the verifier against its actual fresh receipts and deliberately contradictory, rehashed archive variants. This is separate from the native recovery tests. An offline verifier success never promotes an artifact or grants target authority.
