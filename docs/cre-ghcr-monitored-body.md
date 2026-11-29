# CRE GHCR finite body provider qualification (public synthetic)

This public-source experiment consumes an already-built exact-digest GHCR OCI image in a fresh standard GitHub Actions Ubuntu container runner. It does not rebuild CRE, access private inputs, start a live AI participant or grant new authority. It addresses a CRE **monitored embodiments** product-lane question: can a trusted external controller observe exactly one disposable body, refuse a foreign-owned body, and confirm scoped retirement?

## Actual workflow

The [public CI workflow](../.github/workflows/cre-ghcr-monitored-body.yml) runs Python negative-contract tests, then tries a genuinely **anonymous** fresh GHCR digest pull. If anonymous access fails, the result is `ANONYMOUS_UNAVAILABLE_OR_DENIED` (not attributed to registry auth without proof); one bounded authenticated pull with the standard repository `GITHUB_TOKEN` may follow. It never inserts credentials into the image or uploads raw login/network stderr.

The runner creates two non-root/read-only/networkless Docker containers, each bound to a different exact provider ID and owner label. It starts and externally inspects only the owned body running `cre-oci describe`. An attempted cleanup of the foreign-labeled container must return REFUSED without changing that container. It retires the owned ID and requires **provider inventory** to show that exact owner label empty, while the foreign body remains in the same `created` state. The workcell deletes its own synthetic foreign sentinel at teardown.

The resulting `cre.oci.monitored-body-synthetic/1` JSON is source and GHCR-digest bound. Actor/body/target roles remain distinct. `bodyRemovalIsDescendantAbsenceProof`, `fullCREEmbodimentConnected`, and `hostileCodeContainmentVerified` are all false. This finite synthetic body is **not** a reasoning model, a general isolation/host process attestation, or a validated CRE live embodiment. It cannot issue tokens/leases, invoke private models or act on FRITZ hardware.

Run local source-known format/refusal tests with:

```sh
python3 -m unittest -v tests/test_cre_ghcr_body.py
```

## Scope and future reuse

The source-neutral exact image `ghcr.io/sempersupra/cre-oci-core@sha256:6a8d17a3690c00e36507cdd257d474de5ab6c0b8d566c02780a6e13516689c0d` was produced in public draft #1017; a separate image also executed an actual QEMU MIPS guest. This consumer tests only the lightweight Go core as a finite synthetic body. For a full CRE monitored model participant, preserve separate trusted effect broker, delegated permission/lease, external validator, target provenance, resource containment and complete provider lifecycle receipts.

No merge, release, physical Wyse/TrueNAS or real FRITZ access, and no private Actions minutes are authorized by this source.

## R03 independent QEMU-image consumption

The same fresh-runner workflow now separately pulls `ghcr.io/sempersupra/cre-qemu-user` **by immutable digest** (anonymous attempt first; restricted token fallback only if needed), starts a distinct non-root/read-only/no-network container under QEMU `-cpu 24KEc`, and checks the real original MIPS32r2 guest's exact output `CRE_QEMU_MIPS_O32_OK`. It binds the Docker body to the SHA-pinned GHCR image, verifies external provider exit 0, and removes that exact owned body with an empty owner-label inventory. This is real source-known userspace MIPS execution from a fresh independent consumer host; physical MIPS CPU or GRX550 board fidelity, target persistent effects, malicious-code isolation, or a full native CRE sensor connection remain unproven.
