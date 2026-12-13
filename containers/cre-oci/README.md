# CRE OCI preview — real QEMU MIPS userspace on a disposable container

This is a **public-safe, source-neutral evaluation preview**. It is not the private CRE product, an approved release, a hostile-code sandbox, or a full FRITZ!Box/GRX550 emulator. It contains no proprietary firmware/rootfs, host credentials, sensitive topology, guest filesystem, persistent service, or new cloud scheduler.

## What you can evaluate

The [public-free GitHub Actions OCI workflow](../../.github/workflows/cre-oci-qemu-workcell.yml) builds **two actual shell-free scratch images** on `ubuntu-24.04`. The first, `cre-oci-core-r0`, is a statically linked Go, read-only CLI with `describe` and `sha256 PATH`. The second, `cre-qemu-user-r0`, includes the same CLI, an Ubuntu-packaged `qemu-mips-static` interpreter and a tiny original **Linux MIPS32r2 big-endian o32** test program built with GNU binutils. Its default command runs the source-known MIPS guest with QEMU's `24KEc` CPU model and emits exactly:

```text
CRE_QEMU_MIPS_O32_OK
```

The workflow executes **real Docker containers and a real QEMU guest**, tests an invalid CPU profile as a refusal, observes an older `4Kc` profile without overclaiming, then exports **two Docker image archives**, deletes/reloads both images and repeats successful execution. Only sanitized JSON receipts and the two public-safe compressed Docker archives are uploaded. All container execution uses a numeric non-root UID, read-only root, zero network, dropped capabilities, no-new-privileges and bounded CPU/RAM/PID limits. These flags reduce attack surface but **do not prove VM-level containment**.

Candidate images may also be published as immutable-source-identified GHCR **preview tags** after the same PR workflow passes and package permissions admit the push. They are not production tags or owner-approved CRE releases. Image digests reported by GHCR and archive SHA-256 values are the execution/distribution identities; do not rely on mutable tags for acceptance.

## Use a downloadable GitHub Actions artifact

1. Open the PR's successful `CRE OCI synthetic QEMU workcell` Actions run.
2. Download the `cre-oci-qemu-synthetic-1` artifact containing `cre-oci-core-r0.tar.gz`, `cre-qemu-user-r0.tar.gz`, and `receipt.json`.
3. On a **Linux x86_64 system with Docker** and separately approved container authority, load the exact archives:

```sh
docker load -i cre-oci-core-r0.tar.gz
docker load -i cre-qemu-user-r0.tar.gz
docker run --rm --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --user 65532:65532 --pids-limit 64 --memory 256m \
  cre-oci-core-r0:preview describe
docker run --rm --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --user 65532:65532 --pids-limit 64 --memory 256m \
  cre-qemu-user-r0:preview -cpu 24KEc /opt/cre/fixture-mips-o32
docker run --rm --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --user 65532:65532 --pids-limit 64 --memory 256m \
  --entrypoint /usr/local/bin/cre-oci \
  cre-qemu-user-r0:preview sha256 /opt/cre/fixture-mips-o32
```

Image artifacts are **Docker archive format**, loadable with `docker load`; they are not separately materialized OCI-image-layout directories. A subsequent release may additionally export OCI layout after validation of the actual need. This first proof uses the minimum distribution mechanism already supported by Docker.

## GHCR preview usage (only after an actual successful push)

The publish step tries these exact candidate repositories (it does **not** set `latest`):
- `ghcr.io/sempersupra/cre-oci-core:candidate-<checked-out-commit-first-12>`
- `ghcr.io/sempersupra/cre-qemu-user:candidate-<checked-out-commit-first-12>`

GHCR package visibility, Actions `packages:write` and organization policy are separate gates. A passing image-build artifact does **not** prove that GHCR push or anonymous pull succeeded. If the package is private, use supported authenticated GitHub package access or evaluate the GitHub Actions archive.

## Footprint and ownership

- **Image:** no shell or runtime package manager in the final images; Go CLI and QEMU MIPS only. QEMU package installation and MIPS cross-assembly occur on the **disposable hosted Ubuntu runner before Docker build**, using the runner's signed Ubuntu APT mirrors. Only the exact resulting binary, original guest fixture, package/version hashes and QEMU copyright are staged into the shell-free final image; no package manager runs inside the final image. QEMU binary retains its Ubuntu package copyright document and embedded source-package/version information. Source-built fixture is repository-owned and MIT licensed; QEMU and GNU tooling remain under their upstream licenses.
- **Authority:** the image is software, not a grant or a new sensor registry. The executable-identity CLI is a bounded generic read-only capability, not the still-private complete CRE workbench or a qualified general CPU-profile sensor. The guest execution marker is not an independently verified persistent effect or proof of target silicon identity.
- **Wyse:** a future physical Wyse 5070 can run these images from a SATA-backed OCI graphroot and scratch area; never put image layers, guest disks, logs or swap on the small eMMC recovery partition. No physical Wyse or TrueNAS deployment is attempted here.
- **Next layers:** full source-pinned CPU/ABI sensor adapter and cross-version negative/provenance controls; external observer/effect proof; optional QEMU system-mode or KVM only under distinct host qualification; monitored-embodiment provider lifecycle, denial, timeout and retirement. Do not add these to the default image until earned.

## Licensing and immutable build identity

The Go CLI and fixture here are source-neutral MIT-licensed code (see [license](LICENSE-MIT)). The QEMU static executable is installed from Ubuntu 24.04's official `qemu-user-static` Debian package. The final image includes that package's copyright notice and `build-identities.txt` with package versions and hashes for QEMU and guest. Corresponding Ubuntu QEMU source packages and their license obligations remain upstream-controlled: https://packages.ubuntu.com/noble/qemu-user-static and https://www.qemu.org/docs/master/about/license.html. The Go builder currently uses a version tag, and the QEMU/MIPS binaries are pinned to the signed Ubuntu packages installed on the public hosted runner (their versions and exact bytes are retained), not independently reproducible pinned source tarballs; a production reproducible release must pin exact base digests, verify corresponding sources, generate SBOM, and accept the source/rights review. The validated result is a *fixed built image digest*, not bit-for-bit reproducibility from floating builder tags.

Control-plane authority, sensitive inputs, and durable evidence remain in existing CRE/Agent Dispatch ownership. No new packaging subproject, persistent service, or general-purpose registry is introduced.

## Native R01 negative-control lesson (2026-11-29)

The actual source-built Linux MIPS32r2 guest executed successfully under QEMU user-mode `24KEc` in a Docker workcell. A deliberately invalid CPU-name option returned an error, but the older `4Kc` candidate **did not produce a clean, verified SIGILL outcome** within its bound on the first public run. Terminating the Docker CLI left the provider-owned container alive, blocking image removal. The workcell now uses a shorter 4Kc deadline, enumerates only containers with its exact workcell label, force-retires those through Docker, and requires a subsequent provider inventory showing none remain before calling the archive/replay stage eligible. An unsuccessful cleanup fails closed; absence from one provider inventory is not general descendant/host containment proof. The original RED remains linked from CRE owning DLE.
