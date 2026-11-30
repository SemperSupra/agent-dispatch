# Nano R32.7.6 nvgpu source-only MAF intake

Owner: [private MAF #40](https://github.com/SemperSupra/model-artifact-foundry-private/issues/40) and [GPU R02 #27](https://github.com/mark-e-deyoung/ghidra-tools/issues/27). This is an original *public-source metadata+local Foundry candidate* probe on a standard public GitHub-hosted runner. Not a new registry/downloader.

Exact publicly mirrored NVIDIA nvgpu branch: [OE4T/linux-nvgpu](https://github.com/OE4T/linux-nvgpu/tree/l4t/l4t-r32.7.6) at commit 7fbefcbf4b39643ab414454e6e4154865b333757. The nine-donor R02 census is a separate source-only precedent. These eight R03 files are individual GPL-2.0 and MIT source references for the L4T 32.7.6 GPU UAPI, ioctl, channel, address-space, TSG and GM20B device model. The real NVIDIA original R32.7.6 public_sources.tbz2 archive has **not** been acquired or independently compared to this mirror.

## Run

From repository root: GO111MODULE=off go test ./qualification/cre_gpu_r03/nvgpu && go run qualification/cre_gpu_r03/nvgpu/source_intake.go --out /tmp/cre-gpu-r03 .

The tool verifies immutable Git blob identity and original rights headers before writing eight source files into the disposable working directory. The existing pinned Foundry adopter is executed on those verified bytes by the workflow twice. It produces a **candidate** content-manifest identity, not an approved source selector, original official NVIDIA BSP archive identity, a published OCI artifact, or real running guest driver. No proprietary firmware/SDK or original NVIDIA B01 SD bytes are fetched in this lane.

CI publishes only source hashes, identity receipts, and independent error/fidelity checks, never the transient raw source directory. Falsification: wrong blob, altered rights header, removed file, changed source revision. Claims of firmware rights, Linux nvgpu initialized, actual GM20B hardware or physical Nano are explicitly excluded.

Downstream: compare with official source archive after rights-qualified acquisition; trace real NVGPU_IOCTL operations into bounded QEMU guest nvgpu initialisation. JFL #26, CRE #4 and VHE #12 retain authority over native experiments, sensing and mediation.
