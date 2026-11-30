# CRE GPU R01 — original bounded semantic-IR / translation slice

Authority: [GPU R01 DLE #27](https://github.com/mark-e-deyoung/ghidra-tools/issues/27), existing [VHE #12](https://github.com/mark-e-deyoung/ghidra-tools/issues/12), [JFL #26](https://github.com/mark-e-deyoung/ghidra-tools/issues/26). This is a **public-safe synthetic experiment**, not a CUDA API or device emulator and not a new general VHE adapter.

## Human, automation, agent entrypoint

From the public repository root:

```sh
GO111MODULE=off go test -v ./qualification/cre_gpu_r01/translate
mkdir -p out
GO111MODULE=off go run qualification/cre_gpu_r01/translate/main.go --request qualification/cre_gpu_r01/translate/fixtures/vecadd.json --backend cpu --out out
```

Generate host GLSL compute source (does *not* execute a GPU):

```sh
GO111MODULE=off go run qualification/cre_gpu_r01/translate/main.go --request qualification/cre_gpu_r01/translate/fixtures/vecadd.json --backend glsl --out out
# If glslangValidator is installed:
glslangValidator -V -S comp out/shader.comp -o out/shader.spv
```

Machine contract: strict JSON `cre.gpu.semantic-request/1`, with `profile` (`virtual-nvidia-maxwell`, `virtual-amd-gfx`, `virtual-intel-xe` as **labels**), single supported `operation: vecadd.u32`, and equal uint32 arrays `a`, `b`, at most 4096 elements and 65536 input bytes. Read `receipt.json`, `status`, `events` and `failure`. Rejected input emits `synthetic-reproducer.json` and nonzero exit; it is **only** safe to publish in CI because the fixtures are original synthetic public content. Private runtime input must be redacted and rights-screened before projection.

This qualification records the **external harness-generated** CPU execution, CRE policy deny and source generation, not authenticated internal GPU sensors. A true Vulkan host device must be independently invoked and instrumented in a subsequent workcell and its actual device type reported; Lavapipe is CPU software, not discrete GPU acceleration. Unknown guest commands fail closed. There is no direct guest DMA, host GPU pointer, physical card/device support, CUDA SASS/PTX translation, launch semantics, or timing equivalence. The new vendor labels are not vendor compatibility.

Security boundary: host device submissions must be isolated under separate CRE mediation and bounded memory/queue policies. This experimental harness does not furnish that protection; `--deny` demonstrates the fail-closed pre-execution decision only. A replay receipt is not a trusted observation of the original guest or real GPU.

GHA workflow: `.github/workflows/cre-gpu-r01-translation.yml` on PR changes to this directory. It exercises original Go CPU source, unsupported/denied requests and actually compiles the emitted shader with glslang to SPIR-V, retaining JSON receipts and binary hash for independent review. **Compilation is not Vulkan execution.**