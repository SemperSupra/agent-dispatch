# CRE GPU R01 — CPU reference oracle (M0, not GPU emulation)

Owner: [GPU R01 DLE](https://github.com/mark-e-deyoung/ghidra-tools/issues/27).
Crossfeed (not replaced): [VHE #12](https://github.com/mark-e-deyoung/ghidra-tools/issues/12), [Jetson #26](https://github.com/mark-e-deyoung/ghidra-tools/issues/26). This is the first independently testable CPU-only oracle for later source-modifiable GPU instruction, device, graphics and CRE comparison. Do **not** call the producer a Maxwell emulator, a Vulkan backend, a guest driver, or physical GPU measurement.

The original Go standard-library producer computes a 64-element integer vector addition, 4x4 matrix product and deterministic 128x96 binary PPM triangle. An independently implemented Python stdlib verifier recomputes arithmetic and all 12,288 pixels and deliberately corrupts vector, matrix and image bytes. Producer receipts explicitly deny physical GPU, GPU ISA, Tegra device, and performance claims.

## Public-safe execution

From repo root:

```sh
GO111MODULE=off go test -count=1 -v ./qualification/cre_gpu_r01/reference
go run qualification/cre_gpu_r01/reference/main.go -out /tmp/cre-gpu-r01-ref
python3 qualification/cre_gpu_r01/reference/verify.py /tmp/cre-gpu-r01-ref
sha256sum /tmp/cre-gpu-r01-ref/triangle.ppm
```

Expected PPM SHA-256 from the original local preflight: `cc65f325dfdcea861ed5f344ed3e6a19945cf3f4c4aac8a398b3941cc2cdb837`.

GHA workflow: `.github/workflows/cre-gpu-r01-cpu-reference.yml`; public standard free Ubuntu runner, Go 1.23, no credentials or private inputs. Retains actual numerical JSON, PPM image, self-report, independent verdict, exact source/ref and digest receipts as downloadable workflow artifacts for seven days. The hosted run is a **separate gate** from local preflight.

## Contract / audiences

- Humans: README and visible PPM; `triangle.ppm` can be converted or displayed with standard image viewers.
- Automation: exit status, stable JSON schema `cre.gpu.reference.independent/1`, independent negative-control results, deterministic files and SHA-256.
- Agents: stable CLI invocation, explicit fidelity limits and links to authority.
- Side effects: writes **only** the user-specified artifact output directory; no network, hardware access, private secrets, or GPU runtime calls.
- Stop conditions: missing files, digest mismatch, malformed values, wrong pixels, wrong fidelity declaration or accepted corruption must fail.
- Next: use this as a numerical/pixel oracle for a genuinely source-audited device model and Maxwell instruction-execution slice. Passing this benchmark alone is **never** M2/M3 GPU-execution acceptance.
