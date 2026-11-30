# R04: true Linux AArch64 numeric nvgpu ioctl ABI boundary

This module builds an original read-only reference program for AArch64, using the original GPL NVIDIA R32.7.6 UAPI header from the already source-qualified open OE4T mirror. It runs that actual AArch64 executable under QEMU user-mode in public GitHub Actions, not on the Nano and not with a working GPU kernel device.

It obtains six representative ioctl numeric values/directions/type/number/struct size. The independent Python verifier parses original C preprocessor definitions and reconstructs Linux asm-generic _IOC bits, rejects wrong native outputs and missing source macros. Host Linux/x86 ioctl numbers are not substituted for AArch64; exact compiler, cross-target and emulator should be captured in workflow logs.

The output JSON explicitly says ioctl_backend_implemented=false and guest_nvgpu_driver_executed=false. Not a claimed full 128-op implementation or hardware equivalence. Numeric _IOC stability and actual C argument struct sizes from the official NVIDIA tar remain to be independently compared with the OE4T mirrored tree after rights-approved official acquisition.

Public GHA files are source and metadata only, no vendor binary/firmware, credentials, actual host GPU, private MAF authority, or live CRE adapter. DLE: GPU #27, MAF #40, JFL #26.
