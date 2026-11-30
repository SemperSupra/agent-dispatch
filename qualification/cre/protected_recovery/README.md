## Protected recovery preview

This fixed, public-safe MIPS o32 synthetic recovery example is an actual guest workload, not a release of CRE or a general-purpose security sandbox. The existing QEMU-user image is pulled by exact digest without registry credentials. The new original-only scratch fixture image is exported and reloaded; it contains the guest, source, MIT license and a workcell Dockerfile, not QEMU binaries. Build a runnable local composition from the downloaded artifact on admitted Linux amd64 Docker:

```sh
sha256sum cre-recovery-fixture.tar.gz recover-mips
# Compare with receipt.json before use.
docker load -i cre-recovery-fixture.tar.gz
# Artifact also contains the extracted guest binary and Dockerfile.
docker build --network=none --pull=false -f Dockerfile.workcell -t cre-protected-recovery:local .
```

The workflow's `produce.py` performs the exact three-case task, verifies fixed scratch bytes and input immutability, and checks scoped provider retirement. Run it on an admitted disposable Ubuntu Docker workcell with GNU MIPS binutils and RUNNER_TEMP defined; it does not accept arbitrary guest source, input path or targets. The independent `verify.py` checks all three outputs and archive manifest. Positive and second record are source-known synthetic fixtures; malformed input leaves output unchanged. The workcell has a read-only root and read-only input bind, writable scratch only, no network, dropped capabilities, numeric nonroot, static CPU/RAM/PID limits. An open-for-write denial is not a complete access-control or hostile-target guarantee. No new GHCR package publication, production deployment, real firmware or physical target. Base license/build metadata is retained; complete corresponding-source and SBOM release review remains open.
