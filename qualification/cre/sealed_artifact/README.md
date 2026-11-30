# Sealed public artifact recovery transport

This fixed test composes the existing Go sealed-input primitive with the existing original-only public R7 artifact consumer. The parent verifies exact artifact bytes and refuses ordinary/unsealed input and a wrong digest, seals a fresh descriptor, and verifies its actual effective seals and bytes. A separate inherited-descriptor Python child independently reads the archive and attempts write, shrink, grow and shared writable mapping. A private copy-on-write mapping may change only its local view. The existing recovery consumer receives that same sealed descriptor via /proc/self/fd/3 rather than the mutable source pathname; parent rechecks bytes and seals after both children. Custody and actual fresh Docker/QEMU runtime run on separate standard hosted Linux workcells.

Run on disposable Linux amd64 with Go 1.23+ and Python 3 (Docker required for runtime):
```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go -C qualification/cre/sealed_artifact run . custody ZIP_ABSOLUTE_PATH METADATA_ABSOLUTE_PATH
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go -C qualification/cre/sealed_artifact run . runtime ZIP_ABSOLUTE_PATH METADATA_ABSOLUTE_PATH
```

Only the pinned historical public archive is accepted. Its existing artifact expires December 14, 2026. Missing or changed bytes, metadata, or seals fail closed. No new artifact distribution, provider credentials, general memory protection, confidentiality, hostile containment, whole-Docker-image immutability or general artifact importer. The existing consumer's extracted pack and runtime effects remain within its previously bounded verification scope.
