# FRITZ M1 to CRE consumer evidence — R02

Ownership and review decisions remain with the existing private FRITZ project authority and the CRE component's own DLE. This public document intentionally contains no private project coordinates.

This narrowly projects an already-existing FRITZ observability-only firmware-overlay execution receipt into a *public-safe*, explicitly bounded CRE consumer envelope. It neither modifies extracted proprietary bytes nor launches a new live CRE runtime. The existing M1 experiment is the producer; this is only an independently testable evidence *projection*.

The workflow verifies the exact AVM firmware SHA-256 and size, runs the existing public non-destructive overlay under QEMU MIPS userspace on a disposable GitHub runner, checks the producer receipt, and projects only fixed, allowlisted values. Only the bounded JSON receipt is uploaded; firmware, extracted files, target logs and raw output are not published.

Trust statements:
- `environment-observed` means the M1 harness reported running its helper and checked its structured response, not independently observed the entire FRITZ service or a physical device.
- `nativeCRELiveSession=NOT_CONNECTED` and `independentPhysicalValidation=NOT_RUN` are mandatory truthful limitations.
- `stockServiceExecution=NOT_ESTABLISHED`: a helper running inside the extracted root is not the same as booting the stock service constellation.
- No router credentials or LAN access are present and no actuator permission is granted.
- Independent FRITZ/CRE validation must bind its own exact source, process incarnation, event loss, and subject. This projection must not invent them.

Next sequential milestone is an actual qualified Observatory/QEMU adapter producing externally observed process/service effects and one refused-effect receipt, followed by real-device read-only parity through the separate local lab authority.

## R03 bounded negative outcome

On failure the M1 producer now records only a fixed stage and exception category; arbitrary exception strings are discarded. The consumer accepts only typed stage/category and explicit safety assertions, then projects the failing status, the exact checked-out commit, and an *expected* firmware identity. It never treats failed acquisition as proven observed bytes. The workflow uploads only sanitized `cre.json` for both success and failure. It never publishes the raw `m1.json`, executable output, proprietary firmware, or extracted root.

## R04 experimental archive-source acquisition

The public 8.25 vendor URL was removed after 8.51 was published. The historical archive candidate passed a separate exact-byte proof (public GHA run 46230329199, same SHA-256 and 42,393,600-byte length, no payload retained). This QEMU experiment explicitly uses that *third-party* archival source with the unchanged exact hash and byte-length check. The consumer carries `sourceClass=THIRD_PARTY_ARCHIVE_CANDIDATE`, `vendorSourceProvenance=NOT_ESTABLISHED`, and `sourceAcceptedForProduct=false` even if the guest helper executes successfully. A matching image is not evidence of authorized redistribution or independent vendor provenance. No release, default source change, physical device contact, or router mutation is inferred.

## R07 explicit offline input and acquisition classification

Both E0/E1 and M1 accept exactly one of `--firmware-url` or
`--firmware-file`. An already materialized local image is staged in a
temporary private directory, checked for exact size and SHA-256, and atomically
installed into the disposable working area only after verification. Source bytes
are never changed. Missing/corrupt input refuses without attempting a network
fallback. The URL path allows credential-free HTTPS only and classifies HTTP
404, other HTTP failure, transport failure, size mismatch, digest mismatch,
and unavailable/rejected input without serializing paths, URLs or response
bodies. The existing public archive experiment remains explicitly unadmitted
for product provenance. Private custody is distinct from byte identity; no
private archive access or credentials belong in a public workflow. Use a
separately authorized private executor to materialize rights-cleared input
before invoking the harness, and keep raw firmware and extracted data private.
