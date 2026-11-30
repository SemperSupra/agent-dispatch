# Network R0 — bounded, public-safe dual-input preflight

This experiment validates a **synthetic, offline readiness envelope and wired access-point bridge candidate**, not a router, firmware image, wireless driver, radio, or proprietary mesh protocol.

All four independent upstream evidence classes must be reported as accepted with source and receipt hashes before the **structural** gate can pass. A matching hash-shaped string is not independent proof of artifact integrity: a private project DLE must verify and authorize source/receipt identities separately before any product admission.

The network candidate verifier rejects an accidental second DHCP server, AP NAT/different broadcast domain, L2 loops, unsupported wireless backhaul and any assumption that a working bridged AP is a native managed mesh member. Optional IPv6 must preserve upstream-only RA authority.

The checked-in fixture intentionally leaves all upstream gates pending and produces `structural_ready=false`. A synthetic all-accepted fixture is exercised only by unit tests to prove gate wiring; `physical_qualified` and `native_mesh_qualified` always remain false.

Run using Go standard library only:

```sh
GO111MODULE=off go test -race -count=1 -v ./qualification/network_r0
GO111MODULE=off go run ./qualification/network_r0 -fixture qualification/network_r0/fixture-pending.json
```

No secret-backed dispatch, private source/data, site-specific topology, network namespace, RF operation, physical device access, or network requests. Public runners produce only a synthetic receipt; no product activation follows from the CI result.
