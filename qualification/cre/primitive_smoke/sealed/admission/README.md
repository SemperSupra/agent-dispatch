# Fixed sealed-input admission qualification

This experimental fixture reuses the existing sealed-input Go primitive. It is not a service, new grant authority, general sandbox or Docker integration.

From the sealed module, run `go test -race -count=2 -v ./admission` on an admitted disposable native Linux AMD64 or ARM64 environment with Go, a native C compiler and readable owned-child procfs. Existing public qualification workflows run the test. No elevated privilege, arbitrary target, external payload or credentials.

The fixed launcher verifies its retained sealed object and proposed descriptor vector, starts only the fixed child, and independently compares the child's actual descriptor set, file identities and access modes at its cooperative readiness gate. Two matching snapshots are required. The fixture has exactly three owned standard streams and one sealed input. Only after matching evidence is a one-byte release token sent. The direct child is reaped, and retained input bytes and effective seals are checked again.

`TestPreReleaseAccounting` exercises two admitted transfers and five pre-release refusals: extra descriptor, missing descriptor, foreign sealed object with identical bytes, actual readiness deadline and early child exit. Faults are intentionally induced using only fresh synthetic sealed objects. Each arm logs `R04_CASE` with separate operation and retirement results. BLOCKED with REAPED is not a successful target operation. Receipt records are fixture observations, not authenticated live grants or general process absence evidence.

The existing gate still assumes serialized owner-controlled handle lifecycle. This is not arbitrary-target descriptor closure, protection from concurrent hostile descriptor changes, independent host containment, or production product acceptance. A live Docker/QEMU workcell adapter is a separate integration gate.
