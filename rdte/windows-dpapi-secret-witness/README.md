# Native Windows DPAPI CurrentUser secret custody test

Public, independently useful Windows-native host-security primitive experiment. Uses **only** randomly generated synthetic secret bytes and a disposable random local account on a standard public `windows-2025` GitHub Actions runner. It is not HLIB source or HLIB production deployment.

The test uses Windows PowerShell 5.1 and the framework `System.Security.Cryptography.ProtectedData` DPAPI APIs with `DataProtectionScope.CurrentUser`. It checks successful same-user protect/unprotect, failure on tampered ciphertext and wrong additional entropy, creates a separate standard local user and uses supported `Start-Process -Credential` from a NON_SYSTEM caller, verifies that the second SID cannot decrypt the same DPAPI blob, then removes all temporary objects. Test values and ciphertext are not saved in Git, PR, tool results or GHA artifacts. Only boolean check receipts are uploaded.

This is an essential Windows platform building block for a local secrets provider, but it is **not** a full vault (no API, group/delegation policy, versioning, durable recovery, mTLS/CA, cross-service rotation or HLIB identity enrollment). DPAPI CurrentUser does not automatically isolate two hostile processes sharing the **same** user SID. Multi-actor isolation requires separately sandboxed operating-system principals and least-privileged provider access. DPAPI profile portability/backup and key recovery need separate qualification; do not extrapolate from disposable hosted fixtures.

No Docker, WSL, AD, Entra, paid resource, real account, host security-policy modification, private HLIB checkout or production secret. This is not a workaround for the previously blocked local Windows Sandbox launch.
