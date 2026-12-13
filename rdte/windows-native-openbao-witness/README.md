# OpenBao 2.7.3 native Windows operational witness

This is a publicly reviewable **actual upstream native binary** qualification on an ephemeral standard free windows-2025 GitHub Actions runner. It does not package or execute any private identity-broker source and does not touch production host accounts, credentials or policies.

- Downloads official `openbao_2.7.3_windows_amd64.zip` from the upstream release and verifies SHA256 exactly: `969e4872b21eeee7c9b4cd312e77027e624528ca7bc9dc2361311b97e34e6e90`.
- Launches `bao.exe` as a portable native Windows process with no Docker/WSL or Windows service installation, on an HTTPS loopback listener with generated synthetic certificate and PebbleDB local storage.
- Exercises initialization, unseal, KVv2 CAS and conflict, version retrieval, one-use wrapping, scoped read-only token, forbidden write, provider-native revocation, PKI CA and CSR signing, clientAuth EKU, sealed restart and persistence.
- Opens the **actual OpenBao UI on native Windows Chrome/Edge**, captures signed-out and authenticated screens with *only synthetic* data. A temporary test token is handed to the browser process on stdin and is never in argv/environment/logs/artifacts.
- Cleans up the native executable, synthetic token/unseal/CA/PKI material and storage after execution. Outputs only sanitized JSON and PNG evidence.

This qualifies provider portability, **not** local-SAM host identity integration, product-level HLIB API/MCP/UI, or production seal backup/recovery. A real persistent Windows deployment would need appropriate service account, storage security ACLs, recovery and patch policy. The ordinary-user native broker mechanism is a separate public hosted workcell.

No external credentials or private repository references are supplied to the runner. No paid/private GitHub-hosted minutes used. All results are disposable except the uploaded report/screenshots.
