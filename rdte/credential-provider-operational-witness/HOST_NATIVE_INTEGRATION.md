# Host-native PAM/NSS -> OpenBao 2.7.3 integration witness

This is an **independently public-safe implementation** and test, with invented local users, groups, passwords and scoped bearer tokens. It does not contain, load or execute any private identity-broker source. No user hardware or real TrueNAS appliance is contacted.

## Real operations tested on one free public Ubuntu runner

1. Start actual OpenBao 2.7.3, pinned OCI digest, in **non-development mode** with verified HTTPS, a generated ephemeral CA, and a PebbleDB storage volume.
2. Create an ephemeral native Linux local user/group via the runner's standard sudo, with a random synthetic password. Group membership is the narrow eligibility rule.
3. Run a small bounded root-only local PAM/NSS helper through stdin. The network-facing parent/controller remains the runner's ordinary process. No password or token value is printed or uploaded.
4. Deny a wrong host password before calling the OpenBao issuance endpoint.
5. Authenticate with real Linux PAM, require actual current NSS group eligibility, then **issue a real OpenBao token through its API** with exactly one read-only policy and 60-second TTL. Use one-use response wrapping for delivery.
6. Verify scope: allowed secret read, forbidden write. Reject wrapped-token reuse and exact command replay.
7. Remove host group: deny future issuance without falsely claiming to revoke the old token. Test old provider token still works until **provider-native revocation**.
8. Deny issuing after native password lock, account expiration and account deletion. Revoke already issued token at the provider and verify loss of access.
9. Run the existing real OpenBao PKI and client-certificate mTLS relying-service positive and negative tests, real browser login and authenticated Secrets Engines screenshot.
10. Destroy the OpenBao container, temporary storage and synthetic Linux accounts/groups, with sanitized JSON results and screenshots as evidence.

## Important limitations

- The test helper uses sudo on one disposable hosted Linux system. It is not a shipped or hardened PAM helper.
- The one-shot replay map is scoped only to the test process. **It is not crash-durable or equivalent to the actual private broker's transaction core.**
- Host password verification does not automatically imply management authority. The fixture's trusted operator config is the provider role/scope bridge.
- A local grant/host group change cannot immediately invalidate an already-issued external bearer token. Provider-native revoke or expiry must be used.
- The source does not implement TrueNAS ordinary-user authentication, Windows broker execution, general LDAP/OIDC, or public product deployment.
- No production usernames, token values, private keys, real credentials, source code or private repository coordinates enter the public artifact.

Cost: zero incremental cloud expenditure on standard public hosted Ubuntu runners. The job is ephemeral rather than a permanent running production service. On any failure, retain the first sanitized receipt and correct only the bounded workcell.
