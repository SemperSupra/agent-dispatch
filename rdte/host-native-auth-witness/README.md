# Host-native authentication — public zero-cost GitHub-hosted runtime witness

This public-safe workcell invokes **actual OS authentication APIs**, not simulated identity responses.

Windows Server 2025 standard hosted VM: real local SAM users/groups; Win32 LogonUserW with the local "." domain; token SID, password rotation, disabled/enabled/deleted account, group update and SID reincarnation.

Ubuntu 24.04 standard hosted VM: real PAM authentication/account management, NSS and local /etc/passwd, password rotation/lock, group changes, account expiry/deletion, UID reuse, and unprivileged PAM own-account versus cross-account behavior.

Both create **only synthetic, random fixtures on their ephemeral hosted machines**. No production users, credentials or private source, no persistent host policy changes, and no provider. Passwords are held in memory or provided on stdin; outputs never include credentials. Each job cleans up its own users/groups and publishes only sanitized JSON.

These are independent actual OS API witnesses, **not private HLIB product execution**. The Windows test begins with the hosted runner account to create users; ordinary-user broker operation remains a separate acceptance gate. Linux behavior may depend on the host PAM configuration.

Use the public PR for read-only GHA checkout on standard windows-2025 and ubuntu-24.04 runners, with no secrets. **Never run these fixture scripts on persistent machines.** No nested guest or private Actions minutes.
