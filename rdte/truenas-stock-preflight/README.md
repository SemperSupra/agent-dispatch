# TrueNAS stock 25.10.8 public runner preflight

Public test-only source: no HLIB private code, private network information, NAS credentials, cloud secret, device state or production changes.

The workflow runs on one standard public ubuntu-24.04 GitHub-hosted runner. It checks /dev/kvm presence/openability, virtualization flags, currently available memory/disk, QEMU preinstallation, exact official stable 25.10.8 ISO checksum and official ISO HEAD accessibility. It does not download a large ISO or start a guest. Any unmet prerequisite yields an explicit BLOCKED_ON_THIS_RUNNER capability record rather than installing, changing runner policies or claiming stock appliance qualification.

Next gated experiment (only if capability ready): official ISO SHA-256 verification, disposable QEMU/KVM guest, synthetic admin/ordinary user tests over supported TrueNAS APIs without enlarging ordinary user management privileges. No developer mode or appliance core modification. No actual TrueNAS hardware access. An unsupported ordinary-account authentication path must be reported as unavailable, never worked around.

Official references: https://www.truenas.com/download/ and https://www.truenas.com/docs/softwarereleases/. Release digest is pinned and checked; version updates need new reviewed test case.

If public GitHub runners cannot do nested KVM, use the existing admitted local/Foundry appliance capsule. Never force a privileged runner or supply private keys to public jobs.
