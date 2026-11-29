# Official TrueNAS 25.10.8 disposable installer authentication-method boundary

This public hosted KVM experiment follows **three actually verified GUI stages** from official stock TrueNAS25.10.8 ISO: (1) Console Setup Install/Upgrade, (2) single 32GiB virtual vda media list, (3) explicit installation-warning prompt with Yes highlighted. Earlier GHA evidence is preserved in PR#1027, PR#1035, PR#1036, and source-of-truth private DLE. It uses an official SHA-pinned ISO and only one newly created blank disposable 32GiB qcow2 disk, no host passthrough or NIC.

Exactly four keyboard actions are sent, at known screenshots:
1. Enter initial Install/Upgrade choice,
2. Space to select the sole new vda disk,
3. Enter to open the warning,
4. Enter to confirm Yes **on the disposable virtual disk only**.

The workcell then takes an actual screenshot of the resulting stock installer authentication-method screen and stops, without choosing an admin account, typing credentials or finishing installation. It does not touch the real TrueNAS hardware or modify the appliance image/core. The only stateful effects are confined to the temporary guest and erased with VM/disk at job completion. Report explicitly distinguishes a confirmed disposable warning from a successful installed OS.

For actual installation in a later separately reviewed guest run, follow [TrueNAS 25.10 Installing TrueNAS](https://www.truenas.com/docs/scale/25.10/gettingstarted/install/installingscale/): select Administrative user (truenas_admin) or Configure using Web UI, then password/boot mode. Never write or log generated passwords into public artifacts. Do not continue until the exact next screen is inspected.

No private HLIB source, real accounts, NAS credentials, domain access or paid/private GHA minutes.
