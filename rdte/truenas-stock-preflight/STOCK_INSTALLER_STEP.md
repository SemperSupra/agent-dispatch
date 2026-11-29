# Stock TrueNAS 25.10.8 installation UI step — public real guest

Follows the proven official 25.10.8 ISO GUI boot witness [run46258090992](https://github.com/SemperSupra/agent-dispatch/actions/runs/46258090992), which produced an actual TrueNAS Installer setup frame and the full ISO verified at SHA256 af5c8cea73d6258429aa0cad4b1a30732bd85db36b1ce9ce14a55be8f419d7bc.

This isolated public standard Ubuntu runner starts only the official stock ISO in a fresh disposable QEMU/KVM guest (8GiB/2vCPU, new sparse qcow2, **no NIC**). The script waits for the already-observed stock menu, sends **exactly one Enter** through QEMU HMP to advance the installer, captures the next screen and stops. It never selects a disk, enters an admin password, performs installation, or accesses physical hardware. Pass means actual guest output differs after Enter and screenshots are preserved; it **does not** imply TrueNAS installation or API availability.

No private product code, user accounts/topology, host changes, core OS patches, credential data, network connectivity or secrets. Bounded by 23min standard free public Actions runner and one-heavyweight-at-a-time DLE policy. The downloaded official 2.34GB ISO and VM/disk are destroyed at job close. Evidence is 4 PNGs + JSON; subsequent installer steps require a separately reviewed UI-driven batch with exact screenshots.

This experiment is intentionally a new stacked PR so it does not retrigger the already-accepted initial boot workcell. Git and DLE remain the authority.
