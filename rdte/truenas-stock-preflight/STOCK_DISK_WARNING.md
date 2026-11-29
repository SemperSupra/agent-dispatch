# TrueNAS stock 25.10.8 virtual-disk selection and install warning

Owner-approved isolated public free-tier guest test. Reuses official ISO SHA-256 and known stock screens from earlier actual GHA evidence. Uses one new, sparse 32GiB QEMU qcow2 VirtIO disk with **no host disk passthrough**, no NIC, 8GiB/2vCPU KVM. Captures initial console, selects Install/Upgrade, then on verified single `vda 32 GiB` screen presses Space to select only that disposable disk and Enter to reach the clean-install warning. Captures screen without confirming `Yes` or writing the guest disk, then terminates and deletes all guest media.

This workcell does NOT install TrueNAS or test actual ordinary local account middleware API; that requires a separately reviewed, explicitly scoped progression. All keyboard actions are fixed and bounded, no production topology, password, host mutation, developer mode or appliance core modification. Stop on differing screenshot or unexpected runtime HMP error. Public source/data synthetic only.

GHA standard Ubuntu runner, no private HLIB code, no real appliance access and no paid compute.
