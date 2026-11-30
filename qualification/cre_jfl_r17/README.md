# JFL R17 — one-command owner-local Nano SD image builder

The public [R15 bootstrap kit](../cre_jfl_r15/README.md) and
[R16 pinned SSH observation](../cre_jfl_r16/README.md) together provide
the source-controlled read-only Nano HIL environment. This R17 **LOCAL-ONLY**
factory lets the owner produce an independent, fully customized **copy of
their own NVIDIA stock Nano microSD raw image** in one approved operation.
It cannot redistribute the original NVIDIA SD image or make an unqualified
source-only QEMU disk into a physically bootable Nano replacement.

**NO IMAGE IS BUILT USING ACTUAL NVIDIA STOCK BY PUBLIC GITHUB ACTIONS.**
Only an original GNU/Linux + mocked guestmount synthetic image fixture is
used to qualify the recipe in free public CI.

## Local prerequisites

- A Linux host with libguestfs tools `guestmount`/`guestunmount`
  (and working FUSE/libguestfs backend), enough storage for **two complete
  raw SD images**, an installed OpenSSH client/ssh-keygen, Python 3 and
  the R15/R16 source and public signed-beacon executable.
- The actual official matching Nano Developer Kit SD card image
  downloaded **directly by the owner** from
  <https://developer.nvidia.com/embedded/downloads>. Extract/decompress
  its raw `.img` to local private storage. NVIDIA's JetPack 4.6.1
  download center lists an SD image covering both old A02 and B01 Nano
  developer kits, but the current boot firmware/QSPI and carrier revision
  must still be checked on the physical specimen.
- A **previously provisioned normal user inside the image**. A fresh
  NVIDIA image that waits for first-boot OEM account setup is NOT accepted.
  Initialize a spare card or use vendor-supported owner setup first; this
  factory does not create default credentials or accept license terms for
  the owner.
- A local Ed25519 **public** SSH key for that user; a preselected owner
  LAN controller private IP and unused UDP port. Controller credentials
  and host-key pins are generated **only in a new private local folder**.
  Never include them in a public artifact or duplicate the same image
  across devices without reprovisioning its unique identities.

## Dry-run, then one-command local copy+overlay

```sh
python3 qualification/cre_jfl_r17/stock_sd_factory.py \
  --stock-image /private/stock-nano-official.img \
  --out-image /private/jfl-nano-b01-local-HIL.img \
  --board nano-b01 \
  --user EXISTING_STOCK_USERNAME \
  --owner-key /private/id_ed25519.pub \
  --beacon /path/to/public-kit/bin/jfl-hil-beacon-linux-arm64 \
  --collector /path/to/public-kit/scripts/readonly_hil.py \
  --controller-ip OWNER_PRIVATE_LAN_CONTROLLER_IP \
  --private-host-dir /private/NEW-ENROLLMENT-DIR
```

This is a **dry-run only**, checks the owner paths and emits no disk or
credential bytes. Once you've checked the source image, output target,
user, recovery and private controller, repeat with
`--apply --ack I_AUTHORIZE_LOCAL_STOCK_SD_COPY_AND_HIL_OVERLAY`.

The factory first creates a new temporary **0600** raw image copy
separate from the original input. It mounts only its candidate APP
partition using guestmount (`/dev/sda1` at this first inspected recipe),
runs the already-tested R15 private enrollment and R16 unique SSH
host-key pin, unmounts, hashes source and derivative, and renames the
completed output only on success. It preserves the original raw input,
existing kernel, original DTB, extlinux, QSPI and all boot partitions.
No `dd`, direct block-device path, reboot, flash, fuse, DHCP server,
vendor download, public publication or remote admin service is invoked.
If mount/partition detection fails, STOP and independently inspect the
owner stock image's partition table; do not force a different layout.

**Important practical caveat:** libguestfs/FUSE mount behavior, ownership
preservation, target APP partition path and NVIDIA OEM initialization
remain unqualified on an *actual vendor image*. Public CI uses a
synthetic guestmount double and source-mutation checks only. Local Linux
host may need root privileges (and root-owned FUSE permissions) to
preserve the original stock user's UID/GID when installing SSH
authorization. Exact actual-image conversion is a later local HIL gate.
If conversion stops after creating an incomplete private temporary image,
preserve that as a failed candidate and do NOT flash it.

The resulting image contains private per-device credentials and must be
kept private. The **image is not a general-purpose release artifact**,
nor is it certified to boot on either Nano A02 or B01 until actual UART
and boot-chain/recovery qualification succeeds.

## After preparing the card

Write the new image to a **spare** microSD card using the NVIDIA-supported
stock imaging procedure, leaving the existing original card untouched.
Attach Ethernet to the LAN and boot the Nano while observing its serial
console. The stock OS's own DHCP/NIC and existing SSH daemon are
prerequisites for network accessibility. The R15 timer sends an HMAC
presence beacon to the explicitly selected local controller. R16 uses
the offline-pinned SSH host key and existing user/public key to collect a
small private read-only inventory. **This chat cannot directly detect
the local LAN or run actions there.** Connecting an authorized local
CRE/Agent Dispatch actor is a separate execution-environment gate.

Then qualify actual physical board/carrier identity, QSPI/SD boot
compatibility, stock backups and USB/UART recovery before any owner-built
kernel/DTB replacement or firmware write.

AGX Xavier uses a different eMMC+UEFI boot path and is **not** admitted
by this Nano SD-image recipe.
