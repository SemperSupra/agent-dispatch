# JFL R15 — Local HIL bootstrap kit (Nano A02/B01)

This kit assists with **owner-authorized, read-only Jetson HIL** and
authenticated local-network presence detection. It does not grant ChatGPT
network reachability or control over your Jetson. The local controller is a
bounded observer; it does not SSH to a device or run remote commands. Later,
an existing Agent Dispatch/CRE local actor may use **pinned, separately
verified SSH host keys** and explicit operator-approved controls.

## Recommended order: microSD first, optional PXE second

1. Obtain the **official NVIDIA Jetson Nano Developer Kit SD Card Image**
   directly from <https://developer.nvidia.com/embedded/downloads> on
   your local computer. NVIDIA currently lists JetPack 4.6.1 for the Nano
   A02/B01 class. Do not upload the image or original proprietary firmware
   to public GitHub Actions; do not republish it through this kit.
2. Use a **separate, spare** microSD card, preserve your original card,
   stock QSPI/eMMC firmware and stock boot/recovery evidence. First boot
   and **complete NVIDIA's local OEM user setup** if the image has no user.
   The overlay tool **never silently creates a user/password** or assumes
   an unsecured default account. NVIDIA documents release-specific Nano
   QSPI/SD partition coupling; inspect board and release before mixing them.
3. On the owner Linux host, install the stock image on the spare card using
   NVIDIA's official tool. Mount its **rootfs** partition at a local
   directory, such as `/mnt/jetson-stock-root`. Do not pass a block device
   to this script; it accepts a mounted directory only.
4. Put your own **Ed25519 public SSH key** (never its private key) on the
   Linux host and unpack the **public-safe** kit locally. Pick the IP
   address of a LAN computer you control that will receive one-way signed
   presence signals. It must not be the router unless the router is
   actually running the controller. Do not expose the UDP listener to the
   Internet.
5. Run the offline inspection (no changes):
   ```sh
   python3 scripts/provision_stock_root.py \
     --root /mnt/jetson-stock-root \
     --board nano-b01 --user YOUR_EXISTING_STOCK_USERNAME \
     --owner-key /path/to/id_ed25519.pub \
     --beacon bin/jfl-hil-beacon-linux-arm64 \
     --collector scripts/readonly_hil.py \
     --controller-ip CONTROLLER_PRIVATE_LAN_IP \
     --private-host-dir /path/to/new/PRIVATE-ENROLLMENT-DIR
   ```
6. **Only after verifying the root path/card, stock user, backup, network
   and ownership**, repeat the command with
   `--apply --ack I_AUTHORIZE_READONLY_HIL_ENROLLMENT`. The tool adds
   two local systemd sensor units, one bounded timer, a per-card random HMAC
   enrollment key and a public SSH authorization. It **does not** alter
   `/boot/extlinux/extlinux.conf`, replace the kernel/DTB, flash QSPI,
   change your DHCP server, create a login password or enable sshd.
   Existing `sshd` must already be configured/enabled by the owner
   using stock OS procedures; the tool intentionally does not open a
   remote administration service.
7. Save the private host enrollment directory (0600 secret and private
   descriptor) securely on your **local controller**. Its contents must
   never be committed to Git, a public CI artifact or shared in chat.
   Then start a single bounded local observer (replace identifiers with
   those in `enrollment.json`):
   ```sh
   bin/jfl-hil-beacon-linux-amd64 -mode listen \
     -key /path/to/PRIVATE-ENROLLMENT-DIR/enrollment.key \
     -id jfl-nano-your-generated-id \
     -bind CONTROLLER_PRIVATE_LAN_IP:45881 \
     -window 120 \
     -receipt /path/to/PRIVATE-ENROLLMENT-DIR/first-seen.json
   ```
   If the Jetson boots the stock OS, gets Ethernet connectivity and
   the sensor timer starts, the controller records an **HMAC-verified
   presence sensor observation**. It does **not** verify ownership,
   secure boot, physical carrier revision, SSH host-key trust or provide
   authorization for remote commands. An expired/replayed/spoofed packet
   is refused, and receipt files are never overwritten.

## How PXE fits

NVIDIA's archived Jetson Nano L4T guide explicitly documents
U-Boot `bootcmd_pxe`, DHCP, TFTP, `pxelinux.cfg`, `LINUX`, `FDT`,
and `APPEND` in the **Nano** boot stage. That does **not** replace
BootROM, QSPI firmware or the original bootloader. The source-qualified
R15 PXE generator emits `tftp-CANDIDATE-NOT-DEPLOYED/pxelinux.cfg/
JFL-CANDIDATE-NOT-DEFAULT.cfg` and deliberately **does not** create
a live `default` file, a DHCP server or a TFTP listener. It uses a
compiled upstream Nano `p3450-0000` DTB as a *candidate*, **not** a
verified physical A02 or B01 carrier DTB. A local actor may manually
trial this on an isolated test segment after confirming console access,
the real carrier DTB, firmware compatibility, backup and recovery.

**Do not introduce a second DHCP server into the Fritz!Box LAN.**
For later PXE work prefer a dedicated/isolated test VLAN, existing
router DHCP integration when verified, or explicit bootloader `serverip`
and manual U-Boot selection. No automatic network boot before recoverability.

The AGX Xavier is **not** a Nano microSD boot target: its UEFI/PXE and
eMMC boot chain require a separate board-specific plan. NVIDIA's
AGX Xavier Jetson Linux guide documents its separate early eMMC/UEFI and
network boot interfaces.

## Native cloud qualification and limitations

The public workflow exercises a **real Linux/ARM64 compiled Go sensor**
and Linux/AMD64 local-controller program, authenticated loopback UDP,
invalid/replayed HMAC, no-secret receipts, public-destination refusal,
and a **synthetic** Nano rootfs overlay fixture. It also stages exact
source-built GPL Nano Linux/DTB + original minimal initramfs as manual
PXE files. None of this CI uses an owner Jetson, NVIDIA stock SD payload,
actual router, real private enrollment key, QSPI flashing or eMMC.

The original source-built Go PID1 used in the manual PXE candidate does
**not** yet include DHCP/SSH. It is for controlled serial observation,
whereas the **stock-image overlay** uses the existing vendor-compatible
Linux network stack for headless local HIL. The stock-rootfs overlay is
an *on-host image customization recipe*, not a complete NVIDIA bootable
SD-image ZIP. To produce an actual bootable Nano SD card, apply this
overlay to a locally obtained, matching official stock image; only physical
testing can qualify that result. Never call the public candidate image
bootable on a real Nano without native HIL evidence.

### Capability boundaries

`CRE HIL` sensors: read-only board model, compatible SoC, kernel,
OS and block-device *names*, boot ID-local private logs, HMAC-authenticated
local presence.

`CRE HIL` actuators: **none admitted**. No remote root shell,
SSH TOFU, arbitrary controller execution, fuse/flash, bootloader-env writes,
device reboot, firmware migration, unattended credential enrollment,
network scan or public endpoint.

Next gates: independently establish the stock device/cARRIER/QSPI identity,
local authorized SSH host key and owner actor, stock backup/USB-UART recovery,
then a separate bounded read-only remote-control admission under the
existing CRE/VHE/Agent Dispatch authorities.
