# JFL R16 — Local pinned SSH read-only HIL (owner Nano only)

This extends the [R15 public bootstrap kit](../cre_jfl_r15/README.md).
The R15 one-way signed UDP presence message is **not a remote shell**
and does **not** authenticate a physical board's serial, carrier, boot
chain or owner access. A device is eligible for *read-only* SSH only after
it is locally enrolled, has a **unique offline-generated SSH host key**
and the controller has independently retained its exact public key.

## Recommended sequence

First run the R15 local microSD rootfs overlay **on a spare official
owner-obtained Nano stock SD**. Finish the stock OS OEM user setup and
preserve stock/recovery evidence. The overlay creates a private
`PRIVATE-ENROLLMENT-DIR` on your local controller and a matching private
device HMAC key, but it does **not** start or enable sshd.

Before removing the card from the locally mounted rootfs, on the *owner's
Linux computer*, pin that card's SSH host identity. Default mode is a
read-only plan:

```sh
python3 qualification/cre_jfl_r16/pinned_ssh.py pair \
  --root /mnt/jetson-stock-root \
  --controller-dir /path/to/PRIVATE-ENROLLMENT-DIR
```

After reviewing rootfs and ownership, append
`--apply --ack I_AUTHORIZE_LOCAL_HIL_HOSTKEY_PAIRING`. The script
uses an existing private ED25519 SSH host key if present, or generates
one **locally on that one SD card** if absent, and creates the
controller's strict, private `known_hosts` and `hostkey-admission.json`.
It refuses overwrite and mismatched existing host-key material. Do not
clone a card with its host key/secret to a second Jetson; each enrolled
device must get unique identities and evidence.

If the stock OS sshd is not installed, not enabled, or still awaits
first boot setup, complete that via the vendor-supported local
serial/console procedure. This tool intentionally does not install or
start SSH, create an account, open a password or alter the stock
bootloader. A valid host-key pin alone does not prove the SSH service or
device is reachable.

Start the R15 local listener with the per-device HMAC secret and id.
When a signed UDP presence receipt has been saved under the local
private folder, check the planned read-only SSH probe:

```sh
python3 qualification/cre_jfl_r16/pinned_ssh.py probe \
  --controller-dir /path/to/PRIVATE-ENROLLMENT-DIR \
  --presence /path/to/PRIVATE-ENROLLMENT-DIR/first-seen.json \
  --ssh-user YOUR_EXISTING_STOCK_USERNAME \
  --ssh-private-key /path/to/OWNER_PRIVATE_ED25519_KEY \
  --output /path/to/PRIVATE-ENROLLMENT-DIR/hil-first-read.json
```

Then explicitly append `--execute` from your **local authorized
controller**. The script requires exact enrollment and 0600 files,
strict `HostKeyAlias`, `StrictHostKeyChecking=yes`, the pinned
`known_hosts`, non-root SSH key-based authentication and a fixed
read-only Python probe over stdin. It rejects passwords, root, host-key
mismatch, wrong/no HMAC presence, public IP targets, reused outputs,
mismatched SoC/model and unsigned mutation claims. It executes no
arbitrary remote command or privileged action. The private JSON
receipt is 0600 and includes **only non-sensitive** device-tree
model/compatible, kernel release, L4T version and block-device names.

A successful local `probe --execute` is **one independently
host-key-authenticated OS-level read-only observation**, not evidence of
physical ownership, carrier variant, NVIDIA signed boot, QSPI state,
ROM/BPMP firmware recovery, verified backup, restore/rollback, GPU
silicon or authorization to flash, reboot, alter boot environment or
install an agent.

## Public free-tier qualification

`test_pinned_ssh.py` generates a temporary local ED25519 *test* host
key, verifies the exact known_hosts alias and fingerprint, then
mocks the SSH remote program to test the local invocation contract and
adverse decisions. **No actual SSH network host, owner Nano, stock
image, local network, or private enrollment material** is used in
public GitHub Actions. This means full remote native acceptance remains
**NOT_CONNECTED** until an admitted local actor executes the procedure.

Keep the controller/pairing credentials out of Git, chats and public
CI artifacts. Use the existing DLE and CRE/Agent Dispatch workcell as
the local execution authority rather than creating another cloud
controller, scheduler or generic VHE importer.
