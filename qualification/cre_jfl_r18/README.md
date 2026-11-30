# JFL R18 — One authorized local HIL watch: authenticated presence to read-only SSH

This is a **one-shot local controller operation**, not a new scheduler,
persistent agent fleet manager, public API, relay tunnel or an assertion
that ChatGPT already has access to your LAN.

After the [R15 Nano stock SD HIL overlay](../cre_jfl_r15/README.md),
[R16 per-device pinned host-key admission](../cre_jfl_r16/README.md)
and optional [R17 owner-stock SD factory](../cre_jfl_r17/README.md)
have been applied **locally**, the Nano's existing stock OS can emit
an R15 HMAC-signed presence signal when Ethernet comes up. R18 runs an
existing R15 source-built Go UDP listener for a bounded window, validates
the private HMAC device ID, then may call **only** the existing R16
strict-hostkey-pinned, non-root, non-password **fixed read-only**
OS-level inventory command.

## One bounded local command, with explicit per-session scope

You must already possess on the trusted **owner-local controller**:
a 0700 `PRIVATE-ENROLLMENT-DIR` with R15 enrollment id/key,
R16 `hostkey-admission.json` and exact pinned `known_hosts`,
an owner SSH private key in mode0600, and the **public source-built**
R15 `jfl-hil-beacon-linux-amd64` executable. Do not pass actual device
serials, firmware, credentials, VPN addresses or keys through ChatGPT.

First, observe only authenticated LAN presence (no SSH):

```sh
python3 qualification/cre_jfl_r18/watch_once.py \
  --controller-dir /private/PRIVATE-ENROLLMENT-DIR \
  --listener /path/to/jfl-hil-beacon-linux-amd64 \
  --bind CONTROLLER_PRIVATE_LAN_IP:45881 \
  --ssh-user EXISTING_STOCK_NONROOT_USERNAME \
  --ssh-private-key /private/id_ed25519 \
  --presence /private/PRIVATE-ENROLLMENT-DIR/first-r18-presence.json \
  --output /private/PRIVATE-ENROLLMENT-DIR/first-r18-ssh.json \
  --window 120
```

This command binds only to an explicit numeric LAN/loopback address.
It listens for at most two minutes; no beacon means **refusal, not
an invented offline/retired result**. It does not change the router's
DHCP, broadcast PXE, open a public endpoint or start remote SSH.

Only after reviewing the private enrollment, host-key fingerprint,
trust policy and local actor authorization, append

`--execute --ack I_AUTHORIZE_ONE_LOCAL_READONLY_HIL_SSH_PROBE`

to enable **one** bounded R16 read-only SSH probe after receiving an
authenticated beacon. It requires an entirely **new pair of private
receipt filenames** every invocation; it will not overwrite evidence.
It refuses missing or mismatched ED25519 known-host pin, insecure local
secret, wrong device identity, invalid/non-private source address,
root user, public/wildcard bind, reused private evidence, unsolicited
SSH permission or cloud-only execution. SSH uses strict host-key
checking and accepts no passwords; a signed UDP beacon **does not**
substitute for SSH key verification.

A successful result yields private 0600 HMAC-presence and optionally
private 0600 strictly-pinned SSH HIL observation records for the exact
existing device. The OS/SoC model, kernel, L4T and block-device names
do **not** establish physical ownership, QSPI state, carrier revision,
recoverability, signed boot, completed MVP or hardware mutation rights.
The tool has no flash, fuse, bootloader, reboot or arbitrary shell
interface.

A local Agent Dispatch/CRE actor could invoke this one-shot
operation and reconcile its *sanitized* result into the private
[Jetson DLE #26](https://github.com/mark-e-deyoung/ghidra-tools/issues/26).
Use the **existing** actor/executor workcell for any future recurring
invocation; do not add a separate daemon or second scheduler.

## Public runner qualification versus real HIL

R18 public CI runs the exact original Go R15 signed UDP listener and
sender on **localhost** with ephemeral 0600 test enrollment keys;
it checks a real HMAC-authenticated positive, an actual wrong-key
packet rejected with a bounded timeout, a no-SSH presence-only arm,
and negative ref/identity/bind/approval controls. It generates
ephemeral SSH host keys with R16's real offline pair code but
**mocks all SSH network operations**. No real Nano, FRITZ!Box, home
network, private credentials, NVIDIA proprietary binaries or flash
is used. **Native Go localhost presence does not prove a physical
Nano ever connected.**

The boot path itself remains distinct: R15 PXE candidates require
a suitable existing U-Boot/stock boot chain and explicitly admitted
TFTP infrastructure; R17 owner-stock microSD image factory is an
owner-local helper that still needs an actual owner-acquired stock image,
initial user, compatible real card, serial/recovery and live acceptance.
This controller cannot make uninitialized bare hardware PXE boot
automatically when no working bootloader exists.
