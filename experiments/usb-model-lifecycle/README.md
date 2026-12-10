# Stock virtual USB lifecycle fixture

Purpose: demonstrate repeatable ordinary virtual USB device attachment, detachment,
and reattachment using a stock QEMU USB tablet on a disposable paused machine.

## Run

On Linux with Python 3 and `qemu-system-x86_64` installed:

```sh
python3 experiments/usb-model-lifecycle/verify.py --out usb-model-evidence
```

The fixture uses TCG, no guest execution, no guest disk, no host USB pass-through
and no network interface. It checks initially absent, attached, detached,
reattached and detached again, using two inventory views of the same emulator.
The process must quit successfully without forced cleanup. Missing runtime,
unexpected responses, timeout or mismatched inventory are not a pass.

Evidence: result.json, qmp.jsonl and stderr.txt. The CI job also retains the
installed package/version and source hash. The two inventory views are not
independent physical or guest observations. This experiment does not qualify
USB enumeration by a guest, HID input delivery, USB/IP, physical hardware,
security isolation, or a product release.

Upstream reference: https://www.qemu.org/docs/master/system/devices/usb.html

## Offline inventory regression

Run `python3 experiments/usb-model-lifecycle/test_inventory.py` and repeat with
`python3 -O`. Optionally pass the retained stock lifecycle ZIP as the first
argument to replay its five recorded inventory pairs. The stricter predicate
accepts only the known single-tablet fixture inventory; it is not a general
USB topology parser. Same-emulator observations do not establish guest effects,
port continuity or device incarnation. The changed native harness requires its
own qualification before a new runtime claim.
