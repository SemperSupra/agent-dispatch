# R13 actual SD8887 code-entry address normalization hypothesis

R11 confirmed genuine Marvell downloader records in all three pinned SD8887 public firmware versions. R12 executed each first ARM LDR-PC reset-vector instruction and found that **pre-split type-6 groups loaded at `0xA0000000` encode low reset PCs**, whereas after-split groups and older p5 start at 0. Under the raw pre-split loader address, the next PC is unmapped.

This experiment tests the historically documented Marvell loader normalization from `x0rloser/ps4_wifi_bt/fw_to_elf.py`: a record with top nibble `A` is mapped to CPU-local address with that nibble cleared. Every actual record payload is still checked against its immutable NXP public firmware version and mapped only to its own pages.

A **paired negative** executes each pre-split vector without normalization, requiring a real fetch-unmapped error at the encoded target. A positive requires actual Unicorn `UC_HOOK_CODE` witnesses at both the vector and encoded reset target. Code loaded from the real firmware is not changed. Other chip revisions/regions are never silently normalized.

Acceptance is **two code fetch observations**, not complete firmware/BT/WLAN ISA, RTOS entry, task scheduling, host commands, or device virtualization. No physical radio/flash/calibration. Do not use normalized addresses to infer OEM WRT firmware identity without an exact stock blob hash.
