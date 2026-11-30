# Retained Tegra PCAS evidence check

`check_retained_pcas.py` is an offline check for the exact hosted Tegra PCAS artifact. It reads the downloaded ZIP without extracting files or launching a process. It requires Python 3.10 or newer and no third-party modules. [Artifact 15396137035](https://github.com/SemperSupra/agent-dispatch/actions/runs/46454859381/artifacts/15396137035) · [GPU DLE custody checkpoint](https://github.com/mark-e-deyoung/ghidra-tools/issues/27#issuecomment-7283818582)

```sh
python3 qualification/cre_gpu_r01/evidence/check_retained_pcas.py /path/to/artifact.zip
PCAS_RETAINED_ARCHIVE=/path/to/artifact.zip python3 -B -m unittest discover -s qualification/cre_gpu_r01/evidence -v
```

The ZIP length and SHA-256 must match the retained identity. The checker independently reconciles the recorded donor, source, build and receipt pins. It checks that staging readbacks agree, every arm differs only by its declared mutation, and the terminal sequence contains the expected guard, result, semaphore and FIFO readbacks. Device stage logs are reconciled separately as ordered model reports. The opt-in-disabled arm has no device stage log. Its output sentinel is observed through QTest.

Each raw stderr tail retained 78 chronological request/reply pairs and a terminal close. Six arms have 151 earlier structured pairs without corresponding raw records. The disabled arm has 147. The report explicitly leaves full-capture loss and alignment between the raw QTest clock and separate model logs unknown. Matching the pinned ZIP demonstrates archive integrity against the specified digest. The archive contains no executable or signed producer attestation, so its binary SHA is reconciled only across the recorded evidence. It provides no live admission or actuation authority.

The CLI emits UTF-8 JSON with LF line endings on all platforms so that a retained report can be hashed and compared across hosts. Use a byte-preserving redirect if saving stdout. `validate_archive` is the custody-bound check used by the CLI. The inner `validate_files` check accepts already-decoded members and reports semantic checks only. Arm observations are attributed to retained archive members. Similar or identical logs do not establish separate execution incarnations.

The test suite exercises the exact archive and synthetic mutations of its retained records. It checks malformed clocks, reversed and duplicate request/reply pairs, unexpected failures, bad stage order, unrelated staging changes, a guard mismatch, and binary/source identity mismatches. The tests that consume the archive run when `PCAS_RETAINED_ARCHIVE` is supplied.
