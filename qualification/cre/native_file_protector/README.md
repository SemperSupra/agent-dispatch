# Native file protector experiment

Run only in an admitted disposable Linux venue with an unprivileged user. The
fixed target is ordinary system tee, not a cooperating application. No sudo,
host policy edits, credentials, real target files, or arbitrary executable
selection. The existing cooperative broker hold/replay fixture is separate.

The launcher installs two Landlock layers: an invariant existing-file
WRITE_FILE/TRUNCATE ceiling permitting only the two designated fixture files,
then an experimental restriction on the protected file. The sentinel remains
denied in every arm. The wrapper creates fresh scratch files for each run;
external strace observes the actual open result and the parent independently
checks all three file contents. A fresh process with a narrowly revised layer
replays the same operation. No held syscall, suspension, checkpoint restore,
general containment, pre-existing descriptor revocation, or network coverage
is claimed. This is not a production sandbox for arbitrary software.

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror launcher.c -o launcher
python3 exercise.py --describe
python3 exercise.py --launcher ./launcher --output receipt.json
python3 audit.py receipt.json
```

The exercise performs read-only capability preflight before running the fixture.
Missing required features yield NOT_RUN; a native/oracle mismatch is FAIL.
Measurements compare three randomized fresh-process blocks with baseline,
deny, and replay policies, all with the invariant ceiling and external trace.
GNU time reports traced process-tree CPU and max RSS; wall time and event bytes
are exploratory, not a throughput or resource envelope. The audit checks
receipt consistency, not a second runtime effect. The intended consumer is the
existing disposable recovery workcell/monitored embodiment qualification;
a live adapter is not yet connected. No separate control service.
