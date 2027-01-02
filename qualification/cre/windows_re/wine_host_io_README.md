# Bounded Wine host descriptor sensor

`wine_host_io.py` measures completed Linux `read`/`write` returns for the pinned
dos2unix 7.5.7 x64 PE. It independently checks the known input and destination
bytes. The two arms are successful CRLF conversion and an invalid-option
control. The frozen Windows/Wine conformance matrix is unchanged by this probe.

## Invoke

Prerequisites: Linux, Python 3, `strace` with permitted child tracing, the pinned
PE, and an explicitly selected disposable Wine prefix already initialized and
warmed by its owner. Never point this experiment at a user's normal prefix.

```sh
python3 wine_host_io.py --reference package/reference/dos2unix.exe \
  --prefix /absolute/disposable-prefix --outputdir new-host-io-evidence
```

The output directory must be new. The CLI also accepts `WINEPREFIX` when
`--prefix` is omitted. `--wine` and `--strace` select installed tool executables;
their reported versions are retained. The target SHA-256 is fixed in source;
the CLI cannot substitute a different program or corpus. The prefix is not
created, replaced or deleted by this command.

Exit 0 means both fixed arms passed, with complete selected-syscall parsing and
matching independent effects. Exit 1 means `NOT_QUALIFIED`. Invalid inputs exit
2 before target execution. The JSON result and per-arm raw traces/diagnostics
are retained. Timeout, trace/diagnostic cap and launch errors remain evidence
failures in `capture`, rather than silently becoming zero transfers.
Each arm retains its trace filename and disposable fixture path so another
actor can replay the exact path-scoped parse after the fixture is removed.

## Scope and capture health

The parser joins unfinished/resumed calls by host TID, distinguishes positive,
zero and failed returns, and rejects malformed results, missing return records,
and missing observed task termination. It records errno on failed scoped calls.
Unknown or incomplete syntax does not qualify an apparent absence of effects.
Only exact fixture paths and the program's bounded temporary-name pattern count
towards the two-arm measurement. All other traffic remains in the raw trace.
Known `strace -yy` character/block-device annotations are parsed as complete
records and excluded from regular-file fixture byte counts.

The limits are 30 seconds and 4 MiB per trace, plus bounded 1 KiB regular-file
snapshots. Symlink and oversized snapshot replacements are refused. The file
size limit also applies to the traced process; tracing and resource limits may
perturb behavior. Qualification is limited to this fixture and exact runtime.

This observes the traced launch and followed tasks. It does not attribute all
operations to a Windows process, trace every Wine-server action, establish
rename ordering, prove general absence of writes, or establish native Windows
equivalence. A host TID is not a Windows thread identity. There is no claim that
the trace or a participant's final output independently certifies its own truth.

## Tests and public Wine11 execution

```sh
python3 -m unittest -v test_wine_host_io.py
```

The native tests require a successful actual strace preflight. If the execution
venue denies ptrace, they report an explicit skip; parser tests do not replace
native acceptance. `wine_host_io_ci.sh` makes any native skip a failing gate.

The CI entrypoint is intended for the already published instrumented Wine11
candidate, mounted by digest. It checks an unprivileged user, exact mount paths,
fresh prefix and fresh evidence, then prepares an owned Xvfb display and starts
the persistent Wine server before initializing and warming the prefix. Each
preparation command retains its exit status. It runs the actual host tests and
exercises the pinned PE. `/source` and
`/target` must be read-only; only `/evidence` and bounded temporary state are
writable. The outer runner owns network denial, resource limits, container
identity, child-tracing permission and final container retirement. This script
does not grant those controls or qualify a complete WineBot deployment.

The script itself has syntax/static qualification in venues that cannot run
Wine. Actual Wine11 execution remains unqualified until its retained external
runner receipt exists. Its failures must be published along with successes.
