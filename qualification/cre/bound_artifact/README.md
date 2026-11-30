# Bound artifact protected recovery

Two independent standard hosted Linux workcells compose the existing fixed artifact consumer and retained file-descriptor identity pattern. Both use only the already public original-only R7 artifact and the existing verification and recovery implementation.

- Stale: replace the selected archive with a different regular-file object containing identical bytes before admission; refuse before materialization, independently verify both inputs, explicitly reselect, and run the existing custody consumer.
- Bound: admit the original object, then replace its pathname with distinct equal-length bytes. Read the owned descriptor, verify the staged original digest independently, execute the existing real Docker/QEMU protected recovery consumer, and check original, replacement and staged bytes after execution. Existing consumer checks and scoped retirement remain mandatory.

Run on a disposable Linux amd64 Docker workcell with the fixed historical ZIP and provider metadata: `python3 qualification/cre/bound_artifact/check.py stale ZIP METADATA` or `bound ZIP METADATA`. The historical artifact expires December 14, 2026. Expiry or missing identity fails closed. This is a fixed public experiment, not a generic importer, continuous pathname-current guarantee, hostile-host containment proof or new release. No raw/private target material or provider credentials are involved.
