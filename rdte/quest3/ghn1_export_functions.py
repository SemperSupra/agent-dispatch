# Source-known public-only Ghidra headless qualification adapter (NOT production).
# Uses Ghidra's Jython script runtime. This does not connect to QEMU.
#@category CRE.Qualification
import json
import re

args = getScriptArgs()
if args is None or len(args) != 2:
    raise RuntimeError("require explicit output-path and expected source SHA256")
output_path = str(args[0])
expected = str(args[1]).lower()
if not re.match(r"^[0-9a-f]{64}$", expected):
    raise RuntimeError("expected digest must be exact lowercase SHA256")
program = currentProgram
if program is None:
    raise RuntimeError("no loaded Ghidra program")
actual = str(program.getExecutableSHA256()).lower()
if not re.match(r"^[0-9a-f]{64}$", actual) or actual != expected:
    raise RuntimeError("imported Ghidra program does not match exact original bytes")
base = long(program.getImageBase().getOffset())
functions = []
iterator = program.getFunctionManager().getFunctions(True)
while iterator.hasNext():
    f = iterator.next()
    entry = long(f.getEntryPoint().getOffset()) - base
    if entry < 0:
        raise RuntimeError("unsupported negative image RVA")
    ranges = []
    it = f.getBody().getAddressRanges(True)
    while it.hasNext():
        rr = it.next()
        lo = long(rr.getMinAddress().getOffset()) - base
        hi = long(rr.getMaxAddress().getOffset()) - base + 1
        if lo < 0 or hi <= lo:
            raise RuntimeError("invalid or cross-address-space Ghidra interval")
        ranges.append({"start_rva": lo, "end_exclusive_rva": hi})
    if not ranges:
        raise RuntimeError("function with no body ranges")
    functions.append({"name": str(f.getName()),
                      "entry_rva": entry,
                      "ranges": ranges})
if len(functions) == 0:
    raise RuntimeError("no analyzed functions")
record = {
    "schema": "cre.ghidra.source-ranges/1",
    "artifact_sha256": actual,
    "program_name": str(program.getName()),
    "image_base": base,
    "functions": functions,
    "scope": "public synthetic static function intervals, not dynamic QEMU execution",
}
with open(output_path, "w") as out:
    json.dump(record, out, sort_keys=True, indent=2)
print("CRE_GHN1_NATIVE_EXPORT:PASS functions=%d sha256=%s" %
      (len(functions), actual))
