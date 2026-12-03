#!/usr/bin/env python3
"""Build pinned envydis and check original MaxAs fixtures on Linux."""

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile


ENVYTOOLS = "f102b82381f3f11cee113d16374c87091db039d9"
MAXAS = "54eda7af086a46c9dae1688b691968235d560164"

CASES = (
    ("IADD R1, R2, R3;", "5c10000000370201", "iadd $r1 $r2 $r3"),
    ("@P0 IADD R1, R2, R3;", "5c10000000300201", "$p0 iadd $r1 $r2 $r3"),
    ("IADD.SAT R1, R2, R3;", "5c14000000370201", "iadd sat $r1 $r2 $r3"),
    ("IADD.X R1, R2, R3;", "5c10080000370201", "iadd x $r1 $r2 $r3"),
    ("IADD R1.CC, R2, R3;", "5c10800000370201", "iadd cc $r1 $r2 $r3"),
    ("IADD R1, R2, 0x2;", "3810000000270201", "iadd $r1 $r2 0x2"),
)


def fetch(url, path, expected_digest):
    subprocess.run(["curl", "-fsSL", "--max-time", "60", url, "-o", path], check=True)
    actual_digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual_digest != expected_digest:
        raise ValueError(f"source digest mismatch for {path.name}: {actual_digest}")


def main():
    with tempfile.TemporaryDirectory(prefix="maxwell-encoding-") as directory:
        root = Path(directory)
        archive = root / "envytools.tar.gz"
        fetch(f"https://codeload.github.com/envytools/envytools/tar.gz/{ENVYTOOLS}", archive,
              "fed49495308b034c6a72893e3a472d6b98b7eb2ffd0b5738c26014d560b96ccc")
        with tarfile.open(archive) as source:
            source.extractall(root, filter="data")
        tree = root / f"envytools-{ENVYTOOLS}"
        decoder = root / "envydis"
        sources = sorted(path for path in (tree / "envydis").glob("*.c") if path.name != "envyas.c")
        sources += sorted((tree / "util").glob("*.c"))
        sources += [tree / "easm" / name for name in ("easm.c", "easm_print.c", "easm_xfrm.c")]
        subprocess.run([
            "gcc", "-O2", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-I", tree / "include", *sources, "-o", decoder,
        ], check=True, timeout=120)

        grammar = root / "MaxAs" / "MaxAsGrammar.pm"
        grammar.parent.mkdir()
        fetch(f"https://raw.githubusercontent.com/NervanaSystems/maxas/{MAXAS}/lib/MaxAs/MaxAsGrammar.pm",
              grammar, "ce46d5b175dde4e99d99c557d5f47d54042caf08015c5c25dd8631818c0236a0")
        words = subprocess.check_output([
            "perl", "-I", root, "-MMaxAs::MaxAsGrammar", "-e", """
for my $line (@ARGV) {
    my @matches = grep { defined parseInstruct($line, $_) } @{$grammar{IADD}};
    die "expected one assembly match for $line" unless @matches == 1;
    my ($word) = genCode("IADD", $matches[0], parseInstruct($line, $matches[0]), 0);
    printf "%016x\\n", $word;
}
""", *(assembly for assembly, _, _ in CASES),
        ], text=True, timeout=15).splitlines()

        bundle = root / "bundle.bin"
        observations = []
        for (assembly, expected_word, expected_decode), word in zip(CASES, words, strict=True):
            if word != expected_word:
                raise ValueError(f"{assembly}: expected word {expected_word}, got {word}")
            encoded = int(word, 16)
            bundle.write_bytes(struct.pack("<4Q", 0, encoded, encoded, encoded))
            lines = subprocess.check_output([
                decoder, "-m", "gm107", "-i", "-n", bundle,
            ], text=True, timeout=15).splitlines()
            decoded = [" ".join(line.split()[3:]) for line in lines if line.startswith("00000008:")]
            if decoded != [expected_decode]:
                raise ValueError(f"{word}: expected {expected_decode}, got {decoded}")
            observations.append({"assembly": assembly, "word": word, "decoded": decoded[0]})

    print(json.dumps({"scope": "assembly and disassembly", "maxas": MAXAS,
                      "envytools": ENVYTOOLS, "observations": observations}, indent=2))


if __name__ == "__main__":
    main()
