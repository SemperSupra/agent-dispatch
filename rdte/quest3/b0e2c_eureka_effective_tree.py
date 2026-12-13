#!/usr/bin/env python3
"""B0-E2C: source-exact native Eureka root + 13 overlays; no hardware claim.

Public GPL Meta kernel source only. Exact historical B0-E2B2 root compiler
is imported from parent #1572, never silently rewritten or re-qualified here.
An overlay failure is evidence, not proof of hardware incompatibility.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

PIN = "dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f"
ROOT_SHA = "3a2d0102f9ae1c0daf434a9d6e7940c90bb64fc2f71c277d87671d10d7a319e1"
REL = "arch/arm64/boot/dts/oculus/eureka"
SOURCE_BLOBS = {
    "eureka-dev1-overlay.dts": "adb8d8b2198b748b25b910882c24c5324dcc93ce",
    "eureka-dvt1.0-overlay.dts": "7b0134e391bd4b2f2a25e5be461ba7befbc0ec28",
    "eureka-dvt1.1-overlay.dts": "8218979f73e44bc8ed077e212a892734bcfadb80",
    "eureka-evt0-overlay.dts": "015479c1addc730f15fe5656c192d4cc06eb1aa5",
    "eureka-evt1-overlay.dts": "635ce630e6a9c1065eb9db06f1d435864b028c99",
    "eureka-evt1.5-overlay.dts": "df015440d88993abb137273d454e63f402ab9e41",
    "eureka-evt2.0-overlay.dts": "ee867db531409a8445dd973ef922cc1ccae2a7f2",
    "eureka-evt2.1-overlay.dts": "c3a8668f6811dc9b5ec111c3072f2f07d9a79cde",
    "eureka-evt2.2-overlay.dts": "3f2dcf47949b798e8f294d9c0c592d9a20654d9c",
    "eureka-p1.2-overlay.dts": "001506964201f9bf32a8a015eda30e6fea4996a7",
    "eureka-pvt1.0-overlay.dts": "7a419a71c3aad9b3da945c736f9085b9f38a0cdf",
    "eureka-pvt1.1-overlay.dts": "facca7feb77c335b7d3ca0b86b6451ab42ef2b35",
    "eureka-sloane-overlay.dts": "5ff32528b4a933f95ee3b42e40d6ee75cf8b8f0f",
}
WITH_INCLUDES = {
    "eureka-dev1-overlay.dts", "eureka-evt0-overlay.dts",
    "eureka-evt1-overlay.dts", "eureka-evt1.5-overlay.dts",
    "eureka-p1.2-overlay.dts",
}
BOARD_RE = re.compile(r'\bqcom,board-id\s*=\s*<\s*(0x[0-9A-Fa-f]+|\d+)\s+(0x[0-9A-Fa-f]+|\d+)\s*>\s*;')
MODEL_RE = re.compile(r'\bmodel\s*=\s*"([^"]+)"\s*;')
COMPAT_RE = re.compile(r'\bcompatible\s*=\s*((?:"[^"]+"\s*,?\s*)+);')

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def blob(raw):
    return hashlib.sha1(("blob %d\0" % len(raw)).encode() + raw).hexdigest()

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def admitted_overlay(name, raw, locks=SOURCE_BLOBS):
    require(name in locks and isinstance(raw, bytes), "unknown or nonbytes original")
    require(blob(raw) == locks[name], "original Meta Git blob mismatch: " + name)
    text = raw.decode("utf-8")
    require(text.startswith("// SPDX-License-Identifier: GPL-2.0\n"), "GPL original marker missing")
    require(text.count("/plugin/;") == text.count("/dts-v1/;") == 1, "not original plugin")
    direct = re.findall(r'#\s*include\s*[<"]([^">]+)[">]', text)
    expected = ["eureka-nonpor-blu-uart-overrides.dtsi"] + (
        ["dt-bindings/clock/qcom,camcc-anorak.h"] if name == "eureka-dev1-overlay.dts" else []
    ) if name in WITH_INCLUDES else []
    require(sorted(direct) == sorted(expected) and "/include/" not in text,
            "unapproved external include closure: " + name)
    m, b, c = MODEL_RE.findall(text), BOARD_RE.findall(text), COMPAT_RE.findall(text)
    require(len(m) == len(b) == len(c) == 1, "model/board/compat ambiguous")
    return {"source": name, "original_git_blob_sha1": locks[name], "source_sha256": sha(raw),
            "model": m[0], "board_id": [int(v, 0) for v in b[0]],
            "compatible": re.findall(r'"([^"]+)"', c[0]), "direct_includes": direct}

def fdt_properties(raw):
    """Independent, bounded read-only FDT wire parser; no libfdt self-attestation."""
    require(isinstance(raw, bytes) and 40 <= len(raw) <= 8_000_000, "FDT size")
    h = struct.unpack_from(">10I", raw)
    magic, total, start, strings_at, _, version, last, _, strings_len, struct_len = h
    require(magic == 0xd00dfeed and total == len(raw), "FDT magic/total")
    require(version >= 16 and last <= version and start >= 40, "FDT version/offset")
    require(struct_len > 0 and strings_at + strings_len <= total and start + struct_len <= total,
            "FDT section bounds")
    strings = raw[strings_at: strings_at + strings_len]
    end = start + struct_len
    pos = start
    stack, values = [], {}
    done = False
    while pos + 4 <= end:
        token = struct.unpack_from(">I", raw, pos)[0]
        pos += 4
        if token == 1:
            stop = raw.find(b"\0", pos, end)
            require(stop >= 0, "unterminated FDT node")
            name = raw[pos:stop].decode("utf-8")
            pos = (stop + 4) & ~3
            stack.append(("/" if not stack else stack[-1].rstrip("/") + "/") + name)
        elif token == 2:
            require(bool(stack), "unbalanced FDT end node")
            stack.pop()
        elif token == 3:
            require(bool(stack) and pos + 8 <= end, "orphan FDT property")
            length, nameoff = struct.unpack_from(">II", raw, pos)
            pos += 8
            require(nameoff < strings_len and pos + length <= end, "FDT property bounds")
            stop = strings.find(b"\0", nameoff)
            require(stop >= 0, "unterminated FDT property name")
            name = strings[nameoff:stop].decode("utf-8")
            key = (stack[-1], name)
            require(key not in values, "duplicate FDT property")
            values[key] = raw[pos:pos + length]
            pos = (pos + length + 3) & ~3
        elif token == 4:
            continue
        elif token == 9:
            require(not stack, "unfinished FDT nodes")
            done = True
            break
        else:
            raise ValueError("unrecognized FDT wire token " + str(token))
    require(done, "missing FDT end token")
    return values

def fdt_strings(props, key):
    raw = props[key]
    require(raw.endswith(b"\0"), "FDT string unterminated")
    return [x.decode("utf-8") for x in raw[:-1].split(b"\0")]

def fdt_board(props):
    raw = props[("/", "qcom,board-id")]
    require(len(raw) == 8, "two-cell board ID changed")
    return list(struct.unpack(">II", raw))

def command(argv, *, cwd=None, timeout=90, log=None, allow_failure=False):
    p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout)
    if log is not None:
        Path(str(log) + ".stdout").write_bytes(p.stdout)
        Path(str(log) + ".stderr").write_bytes(p.stderr)
        Path(str(log) + ".returncode").write_text(str(p.returncode) + "\n")
    if p.returncode and not allow_failure:
        raise RuntimeError("native command failed: " + repr(argv[:6]) + " " +
                           p.stderr.decode("utf-8", "replace")[-1400:])
    return p

def variant_delta(before, after):
    ignored = ("/__symbols__", "/__fixups__", "/__local_fixups__")
    def keep(key):
        return not any(key[0] == p or key[0].startswith(p + "/") for p in ignored)
    changes = []
    for path, prop in sorted(set(before) | set(after)):
        if not keep((path, prop)) or before.get((path, prop)) == after.get((path, prop)):
            continue
        kind = "added" if (path, prop) not in before else (
            "removed" if (path, prop) not in after else "changed")
        changes.append({"path": path, "property": prop, "kind": kind,
                        "before": sha(before[(path, prop)]) if (path, prop) in before else None,
                        "after": sha(after[(path, prop)]) if (path, prop) in after else None})
    return changes

def selftest():
    s = (b'// SPDX-License-Identifier: GPL-2.0\n/dts-v1/;\n/plugin/;\n'
         b'/ { model = "Eureka (Sample)"; compatible = "qcom,anorak", "oculus,eureka";'
         b' qcom,board-id = <0x40 0>; };\n')
    locks = {"sample.dts": blob(s)}
    require(admitted_overlay("sample.dts", s, locks)["board_id"] == [64, 0], "positive admission")
    bad = [("sample.dts", s + b" "), ("sample.dts", s[:-1]),
           ("wrong.dts", s), ("sample.dts", s.replace(b"/plugin/;", b"/plug-in/;")),
           ("sample.dts", s.replace(b"0x40", b"0x41")),
           ("sample.dts", s.replace(b"GPL-2.0", b"private")),
           ("sample.dts", s.replace(b"model = ", b"label = ")),
           ("sample.dts", s.replace(b"compatible = ", b"compat = "))]
    refused = 0
    for name, data in bad:
        try:
            admitted_overlay(name, data, locks)
        except ValueError:
            refused += 1
        else:
            raise AssertionError("altered source admitted")
    invalid_fdts = [b"", b"bad", bytes.fromhex("d00dfeed") + b"\0"*36]
    for data in invalid_fdts:
        try:
            fdt_properties(data)
        except ValueError:
            refused += 1
        else:
            raise AssertionError("altered FDT admitted")
    require(refused == 11 and len(SOURCE_BLOBS) == 13, "negative oracle coverage")
    print(json.dumps({"result": "PASS", "offline_mutation_refusals": refused,
                      "scope": "source-admission/FDT-parser only"}, sort_keys=True))

def native(source, root_out, out):
    require(not out.exists(), "refuse to overwrite original evidence")
    out.mkdir(parents=True)
    state = {"schema": "quest3.eureka.b0e2c.effective_tree/1", "result": "NOT_ACCEPTED",
             "source_commit": PIN, "source_class": "public GPL Meta source-derived only",
             "root_source_sha256": ROOT_SHA, "variants": [],
             "excluded_claims": ["production/physical Quest board", "board-variant selection",
                                 "native Eureka QEMU machine", "Horizon OS boot",
                                 "live kernel driver/interrupt/DMA/accelerator behavior"]}
    def persist():
        (out / "manifest.json").write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    persist()
    try:
        require(command(["git", "rev-parse", "HEAD"], cwd=source).stdout.decode().strip() == PIN,
                "source checkout is not exact official Meta commit")
        raw_root = (root_out / "eureka.dtb").read_bytes()
        manifest = json.loads((root_out / "manifest.json").read_text())
        require(sha(raw_root) == ROOT_SHA and
                manifest["native_dtb_sha256"] == ROOT_SHA and
                manifest["result"] == "EXECUTED_PASSED" and manifest["source_commit"] == PIN,
                "parent B0-E2B2 root receipt or exact original bytes mismatch")
        base = fdt_properties(raw_root)
        require(fdt_strings(base, ("/", "model")) == ["Eureka"] and
                fdt_strings(base, ("/", "compatible")) == ["qcom,anorak", "oculus,eureka"] and
                fdt_board(base) == [0x40, 0], "source root metadata changed")
        base_labels = {key[1] for key in base if key[0] == "/__symbols__"}
        require("wlan" in base_labels and len(base_labels) > 4,
                "root dynamic symbol table missing/unqualified")
        (out / "root-labels.json").write_text(json.dumps(sorted(base_labels), indent=2) + "\n")
        source_dir = source / REL
        aliases = {}
        unknown = []
        applied = 0
        for name in sorted(SOURCE_BLOBS):
            original_path = source_dir / name
            original = original_path.read_bytes()
            meta = admitted_overlay(name, original)
            gitid = command(["git", "rev-parse", "HEAD:" + REL + "/" + name],
                            cwd=source).stdout.decode().strip()
            require(gitid == meta["original_git_blob_sha1"],
                    "Git tree path does not match original source: " + name)
            aliases.setdefault(tuple(meta["board_id"]), []).append(name)
            stem = name.removesuffix(".dts")
            pp = out / (stem + ".pp.dts")
            dtbo = out / (stem + ".dtbo")
            cpp = command(["cpp", "-P", "-nostdinc", "-undef", "-D__DTS__",
                           "-x", "assembler-with-cpp", "-I", str(source / "include"),
                           "-I", str(source / "arch/arm64/boot/dts/oculus"),
                           "-I", str(source_dir), str(original_path)],
                          timeout=90, log=out / (stem + ".cpp"))
            pp.write_bytes(cpp.stdout)
            command(["dtc", "-@", "-I", "dts", "-O", "dtb", "-o",
                     str(dtbo), str(pp)], timeout=90, log=out / (stem + ".dtc"))
            raw_dtbo = dtbo.read_bytes()
            props = fdt_properties(raw_dtbo)
            require(fdt_strings(props, ("/", "model")) == [meta["model"]] and
                    fdt_strings(props, ("/", "compatible")) == meta["compatible"] and
                    fdt_board(props) == meta["board_id"],
                    "compiled DTBO differs from original source metadata: " + name)
            fixups = {key[1] for key in props if key[0] == "/__fixups__"}
            missing = sorted(fixups - base_labels)
            applied_path = out / (stem + ".effective.dtb")
            result = command(["fdtoverlay", "-i", str(root_out / "eureka.dtb"),
                              "-o", str(applied_path), str(dtbo)],
                             timeout=60, allow_failure=True, log=out / (stem + ".fdtoverlay"))
            rec = {**meta, "dtbo_sha256": sha(raw_dtbo),
                   "native_returncode": result.returncode, "fixup_count": len(fixups),
                   "missing_base_symbols": missing}
            if result.returncode == 0:
                require(not missing, "overlay applied despite absent base symbols")
                effective_bytes = applied_path.read_bytes()
                effective = fdt_properties(effective_bytes)
                # Original standalone DTBO root model/compat/board are selector
                # metadata. libfdt applies fragment targets, not these root
                # attributes; never misreport a source variant as live hardware.
                effective_root = {
                    "model": fdt_strings(effective, ("/", "model"))[0],
                    "compatible": fdt_strings(effective, ("/", "compatible")),
                    "board_id": fdt_board(effective),
                }
                original_root = {
                    "model": fdt_strings(base, ("/", "model"))[0],
                    "compatible": fdt_strings(base, ("/", "compatible")),
                    "board_id": fdt_board(base),
                }
                require(effective_root == original_root,
                        "unexpected base-root metadata change outside overlay fragments: " + name)
                rec["original_standalone_selector"] = {
                    "model": meta["model"], "compatible": meta["compatible"],
                    "board_id": meta["board_id"],
                }
                rec["observed_effective_root"] = effective_root
                rec["selector_metadata_not_applied"] = True
                changes = variant_delta(base, effective)
                require(changes and sha(effective_bytes) != ROOT_SHA,
                        "native output lacks independent FDT observable effect")
                rec.update(status="APPLIED_NATIVE", effective_sha256=sha(effective_bytes),
                           property_delta_count=len(changes),
                           property_delta_first_40=changes[:40])
                applied += 1
            else:
                stderr = result.stderr.decode("utf-8", "replace")
                if missing and "FDT_ERR_NOTFOUND" in stderr:
                    rec["status"] = "UNAPPLIED_MISSING_BASE_SYMBOL"
                else:
                    rec["status"] = "UNAPPLIED_NATIVE_UNCLASSIFIED"
                    rec["error_tail"] = stderr[-900:]
                    unknown.append(name)
                applied_path.unlink(missing_ok=True)
            state["variants"].append(rec)
            persist()
            print("B0E2C:%s:%s" % (name, rec["status"]), flush=True)
        require(len(state["variants"]) == 13, "incomplete source overlay cohort")
        # A duplicated original board-id is a source-selection ambiguity, not
        # proof of a Meta hardware defect or an actual retail board variant.
        state["board_id_aliases"] = [
            {"board_id": list(pair), "source_candidates": sorted(names)}
            for pair, names in sorted(aliases.items()) if len(names) > 1
        ]
        state["native_applied_count"] = applied
        state["missing_symbol_count"] = sum(
            r["status"] == "UNAPPLIED_MISSING_BASE_SYMBOL" for r in state["variants"])
        state["unclassified_count"] = len(unknown)
        require(not unknown, "unclassified actual fdtoverlay native failures: " + ", ".join(unknown))
        # Deliberately corrupt one *original* compiled DTBO to qualify native refusal.
        dtbo = next(out.glob("*.dtbo"))
        bad = out / "mutation-corrupt.dtbo"
        mutated = bytearray(dtbo.read_bytes())
        mutated[0] ^= 0x01
        bad.write_bytes(mutated)
        try:
            fdt_properties(bytes(mutated))
        except ValueError:
            pass
        else:
            raise AssertionError("corrupt original FDT was accepted by independent parser")
        neg = command(["fdtoverlay", "-i", str(root_out / "eureka.dtb"),
                       "-o", str(out / "mutation-corrupt.effective.dtb"), str(bad)],
                      allow_failure=True, log=out / "mutation-corrupt")
        require(neg.returncode != 0, "native fdtoverlay accepted corrupted DTBO")
        (out / "mutation-corrupt.effective.dtb").unlink(missing_ok=True)
        state["native_corruption_refused"] = True
        state["result"] = "ALL_13_APPLIED_NATIVE" if applied == 13 else "EXECUTED_PARTIAL_WITH_SYMBOL_GAPS"
        persist()
        print(json.dumps({k: v for k, v in state.items() if k != "variants"}, sort_keys=True))
    except Exception as exc:
        state["result"] = "NOT_ACCEPTED"
        state["first_failure"] = type(exc).__name__ + ": " + str(exc)
        persist()
        print(json.dumps({"result": "NOT_ACCEPTED", "first_failure": state["first_failure"]},
                         sort_keys=True), file=sys.stderr)
        raise

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["selftest", "native"])
    p.add_argument("--source", type=Path)
    p.add_argument("--root-out", type=Path)
    p.add_argument("--out", type=Path, default=Path("out/quest3-b0e2c"))
    a = p.parse_args()
    if a.mode == "selftest":
        selftest()
    else:
        if not a.source or not a.root_out:
            p.error("--source and --root-out are required for native")
        native(a.source.resolve(), a.root_out.resolve(), a.out.resolve())
