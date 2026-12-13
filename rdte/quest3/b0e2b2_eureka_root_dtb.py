#!/usr/bin/env python3
"""B0-E2B2: source-exact native Eureka root DTB attempt, not Quest hardware acceptance.

Only public GPL Meta kernel code at a pinned commit is consumed.
Do not infer production DTB, revision, effective overlays or device fidelity.
"""
import argparse
import hashlib
import json
import pathlib
import re
import struct
import subprocess
import sys

PIN = "dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f"
ROOT = "arch/arm64/boot/dts/oculus/eureka/eureka.dts"
BASE = "arch/arm64/boot/dts/oculus/eureka/eureka-base.dtsi"
LOCKED = {
    ROOT: "757975949fae9d5e9a4c65016d0d5fdecc1e0cf9",
    BASE: "970ecbf8e5cfaf888cc84677a07e226c3ecc2d01",
}
EXPECTED = {"model": "Eureka",
            "compatible": ["qcom,anorak", "oculus,eureka"],
            "board_id": [0x40, 0]}


def git_blob(data):
    return hashlib.sha1(("blob %d\0" % len(data)).encode() + data).hexdigest()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def admitted_source(root, relative):
    root = root.resolve()
    name = pathlib.PurePosixPath(relative)
    if name.is_absolute() or ".." in name.parts or not relative:
        raise ValueError("unadmitted source path")
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("unavailable/out-of-tree source: " + relative)
    return path


def invoke(argv, cwd, out, tag, check=True):
    p = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, timeout=360)
    (out / (tag + ".stdout")).write_text(p.stdout)
    (out / (tag + ".stderr")).write_text(p.stderr)
    (out / (tag + ".exit")).write_text(str(p.returncode) + "\n")
    if check and p.returncode:
        raise RuntimeError(tag + " returned " + str(p.returncode) +
                           "; original stderr retained; tail=" + p.stderr[-1300:])
    return p.stdout


def require_pinned_source(root, relative):
    p = admitted_source(root, relative)
    raw = p.read_bytes()
    actual = git_blob(raw)
    if relative in LOCKED and actual != LOCKED[relative]:
        raise ValueError("official immutable source identity mismatch: " + relative)
    return {"path": relative, "bytes": len(raw), "git_blob_sha1": actual,
            "sha256": sha(raw)}


def verify_fdt(raw):
    if len(raw) < 80 or raw[:4] != bytes.fromhex("d00dfeed"):
        raise ValueError("missing DTB magic or incomplete FDT")
    reported = struct.unpack_from(">I", raw, 4)[0]
    if reported != len(raw) or reported > 32_000_000:
        raise ValueError("FDT totalsize differs from exact retained bytes")
    return reported


def require_properties(model, compatibles, board):
    if model != EXPECTED["model"] or compatibles != EXPECTED["compatible"] or board != EXPECTED["board_id"]:
        raise ValueError("compiled FDT root identity differs from official eureka.dts")


def dependency_paths(text):
    # The CPP -M output uses line continuations and whitespace-separated source paths.
    body = text.replace("\\\n", " ")
    if ":" not in body:
        raise ValueError("CPP dependency contract missing rule")
    deps = body.split(":", 1)[1].split()
    if len(deps) < 2 or len(deps) != len(set(deps)):
        raise ValueError("missing or duplicate transitive dependencies")
    if ROOT not in deps or BASE not in deps:
        raise ValueError("Eureka root/base absent from CPP dependency closure")
    return sorted(deps)


def canonical_dependency(root, relative):
    # Real upstream kernel symlink: oculus/vendor-base -> ../vendor.
    # Canonicalize compiler-discovered paths, then prove they remain in Git tree.
    if not relative or relative.startswith("/") or "\\0" in relative:
        raise ValueError("unapproved CPP dependency path")
    base = root.resolve()
    target = (base / relative).resolve()
    if not target.is_relative_to(base) or not target.is_file():
        raise ValueError("missing/out-of-tree CPP dependency: " + relative)
    return target.relative_to(base).as_posix()


def selftest():
    valid = b"// SPDX-License-Identifier: GPL-2.0\n"
    assert git_blob(valid) != git_blob(valid + b"\n")
    require_properties("Eureka", ["qcom,anorak", "oculus,eureka"], [0x40, 0])
    fake_fdt = bytes.fromhex("d00dfeed") + struct.pack(">I", 80) + bytes(72)
    assert verify_fdt(fake_fdt) == 80
    refused = 0
    for raw in [b"", b"bad" + fake_fdt[3:], fake_fdt[:-1], fake_fdt + b"x"]:
        try:
            verify_fdt(raw)
        except ValueError:
            refused += 1
    for case in [("Wrong", EXPECTED["compatible"], EXPECTED["board_id"]),
                 ("Eureka", ["oculus,eureka"], EXPECTED["board_id"]),
                 ("Eureka", EXPECTED["compatible"], [0x40, 1])]:
        try:
            require_properties(*case)
        except ValueError:
            refused += 1
    for bad in ["../secret", "/etc/passwd", ""]:
        try:
            admitted_source(pathlib.Path.cwd(), bad)
        except ValueError:
            refused += 1
    for bad in ["none", "a: eureka.dts\n", "a: foo bar\n"]:
        try:
            dependency_paths(bad)
        except ValueError:
            refused += 1
    assert refused == 13, refused
    print(json.dumps({"result": "PASS", "independent_mutation_refusals": refused,
                      "scope": "offline original-source/FDT admission oracle"}, sort_keys=True))


def native(root, out):
    out.mkdir(parents=True, exist_ok=True)
    state = {"schema": "quest3.eureka.b0e2b2.root_dtb/1", "result": "NOT_EXECUTED",
             "source_commit": PIN, "source": "official Meta GPL pinned source",
             "limits": ["not production DTB", "not applied overlays",
                        "not board variant", "not hardware/boot fidelity"]}
    def persist():
        (out / "manifest.json").write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    persist()
    try:
        rev = invoke(["git", "rev-parse", "HEAD"], root, out, "git-head").strip()
        if rev != PIN:
            raise ValueError("checkout commit differs from immutable approved source")
        top = require_pinned_source(root, ROOT)
        base = require_pinned_source(root, BASE)
        state["known_source"] = [top, base]
        persist()
        # CPP transitive closure is distinct from dtc /include/ and overlay application.
        flags = ["-nostdinc", "-undef", "-D__DTS__", "-x", "assembler-with-cpp", "-Iinclude",
                 "-Iarch/arm64/boot/dts/oculus",
                 "-Iarch/arm64/boot/dts/qcom"]
        dep = invoke(["cpp", "-M", "-MT", "eureka.dtb"] + flags + [ROOT],
                     root, out, "cpp-deps")
        paths = dependency_paths(dep)
        verified = []
        for i, relative in enumerate(paths):
            canonical = canonical_dependency(root, relative)
            record = require_pinned_source(root, canonical)
            record["cpp_spelling"] = relative
            committed = invoke(["git", "rev-parse", "HEAD:" + canonical], root,
                               out, "git-object-%04d" % i).strip()
            if committed != record["git_blob_sha1"]:
                raise ValueError("dependency not byte-identical to source Git tree: " + canonical)
            verified.append(record)
        state["cpp_verified_dependency_count"] = len(verified)
        state["cpp_dependencies"] = verified
        persist()
        preprocessed = invoke(["cpp", "-P"] + flags + [ROOT], root, out, "cpp-eureka")
        (out / "eureka.pp.dts").write_text(preprocessed)
        if re.search(r"/include/\s*\"", preprocessed):
            raise ValueError("unresolved dtc /include/ requires separate closure evidence")
        dtb = out / "eureka.dtb"
        invoke(["dtc", "-@", "-I", "dts", "-O", "dtb", "-o",
                str(dtb), str(out / "eureka.pp.dts")], root, out, "native-dtc")
        raw = dtb.read_bytes()
        total = verify_fdt(raw)
        props = {}
        for label, args in [
            ("model", ["-t", "s", "/", "model"]),
            ("compatible", ["-t", "s", "/", "compatible"]),
            ("board", ["-t", "x", "/", "qcom,board-id"])]:
            props[label] = invoke(["fdtget"] + args[:2] + [str(dtb)] + args[2:],
                                  root, out, "fdtget-" + label).split()
        model = " ".join(props["model"])
        board = [int(x, 16) for x in props["board"]]
        require_properties(model, props["compatible"], board)
        state.update(result="EXECUTED_PASSED",
                     native_dtb_sha256=sha(raw), native_dtb_bytes=total,
                     native_model=model, native_compatible=props["compatible"],
                     native_board_id=board)
        persist()
        print(json.dumps({k: v for k, v in state.items() if k != "cpp_dependencies"},
                         sort_keys=True), flush=True)
    except Exception as exc:
        state["result"] = "NOT_ACCEPTED"
        state["first_failure"] = type(exc).__name__ + ": " + str(exc)
        persist()
        print(json.dumps({"result": "NOT_ACCEPTED", "first_failure": state["first_failure"]},
                         sort_keys=True), file=sys.stderr, flush=True)
        raise


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["selftest", "native"])
    p.add_argument("--source", type=pathlib.Path)
    p.add_argument("--out", default="out/quest3-b0e2b2", type=pathlib.Path)
    a = p.parse_args()
    if a.mode == "selftest":
        selftest()
    else:
        if not a.source:
            p.error("--source is required for native")
        native(a.source.resolve(), a.out.resolve())
