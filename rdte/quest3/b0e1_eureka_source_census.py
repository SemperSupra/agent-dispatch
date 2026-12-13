#!/usr/bin/env python3
"""Public-only, byte-verified Quest 3 Eureka DTS source census.
Source inventory, not compiled/production DTB, HIL or hardware model acceptance.
"""
import argparse
import hashlib
import json
import pathlib
import posixpath
import re
import urllib.request

REPO = "facebookincubator/oculus-linux-kernel"
COMMIT = "dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f"
TREE = "e0a13073657bc747409f297dc46efe422e21e790"
DIR = "arch/arm64/boot/dts/oculus/eureka"
RAW = "https://raw.githubusercontent.com/" + REPO + "/" + COMMIT + "/" + DIR + "/"
URL = "https://api.github.com/repos/" + REPO + "/git/trees/" + TREE
# Connector-read exact immutable Git subtree; no unauthenticated API quota at R0.
LOCKED_TREE_MEMBERS = {
  "Makefile": "38c9e57e68206225707d1746a4b241f1b64800fb",
  "eureka-adc.dtsi": "41d4838c8f9721cecc4477f4d3c9a98d3ae312cb",
  "eureka-audio.dtsi": "53672e03d57118fa98108216eaf69ed6c38bf3c7",
  "eureka-base.dtsi": "970ecbf8e5cfaf888cc84677a07e226c3ecc2d01",
  "eureka-camera.dtsi": "e67d090836b97640e75944f98b6019c5466a094d",
  "eureka-dev1-overlay.dts": "adb8d8b2198b748b25b910882c24c5324dcc93ce",
  "eureka-dvt1.0-overlay.dts": "7b0134e391bd4b2f2a25e5be461ba7befbc0ec28",
  "eureka-dvt1.1-overlay.dts": "8218979f73e44bc8ed077e212a892734bcfadb80",
  "eureka-evt0-overlay.dts": "015479c1addc730f15fe5656c192d4cc06eb1aa5",
  "eureka-evt1-overlay.dts": "635ce630e6a9c1065eb9db06f1d435864b028c99",
  "eureka-evt1.5-overlay.dts": "df015440d88993abb137273d454e63f402ab9e41",
  "eureka-evt2.0-overlay.dts": "ee867db531409a8445dd973ef922cc1ccae2a7f2",
  "eureka-evt2.1-overlay.dts": "c3a8668f6811dc9b5ec111c3072f2f07d9a79cde",
  "eureka-evt2.2-overlay.dts": "3f2dcf47949b798e8f294d9c0c592d9a20654d9c",
  "eureka-nonpor-blu-uart-overrides.dtsi": "b27180ee4d0194857e56f5cbcf62c1422aaf226e",
  "eureka-p1.2-overlay.dts": "001506964201f9bf32a8a015eda30e6fea4996a7",
  "eureka-panel-boe.dtsi": "637b072f5bdeee8171e62b26d2905cdc6138c841",
  "eureka-panel-jdi-experimental.dtsi": "c22cbf748fd7d5bcd96ee90a50a779d0afa12c01",
  "eureka-panel-jdi.dtsi": "063a1754698a660ea5a4a6f4effc10ba7c695256",
  "eureka-panel-sharp-experimental.dtsi": "b892ef639fda2020243d8988129a17146a4e1307",
  "eureka-panel-sharp-tokki-h.dtsi": "49d568160860275e71030b092f3b07dcca42527e",
  "eureka-panel-sharp.dtsi": "a139ceb4c0934d7335911847a8be68d89cf02578",
  "eureka-panel.dtsi": "101c05e2a2cd1c2b3cd613a6d96fa8d6caee4885",
  "eureka-pvt1.0-overlay.dts": "7a419a71c3aad9b3da945c736f9085b9f38a0cdf",
  "eureka-pvt1.1-overlay.dts": "facca7feb77c335b7d3ca0b86b6451ab42ef2b35",
  "eureka-regulator.dtsi": "8b0176062c5774f1e9f900a7f3a87766ff7648cf",
  "eureka-santana-manager.dtsi": "293d2dad5f32a71933bbf9f83d3be9076b6b6ea1",
  "eureka-sensorlock.dtsi": "44e3938dab0e1932712a6ea8fdb418067c65e0ca",
  "eureka-sloane-overlay.dts": "5ff32528b4a933f95ee3b42e40d6ee75cf8b8f0f",
  "eureka-thermal.dtsi": "e74679ab2a0e93ef608ab7a1f7034ac698ed0691",
  "eureka.dts": "757975949fae9d5e9a4c65016d0d5fdecc1e0cf9"
}
INC = re.compile(r'#\s*include\s*["<]([^">]+)[">]|/include/\s*"([^"]+)"')
REF = re.compile(r'&([a-zA-Z_][a-zA-Z0-9_]*)')
LABEL = re.compile(r'(?m)^\s*([a-zA-Z_][\w-]*):\s*[\w,-]+(?:@[a-fA-F0-9x]+)?\s*\{')
COMPAT = re.compile(r'\bcompatible\s*=\s*((?:"[^"]+"\s*,?\s*)+);', re.S)
STATUSES = re.compile(r'\bstatus\s*=\s*"([^"]+)"\s*;')


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "quest3-eureka-census"})
    with urllib.request.urlopen(req, timeout=90) as r:
        return r.read()


def blob_sha1(data):
    return hashlib.sha1(("blob %d\0" % len(data)).encode() + data).hexdigest()


def classify(name):
    if name.endswith("-overlay.dts"):
        return "board_revision_overlay_candidate"
    if name == "eureka.dts":
        return "source_board_root"
    if name.endswith(".dtsi"):
        return "included_component_candidate"
    return "build_metadata"


def parse(data, name):
    s = data.decode("utf-8")
    return {"name": name, "category": classify(name),
            "includes": [a or b for a, b in INC.findall(s)],
            "labels": sorted(set(LABEL.findall(s))),
            "references": sorted(set(REF.findall(s))),
            "compatibles": sorted(set(v for group in COMPAT.findall(s)
                                      for v in re.findall(r'"([^"]+)"', group))),
            "statuses": sorted(set(STATUSES.findall(s))),
            "bytes": len(data)}


def edge(name, included, known):
    if not included or included.startswith("/") or "\0" in included:
        raise ValueError("unadmitted include path")
    base = posixpath.normpath(posixpath.join(DIR, name))
    if base != DIR + "/" + name:
        raise ValueError("source escaped fixed tree")
    target = posixpath.normpath(posixpath.join(posixpath.dirname(base), included))
    if target.startswith(DIR + "/"):
        candidate = target[len(DIR) + 1:]
        return {"source": name, "include": included, "candidate": candidate,
                "resolution": "in-scope" if candidate in known else "not-in-fixed-tree"}
    return {"source": name, "include": included, "candidate": target,
            "resolution": "external-source"}


def selftest():
    data = b'#include "part.dtsi"\nlabel_a: example@0 {\ncompatible = "test,device";\nlinks = <&clk_a>;\nstatus = "okay";\n};\n'
    p = parse(data, "example.dts")
    assert p["includes"] == ["part.dtsi"]
    assert p["labels"] == ["label_a"]
    assert p["references"] == ["clk_a"]
    assert p["compatibles"] == ["test,device"]
    assert p["statuses"] == ["okay"]
    assert edge("example.dts", "part.dtsi", {"part.dtsi"})["resolution"] == "in-scope"
    assert edge("example.dts", "../anorak-oculus-base.dtsi", set())["resolution"] == "external-source"
    assert classify("eureka-pvt1.0-overlay.dts") == "board_revision_overlay_candidate"
    assert blob_sha1(data) != blob_sha1(data + b"x")
    refused = 0
    for bad in ("/absolute.dtsi", "", "\x00file"):
        try:
            edge("example.dts", bad, set())
        except ValueError:
            refused += 1
    assert refused == 3
    print(json.dumps({"result": "PASS", "valid_checks": 9,
                      "path_mutations_refused": refused}, sort_keys=True))


def run(out):
    out.mkdir(parents=True, exist_ok=True)
    # Static 31-file identity was independently read from the exact pinned
    # Git tree via authoritative GitHub connector, avoiding public API 403.
    children = [{"path": name, "sha": sha, "type": "blob"}
                for name, sha in LOCKED_TREE_MEMBERS.items()]
    if len(children) != 31:
        raise RuntimeError("immutable locked subtree shape mismatch")
    known = {x["path"] for x in children}
    if "eureka.dts" not in known:
        raise RuntimeError("missing board source root")
    records, edges = [], []
    raw_dir = out / "source"
    raw_dir.mkdir(exist_ok=True)
    for child in sorted(children, key=lambda x: x["path"]):
        name = child["path"]
        if not re.fullmatch(r'[a-zA-Z0-9._-]+', name):
            raise RuntimeError("unadmitted source filename")
        data = fetch(RAW + name)
        sha = blob_sha1(data)
        if sha != child["sha"]:
            raise RuntimeError("raw file failed Git blob SHA check: " + name)
        (raw_dir / name).write_bytes(data)
        item = parse(data, name)
        item["git_blob_sha1"] = sha
        item["sha256"] = hashlib.sha256(data).hexdigest()
        records.append(item)
        edges.extend(edge(name, inc, known) for inc in item["includes"])
    labels = {v for r in records for v in r["labels"]}
    refs = {v for r in records for v in r["references"]}
    stats = {"official_source_commit": COMMIT, "eureka_tree": TREE,
             "verified_files": len(records),
             "revision_overlay_candidates": sum(r["category"] == "board_revision_overlay_candidate" for r in records),
             "direct_include_edges": len(edges),
             "external_or_unresolved_includes": sum(e["resolution"] != "in-scope" for e in edges),
             "candidate_compatible_strings": len({v for r in records for v in r["compatibles"]}),
             "fixed_subtree_unresolved_phandle_labels": len(refs - labels),
             "scope": "regex source inventory, NOT compiled/effective DTB or physical board"}
    (out / "inventory.json").write_text(json.dumps({
        "schema": "quest3.eureka.source_census/1", "stats": stats,
        "files": records, "include_edges": edges,
        "unresolved_phandle_labels_in_fixed_subtree": sorted(refs - labels),
        "limitations": "no macro resolution, overlay application, external include closure or physical board selection"
    }, sort_keys=True, indent=2) + "\n")
    (out / "summary.md").write_text(
        "# Quest 3 Eureka public DTS census\n\n"
        "Pinned official source commit: " + COMMIT + "\n\n"
        "Verified exact tree: " + TREE + "\n\n"
        "File count: " + str(len(records)) + "\n\n"
        "Next dependency: full cpp/dtc include closure, effective overlay build, "
        "production DTB/HIL differential where authorized. This census alone "
        "does not qualify registers, interrupts, clocks, resets or board variants.\n"
    )
    print(json.dumps({"result": "EXECUTED_PASSED", **stats}, sort_keys=True))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("selftest", "run"))
    ap.add_argument("--out", default="out/quest3-eureka-b0e1")
    a = ap.parse_args()
    if a.mode == "selftest":
        selftest()
    else:
        run(pathlib.Path(a.out).resolve())
