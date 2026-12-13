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
    obj = json.loads(fetch(URL))
    children = obj.get("tree", [])
    if obj.get("sha") != TREE or obj.get("truncated", False) or len(children) != 31:
        raise RuntimeError("immutable tree identity/shape changed")
    if any(x.get("type") != "blob" for x in children):
        raise RuntimeError("non-blob subtree member")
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
