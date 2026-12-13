"""Fixed public exchange fixture. This does not connect a live CRE service."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent


def run(*args, timeout=25):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=timeout).stdout


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Exchange:
    def __init__(self, artifact, session, location):
        self.artifact = artifact
        self.session = session
        self.location = location
        self.revision = 1
        self.history = {}
        self.effects = 0

    def submit(self, request, observe):
        key = request["request_id"]
        if key in self.history:
            old, result = self.history[key]
            return result if request == old else {"status": "REFUSED", "reason": "request_conflict"}
        if request["artifact_sha256"] != self.artifact:
            return {"status": "REFUSED", "reason": "artifact_mismatch"}
        if request["revision"] != self.revision:
            return {"status": "REFUSED", "reason": "stale_revision"}
        if request["session_id"] != self.session:
            return {"status": "REFUSED", "reason": "session_mismatch"}
        if request["location"] != self.location:
            return {"status": "REFUSED", "reason": "location_mismatch"}
        observation = observe()
        self.effects += 1
        self.revision += 1
        result = {"schema": "cre.external-tool-rep/1", "status": "OBSERVED",
                  "receipt_id": key, "artifact_sha256": self.artifact,
                  "session_id": self.session, "location": self.location,
                  "observed_revision": self.revision, **observation}
        self.history[key] = (dict(request), result)
        return result


def exchange(artifact, key, location, action):
    session = "fixed-" + key
    broker = Exchange(artifact, session, location)
    request = {"request_id": key, "artifact_sha256": artifact, "revision": 1,
               "session_id": session, "location": location}
    assert broker.submit({**request, "artifact_sha256": "0" * 64}, action)["reason"] == "artifact_mismatch"
    assert broker.submit({**request, "revision": 0}, action)["reason"] == "stale_revision"
    assert broker.submit({**request, "session_id": "replacement"}, action)["reason"] == "session_mismatch"
    assert broker.submit({**request, "location": {"namespace": "wrong"}}, action)["reason"] == "location_mismatch"
    assert broker.effects == 0
    first = broker.submit(request, action)
    assert broker.submit(dict(request), action) == first
    assert broker.submit({**request, "revision": 2}, action)["reason"] == "request_conflict"
    assert broker.effects == 1
    return {**first, "fixture_checks": {"artifact_refused": True, "stale_refused": True,
                                       "session_refused": True, "location_refused": True,
                                       "lost_reply_replayed": True, "effects": broker.effects}}


def native(out, variant):
    binary = out / ("fixture-" + variant)
    run("gcc", "-" + variant, "-g", "-fno-pie", "-no-pie", "-o", str(binary), str(HERE / "fixture.c"))
    symbols = run("nm", "--defined-only", str(binary))
    match = re.search(r"^([0-9a-f]+) T fixture_target$", symbols, re.M)
    assert match, symbols
    return binary, int(match[1], 16)


def ghidra(out):
    home = Path(os.environ["GHIDRA_HOME"])
    for variant in ("O0", "O2"):
        arm = out / variant
        arm.mkdir()
        binary, entry = native(arm, variant)
        artifact = digest(binary)
        project = arm / "project"
        project.mkdir()
        options = [str(home / "support/analyzeHeadless"), str(project), "fixture"]
        scripts = ["-scriptPath", str(HERE), "-max-cpu", "2", "-analysisTimeoutPerFile", "60"]
        export = arm / "ghidra.json"
        run(*options, "-import", str(binary), *scripts, "-postScript",
            "ReversingExportFunctions.java", str(export), timeout=160)
        assert export.stat().st_size <= 2_097_152
        symbols = json.loads(export.read_bytes())
        base = int(symbols["image_base"])
        candidates = [x for x in symbols["functions"] if x["name"] == "fixture_target"]
        assert len(candidates) == 1 and int(candidates[0]["entry"]) == entry and entry >= base
        def observe():
            trace = run("gdb", "--nx", "--batch", "--return-child-result", str(binary),
                        "-ex", "set disable-randomization off",
                        "-ex", f"break *0x{entry:x}", "-ex", "run",
                        "-ex", r'printf "OBSERVED_PC=%p\n", $pc', "-ex", "continue")
            (arm / "gdb.txt").write_text(trace)
            pc = re.search(r"OBSERVED_PC=(0x[0-9a-f]+)", trace)
            assert pc and int(pc[1], 16) == entry and "credit=7" in trace
            assert run(str(binary), "3").strip() == "credit=7" and digest(binary) == artifact
            return {"observed_rva": entry - base, "independent_credit": 7}
        location = {"namespace": "elf-rva", "value": int(candidates[0]["entry"]) - base}
        receipt = exchange(artifact, "ghidra-" + variant, location, observe)
        target = arm / "receipt.json"
        save(target, receipt)
        ack = arm / "ghidra-ack.json"
        run(*options, "-process", binary.name, *scripts, "-noanalysis", "-readOnly",
            "-postScript", "VerifyWitness.java", str(target), str(ack), timeout=160)
        observed = json.loads(ack.read_bytes())
        assert observed == {"receipt_id":receipt["receipt_id"], "artifact_sha256":artifact,
                            "session_id":receipt["session_id"], "observed_revision":2,
                            "resolved_rva":entry-base, "function":"fixture_target"}
    save(out / "summary.json", {"status":"PASS", "samples":["O0","O2"],
                               "vantages":["ghidra-static","gdb-native"], "live_cre":False})


def symbolic(out):
    import angr
    import claripy
    binary, entry = native(out, "O0")
    artifact = digest(binary)
    project = angr.Project(str(binary), auto_load_libs=False)
    def observe():
        modeled = {}
        for value in (3, 4):
            symbolic_arg = claripy.BVS("fixture_input", 32)
            state = project.factory.call_state(entry, symbolic_arg, prototype="int fixture_target(int)")
            # Fix the ABI upper bits and frame pointer for this source-known call.
            state.regs.rdi = claripy.ZeroExt(32, symbolic_arg)
            state.regs.rbp = 0
            state.solver.add(symbolic_arg == value)
            sim = project.factory.simgr(state)
            sim.run(n=24)
            assert not sim.active and not sim.errored and len(sim.deadended) == 1
            results = sim.deadended[0].solver.eval_upto(sim.deadended[0].regs.eax, 2)
            assert len(results) == 1, results
            result = results[0]
            concrete = int(run(str(binary), str(value)).strip().removeprefix("credit="))
            assert result == concrete == (7 if value == 3 else 10)
            modeled[str(value)] = {"modeled":result,"concrete":concrete}
        return {"comparison":modeled,"angr_version":angr.__version__}
    save(out / "receipt.json", exchange(artifact, "angr-fixed-call", {"namespace":"elf-va","value":entry}, observe))
    save(out / "summary.json", {"status":"PASS","vantages":["symbolic-model","native-process"],"live_cre":False})


def dex(out):
    java = out / "jvm"
    java.mkdir()
    run("javac", "--release", "8", "-d", str(java), str(HERE / "Fixture.java"))
    package = out / "dex"
    package.mkdir()
    tools = Path(os.environ["ANDROID_HOME"]) / "build-tools/35.0.0"
    run(str(tools / "d8"), "--min-api", "21", "--output", str(package), str(java / "Fixture.class"))
    artifact = digest(package / "classes.dex")
    output = out / "jadx"
    run(os.environ["JADX"], "--no-res", "-d", str(output), str(package / "classes.dex"), timeout=100)
    decompiled = list((output / "sources").rglob("Fixture.java"))
    assert len(decompiled) == 1 and "int credit(int " in decompiled[0].read_text(), decompiled
    dump = run(str(tools / "dexdump"), str(package / "classes.dex"))
    assert "LFixture;" in dump and "'credit'" in dump and "'(I)I'" in dump
    (out / "dexdump.txt").write_text(dump)
    (out / "jadx-method-source.txt").write_text(decompiled[0].read_text())
    def observe():
        actual = [run("java", "-cp", str(java), "Fixture", str(i)).strip() for i in (3,4)]
        assert actual == ["credit=7","credit=10"]
        assert digest(package / "classes.dex") == artifact
        return {"dex_method":"LFixture;->credit(I)I","jvm_results":actual,
                "android_runtime":"NOT_RUN"}
    save(out / "receipt.json", exchange(artifact, "jadx-fixed-method", {"namespace":"dex-method","value":"LFixture;->credit(I)I"}, observe))
    save(out / "summary.json", {"status":"PASS","vantages":["dex-static","jvm-source-control"],"live_cre":False})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("lane", choices=("ghidra","angr","jadx"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir()
    {"ghidra":ghidra,"angr":symbolic,"jadx":dex}[args.lane](args.output.resolve())


if __name__ == "__main__":
    main()
