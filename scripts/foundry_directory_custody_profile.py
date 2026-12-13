"""Fixed public Foundry directory custody workload and deterministic receipt."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from toolbelt_timeline_profile import _checkout, _process


PROFILE = "foundry-ioc-directory-custody-v1"
REQUEST = f"requests/gha/{PROFILE}.json"
EVIDENCE = "foundry-directory-custody.json"
SCRATCH = "foundry-directory-custody-fixtures"
CANDIDATE = "77334e6d5320c18e4398f8820b54c9f243eb6732"
PREDECESSOR = "e1fa77ef7d0e233996a64d351b7caf0329df3d05"
TEST_FILE = "tests/test_foundry_operation_journal.py"
TEST_BLOB = "aeef41e14b6b8c0de52c01bf4e4068ffaba3c7b7"
JOURNAL_FILE = "tools/foundry_operation_journal.py"
CANDIDATE_JOURNAL = "0149e7a92fd37f39a73d7d9dda9109fbb3b823ad"
PREDECESSOR_JOURNAL = "d39785ec16f2a67cf31e17885482849b919acca6"
GOLD_EVIDENCE_SHA256 = "42db0fecdec1d612773486fb4954b28e23cfaea57c45ca10c1e03056dd96e6a8"
MAX_EVIDENCE_BYTES = 4096

# These are the exact reviewed #365 controls. The same test bytes are run
# against both trees so the only intentional differential is the implementation.
PROBE = """
import json
from pathlib import Path
import sys
import unittest

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "tests"))
import test_foundry_operation_journal as tests
if Path(tests.jo.__file__).resolve() != (root / "tools/foundry_operation_journal.py").resolve():
    raise RuntimeError("unexpected journal source")

outcomes = {}
class Results(unittest.TestResult):
    def addSuccess(self, test):
        super().addSuccess(test)
        outcomes[test.id().rsplit(".", 1)[-1]] = "PASS"
    def addFailure(self, test, err):
        super().addFailure(test, err)
        outcomes[test.id().rsplit(".", 1)[-1]] = "FAIL:" + err[0].__name__
    def addError(self, test, err):
        super().addError(test, err)
        outcomes[test.id().rsplit(".", 1)[-1]] = "ERROR:" + err[0].__name__

suite = unittest.TestSuite((
    tests.JournalTests("test_create_and_directory_sync_use_the_checked_directory"),
    tests.JournalTests("test_snapshot_uses_the_checked_directory"),
))
result = Results()
suite.run(result)
if result.testsRun != 2 or len(outcomes) != 2:
    raise RuntimeError("incomplete directory custody test set")
print(json.dumps(outcomes))
"""


def fixtures_absent(root: Path) -> bool:
    return not os.path.lexists(root / ".gha-typed" / SCRATCH)


def _compare(directory: Path, deadline: float) -> dict:
    fixtures = directory / "fixtures"
    fixtures.mkdir(mode=0o700)
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "TMPDIR": str(fixtures),
    }
    corrected = directory / "candidate"
    original = directory / "predecessor"
    _checkout(corrected, "truenas-app-foundry", CANDIDATE,
              {TEST_FILE: TEST_BLOB, JOURNAL_FILE: CANDIDATE_JOURNAL}, env=env, deadline=deadline)
    _checkout(original, "truenas-app-foundry", PREDECESSOR,
              {JOURNAL_FILE: PREDECESSOR_JOURNAL}, env=env, deadline=deadline)
    shutil.copyfile(corrected / TEST_FILE, original / TEST_FILE)

    checks = {}
    for mode, flags in (("normal", []), ("optimized", ["-O"])):
        checks[mode] = {}
        for label, checkout in (("candidate", corrected), ("predecessor", original)):
            run = _process(
                [sys.executable, "-I", "-B", *flags, "-c", PROBE, str(checkout)],
                env=env, deadline=deadline, capture=True,
            )
            if any(fixtures.iterdir()):
                raise ValueError("directory custody fixture did not retire")
            checks[mode][label] = json.loads(run.stdout)
    return checks


def execute(root: Path, timeout: int) -> dict:
    output = root / ".gha-typed"
    namespace = output / SCRATCH
    result = {"classification": "FAIL_FOUNDRY_CUSTODY_RUNTIME", "oracle_verified": False}
    try:
        output.mkdir(exist_ok=True)
        namespace.mkdir(mode=0o700)
    except OSError:
        return result
    checks = None
    try:
        with tempfile.TemporaryDirectory(dir=namespace) as directory:
            checks = _compare(Path(directory), time.monotonic() + timeout - 10)
    except subprocess.TimeoutExpired:
        result = {"classification": "FAIL_FOUNDRY_CUSTODY_TIMEOUT", "oracle_verified": False}
    except (OSError, ValueError, subprocess.CalledProcessError):
        pass
    finally:
        try:
            namespace.rmdir()
        except OSError:
            checks = None
            result = {"classification": "FAIL_FOUNDRY_CUSTODY_RETIREMENT", "oracle_verified": False}
    if checks is None:
        return result

    retired = fixtures_absent(root)
    evidence = {
        "schema": "foundry-directory-custody-evidence/v1",
        "candidate_commit": CANDIDATE, "predecessor_commit": PREDECESSOR,
        "test_blob": TEST_BLOB, "candidate_journal_blob": CANDIDATE_JOURNAL,
        "predecessor_journal_blob": PREDECESSOR_JOURNAL, "checks": checks,
        "fixture_retired": retired,
    }
    raw = (json.dumps(evidence, sort_keys=True, indent=2) + "\n").encode()
    try:
        with (output / EVIDENCE).open("xb") as receipt:
            receipt.write(raw)
    except OSError:
        return result
    digest = hashlib.sha256(raw).hexdigest()
    if not retired or digest != GOLD_EVIDENCE_SHA256:
        return {"classification": "FAIL_FOUNDRY_CUSTODY_ORACLE", "oracle_verified": False}
    return {
        "classification": "PASS", "oracle_verified": True, "fixture_retired": True,
        "runtime_evidence_sha256": digest, "foundry_commit": CANDIDATE,
        "predecessor_commit": PREDECESSOR,
    }


if __name__ == "__main__":
    retired = fixtures_absent(Path(__file__).resolve().parents[1])
    print("GHA_FOUNDRY_DIRECTORY_RUNTIME_RETIREMENT=" + ("PASS" if retired else "FAIL"))
    raise SystemExit(0 if retired else 2)
