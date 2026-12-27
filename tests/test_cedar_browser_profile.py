"""Cedar runner tests. No network, Node or browser required."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch, call

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cedar_browser_profile as cedar


class CedarTests(unittest.TestCase):
    def setUp(self):
        self.unit = dict(mode="logic-only", cases=3, sha256=cedar.FIXTURE)
        self.browser = dict(mode="headless-chrome", os="linux", sha256=cedar.FIXTURE,
                            trials=10, elapsedMs=550, status="passed")
        self.outputs = ["v22.24.0", "Google Chrome 158.0.8127.88", json.dumps(self.unit),
                        json.dumps(self.browser)]
        self.enterContext(patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "1", "PRIVATE": "never"}))
        self.enterContext(patch.object(cedar.sys, "platform", "linux"))
        self.uid = self.enterContext(patch.object(cedar.os, "geteuid", create=True, return_value=1000))
        self.which = self.enterContext(patch.object(cedar.shutil, "which", side_effect=lambda n: "/bin/" + n))
        self.conn = self.enterContext(patch.object(cedar.http.client, "HTTPSConnection"))
        self.response = self.conn.return_value.getresponse.return_value
        self.response.status = 200
        self.response.read.return_value = b"example"
        self.run = self.enterContext(patch.object(cedar, "_run"))

    def invoke(self, outputs=None):
        self.run.reset_mock()
        self.run.side_effect = outputs if outputs is not None else self.outputs
        files = dict.fromkeys(cedar.FILES, hashlib.sha256(b"example").hexdigest())
        with patch.object(cedar, "FILES", files):
            return cedar.execute(Path("."), 300)

    def test_exact_run_and_retirement(self):
        result = self.invoke()
        self.assertEqual(result, dict(classification="PASS", oracle_verified=True, fixture_retired=True,
                                      controls=3, trials=10, fixture_sha256=cedar.FIXTURE, elapsed_ms=550,
                                      node_version=self.outputs[0], chrome_version=self.outputs[1]))
        self.assertEqual(self.conn.return_value.request.call_args_list, [
            call("GET", f"/SemperSupra/cedar/{cedar.COMMIT}/browser-smoke/{file}")
            for file in (".gitattributes", "check.cjs", "fixture.html")])
        self.assertEqual([c.args[0] for c in self.run.call_args_list], [
            ["/bin/node", "--version"], ["/bin/google-chrome", "--version"],
            ["/bin/node", "browser-smoke/check.cjs", "--unit"], ["/bin/node", "browser-smoke/check.cjs"]])
        for _, cwd, env, deadline in (c.args for c in self.run.call_args_list):
            self.assertFalse(cwd.exists())
            self.assertEqual(set(env), {"PATH", "HOME", "TMPDIR"})
            self.assertEqual(env["HOME"], env["TMPDIR"])
            self.assertEqual(deadline, self.run.call_args.args[-1])

    def test_redirect_or_changed_bytes_never_run(self):
        self.response.status = 302
        self.assertFalse(self.invoke()["oracle_verified"])
        self.response.read.assert_not_called()
        self.response.status = 200
        self.assertFalse(cedar.execute(Path("."), 300)["oracle_verified"])
        self.run.assert_not_called()

    def test_bad_output(self):
        for index, value in [(0, "v21.1.1"), (1, "Chromium 158.0.0.0"),
                             (2, json.dumps(dict(self.unit, cases=3.0))),
                             (2, json.dumps(dict(self.unit, sha256="0" * 64))),
                             (3, json.dumps(dict(self.browser, trials=9))),
                             (3, json.dumps(dict(self.browser, elapsedMs=True))),
                             (3, json.dumps(dict(self.browser, elapsedMs=300001))),
                             (3, json.dumps(dict(self.browser, extra=True))),
                             (3, '{"trials": 9,' + self.outputs[3][1:]),
                             (3, subprocess.TimeoutExpired("node", 20))]:
            with self.subTest(index=index, value=value):
                outputs = self.outputs.copy()
                outputs[index] = value
                result = self.invoke(outputs)
                self.assertEqual(result, {"classification": "CEDAR_SMOKE_FAILED", "oracle_verified": False})
                self.assertEqual(self.run.call_count, index + 1)
                self.assertFalse(self.run.call_args.args[1].exists())

    def test_reject_stale_profile(self):
        def simulate(argv, cwd, env, deadline):
            if self.run.call_count == 4:
                (cwd / "counter-stale").mkdir()
            return self.outputs[self.run.call_count - 1]
        self.assertFalse(self.invoke(simulate)["oracle_verified"])
        self.assertFalse(self.run.call_args.args[1].exists())

    def test_wrong_attempt_budget_or_user(self):
        with patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "2"}):
            self.assertFalse(self.invoke()["oracle_verified"])
        self.assertFalse(cedar.execute(Path("."), 301)["oracle_verified"])
        self.uid.return_value = 0
        self.assertFalse(self.invoke()["oracle_verified"])
        self.conn.assert_not_called()

    def test_expiry(self):
        with self.assertRaises(TimeoutError):
            cedar._remaining(time.monotonic() - 1)


if __name__ == "__main__":
    unittest.main()
