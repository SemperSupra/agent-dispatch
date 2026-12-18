"""Offline v2 receiver tests. Synthetic envelope and provider fields only."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import gha_assignment_execute as executor
import gha_assignment_contract as contract
import gha_workload_request as profile
import studio_replay_profile as replay
import verify_gha_assignment_receipt as verifier
import verify_gha_typed_receipt as basic


class StudioTest(unittest.TestCase):
    def setUp(self):
        now = datetime.now(timezone.utc)
        self.doc = dict(schema=contract.SCHEMA, assignment_id='offline-studio-test',
                        nonce='1'*32, source_sha='2'*40, authority_sha256='3'*64,
                        profile_id=profile.STUDIO_PROFILE, profile_sha256=profile.STUDIO_DIGEST,
                        data_class='public-synthetic', max_attempts=1, max_cost_usd=0,
                        issued_at=now.strftime('%Y-%m-%dT%H:%M:%SZ'),
                        expires_at=(now+timedelta(minutes=4)).strftime('%Y-%m-%dT%H:%M:%SZ'))
        self.raw = json.dumps(self.doc)
        self.sha = self.doc['source_sha']
        self.digest = executor.plan(self.raw, self.sha)['assignment_sha256']

    def run_sample(self, attempt='1'):
        with patch.dict(os.environ, {'GITHUB_RUN_ATTEMPT':attempt, 'GITHUB_SHA':self.sha,
                                     'GITHUB_RUN_ID':'1001','RUNNER_ARCH':'X64'}), \
             patch.object(profile.platform, 'machine', return_value='x86_64'), \
             patch.object(profile.platform, 'system', return_value='Linux'):
            return executor.run(self.raw, self.sha, self.digest)

    def verify(self, receipt):
        raw = json.dumps(receipt).encode()
        return verifier.evaluate(assignment_json=self.raw, receipt_bytes=raw,
            trusted_source_sha=self.sha, trusted_run_id='1001', trusted_runner='ubuntu-24.04',
            trusted_receipt_sha256=hashlib.sha256(raw).hexdigest())

    def test_real_node22_reference_and_tamper(self):
        receipt = self.run_sample()
        self.assertTrue(receipt['qualified'], receipt['result'])
        self.assertEqual(self.verify(receipt)['classification'], 'PASS')
        receipt['result']['counts']['idWrong'] = False
        with self.assertRaisesRegex(basic.VerdictError, 'STUDIO_ORACLE_MISMATCH'):
            self.verify(receipt)

    def test_legacy_and_retry_denied(self):
        with self.assertRaisesRegex(profile.Denied,'STUDIO_REQUIRES_TYPED_ASSIGNMENT'):
            profile.run(profile.STUDIO_PATH,profile.STUDIO_DIGEST)
        with self.assertRaisesRegex(profile.Denied,'STUDIO_FIRST_NATIVE_ATTEMPT_REQUIRED'):
            self.run_sample('2')

    def test_envelope_controls(self):
        for changes in [dict(profile_sha256='0'*64),dict(max_cost_usd=1),
                        dict(max_attempts=2),dict(data_class='private')]:
            with self.assertRaises(contract.Denied):
                executor.plan(json.dumps({**self.doc,**changes}),self.sha)

    def test_profile_and_source_drift(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            p=root/profile.STUDIO_PATH
            p.parent.mkdir(parents=True)
            data=(profile.ROOT/profile.STUDIO_PATH).read_bytes()
            p.write_bytes(data+b' ')
            with patch.object(profile,'ROOT',root),patch.object(profile,'REQUEST_DIR',p.parent):
                with self.assertRaisesRegex(profile.Denied,'STUDIO_FIXED_PROFILE_REQUIRED'):
                    profile.plan(profile.STUDIO_PATH)
            (root/'scripts').mkdir()
            (root/'scripts/studio_replay.cjs').write_bytes(b'changed')
            self.assertEqual(replay.execute(root,60)['classification'],'STUDIO_SOURCE_DRIFT')

    def test_wrong_node(self):
        with patch.object(replay.shutil,'which',return_value=None):
            self.assertEqual(self.run_sample()['result']['classification'],'NODE_22_REQUIRED')
