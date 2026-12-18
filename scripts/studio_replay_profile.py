"""One fixed synthetic simulation. No external files, credentials or runtime inputs."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

# Exact reference.cjs from SemperSupra/project-studio @725df70441206a3d805b8ac4ba42017393c661f7.
SOURCE = 'a619c1bd1110c7170982e5020d33b2709365a83569e772624996678fefdb21e1'
COUNTS = {
    'mode': 'reference simulation', 'cells': 36, 'indexWrong': 18, 'idWrong': 0,
    'idStaleOverwrite': 18, 'guardRejected': 27, 'guardSafe': 9,
    'inputUnchanged': 36, 'rowGuardApplied': 18, 'rowGuardRejected': 18,
}


def execute(root: Path, timeout: int) -> dict:
    def failed(reason):
        return {'classification': reason, 'oracle_verified': False}

    fixture = root / 'scripts/studio_replay.cjs'
    if (fixture.is_symlink() or not fixture.is_file() or
            hashlib.sha256(fixture.read_bytes()).hexdigest() != SOURCE):
        return failed('STUDIO_SOURCE_DRIFT')
    node = shutil.which('node')
    if not node:
        return failed('NODE_22_REQUIRED')
    try:
        version = subprocess.run([node, '--version'], env={}, stdin=subprocess.DEVNULL,
                                 capture_output=True, timeout=5, check=True).stdout.strip()
        if not re.fullmatch(rb'v22[.]\d+[.]\d+', version):
            return failed('NODE_22_REQUIRED')
        run = subprocess.run([node, str(fixture)], cwd=root, env={},
                             stdin=subprocess.DEVNULL, capture_output=True,
                             timeout=timeout-5, check=True)
        counts = json.loads(run.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return failed('STUDIO_EXECUTION_FAILED')
    if json.dumps(counts, sort_keys=True) != json.dumps(COUNTS, sort_keys=True):
        return failed('STUDIO_COUNTS_MISMATCH')
    return {'classification': 'PASS', 'oracle_verified': True,
            'source_sha256': SOURCE, 'node_version': version.decode('ascii'),
            'exit_code': run.returncode, 'counts': counts}
