#!/usr/bin/env python3
"""Public-safe QEMU AArch64 Linux diagnostics; no target or AOSP claims.

Machine-checkable guest markers and QMP response IDs keep host-reported and
actual-guest observations separate. Python stdlib only.
"""
import argparse
import hashlib
import json
import pathlib
import queue
import re
import socket
import subprocess
import tempfile
import threading
import time

SCOPE = 'B04A2_BEGIN scope=synthetic-linux-full-system version=1'
CASE = re.compile(r'^B04A2_CASE name=(maperr|accerr) code=(\d+) pc=0x([0-9a-f]+) addr=0x([0-9a-f]+) expected=(\d+) status=(PASS|FAIL)$')
PROC = re.compile(r'^B04A2_PROC maps=(\d+) auxv_bytes=(\d+) pagesz=(\d+) status=(PASS|FAIL)$')


def digest(path):
    hasher = hashlib.sha256()
    with open(path, 'rb') as src:
        for chunk in iter(lambda: src.read(1048576), b''):
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_markers(raw):
    lines = [line.strip() for line in raw.splitlines()]
    if lines.count(SCOPE) != 1 or lines.count('B04A2_DONE status=PASS') != 1:
        raise ValueError('missing or duplicate bounded BEGIN/DONE PASS')
    if any(line.startswith('B04A2_') and 'status=FAIL' in line for line in lines):
        raise ValueError('guest explicitly reported failure')
    proc = [PROC.fullmatch(line) for line in lines if line.startswith('B04A2_PROC')]
    if len(proc) != 1 or proc[0] is None:
        raise ValueError('missing or malformed process metadata')
    maps, auxv, pagesz, outcome = proc[0].groups()
    ps = int(pagesz)
    if outcome != 'PASS' or int(maps) <= 0 or int(auxv) < 16 or ps < 4096 or ps & (ps - 1):
        raise ValueError('invalid guest maps/auxv/pagesize evidence')
    records = [CASE.fullmatch(line) for line in lines if line.startswith('B04A2_CASE')]
    if len(records) != 2 or any(record is None for record in records):
        raise ValueError('expected exactly two parseable guest fault observations')
    parsed = {}
    for match in records:
        name, code, pc, addr, expected, status = match.groups()
        if name in parsed:
            raise ValueError('duplicated guest fault case')
        actual_code, intended_code = int(code), int(expected)
        addr_int, pc_int = int(addr, 16), int(pc, 16)
        if status != 'PASS' or pc_int == 0 or actual_code != intended_code:
            raise ValueError('unproven fault handler or mismatch')
        if (name, intended_code) not in [('maperr', 1), ('accerr', 2)]:
            raise ValueError('fault classification contradicts oracle')
        if (name == 'maperr' and addr_int != 0x4000) or (name == 'accerr' and addr_int == 0):
            raise ValueError('fault address contradicts oracle')
        parsed[name] = {'si_code': actual_code, 'pc': hex(pc_int), 'address': hex(addr_int)}
    if set(parsed) != {'maperr', 'accerr'}:
        raise ValueError('missing fault class')
    return {'scoped_qualification': 'synthetic-linux-guest-signals-only',
            'maps': int(maps), 'auxv_bytes': int(auxv), 'pagesz': ps, 'faults': parsed}


def selftest():
    good = '\n'.join([SCOPE,
        'B04A2_PROC maps=24 auxv_bytes=368 pagesz=4096 status=PASS',
        'B04A2_CASE name=maperr code=1 pc=0x1000 addr=0x4000 expected=1 status=PASS',
        'B04A2_CASE name=accerr code=2 pc=0x1000 addr=0x8000 expected=2 status=PASS',
        'B04A2_DONE status=PASS']) + '\n'
    validate_markers(good)
    edits = [
        good.replace('pc=0x1000', 'pc=0x0', 1),
        good.replace('code=1', 'code=2', 1),
        good.replace('addr=0x4000', 'addr=0x0', 1),
        good.replace('code=2', 'code=1', 1),
        good.replace('pagesz=4096', 'pagesz=1023'),
        good.replace('auxv_bytes=368', 'auxv_bytes=0'),
        good.replace('maps=24', 'maps=0'),
        good.replace('status=PASS', 'status=FAIL', 1),
        good.replace('B04A2_DONE status=PASS', ''),
        good.replace('B04A2_BEGIN', 'B04A3_BEGIN'),
        good.replace('scope=synthetic-linux-full-system', 'scope=stock-horizon'),
        good.replace('B04A2_CASE name=accerr', 'B04A2_CASE name=maperr'),
        good.replace('B04A2_CASE name=maperr', 'B04A2_OTHER name=maperr'),
        good + 'B04A2_DONE status=PASS\n',
        good + 'B04A2_CASE name=accerr code=2 pc=0x1000 addr=0x8000 expected=2 status=PASS\n',
        good.replace('expected=2', 'expected=1'),
        good.replace('status=PASS\nB04A2_DONE', 'status=FAIL\nB04A2_DONE'),
    ]
    for i, bad in enumerate(edits):
        try:
            validate_markers(bad)
        except ValueError:
            continue
        raise AssertionError(f'negative mutation {i} incorrectly accepted')
    print('B04A2_VALIDATOR synthetic_positive=1 synthetic_negative=%d status=PASS' % len(edits))


class QMP:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(4.0)
        try:
            self.sock.connect(str(path))
        except OSError:
            self.sock.close()
            raise
        self.infile = self.sock.makefile('rb')
        self.history = []
        self._reply(None)
        self.execute('qmp_capabilities', 'capabilities')

    def _reply(self, ident):
        for _ in range(24):
            raw = self.infile.readline()
            if not raw:
                raise RuntimeError('QMP disconnected')
            event = json.loads(raw)
            self.history.append(event)
            if ident is None and 'QMP' in event:
                return event
            if ident is not None and event.get('id') == ident:
                if 'error' in event or 'return' not in event:
                    raise RuntimeError(f'QMP refused {ident}: {event!r}')
                return event['return']
        raise RuntimeError('QMP did not reply with matching id')

    def execute(self, command, ident):
        self.sock.sendall((json.dumps({'execute': command, 'id': ident}) + '\n').encode())
        return self._reply(ident)

    def close(self):
        self.infile.close()
        self.sock.close()


def run(args):
    out = pathlib.Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    cmd = ['qemu-system-aarch64', '-machine', 'virt', '-cpu', 'cortex-a57',
           '-smp', '1', '-m', '1024', '-accel', 'tcg', '-no-reboot', '-nodefaults',
           '-display', 'none', '-monitor', 'none', '-serial', 'stdio',
           '-kernel', str(pathlib.Path(args.kernel).resolve()),
           '-initrd', str(pathlib.Path(args.initramfs).resolve()),
           '-append', 'console=ttyAMA0 earlycon rdinit=/init loglevel=4']
    raw_lines = []
    output_queue = queue.Queue()
    qmp_log = []
    observed = None
    verdict = 'NOT_EXECUTED_UNCLASSIFIED'
    error = None
    with tempfile.TemporaryDirectory(prefix='q3qmp-') as scratch:
        socket_file = pathlib.Path(scratch) / 'qmp.sock'
        cmd += ['-qmp', f'unix:{socket_file},server=on,wait=off']
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)

        def reader():
            try:
                for line in proc.stdout:
                    raw_lines.append(line)
                    output_queue.put(line)
                    print(line.rstrip(), flush=True)
            finally:
                output_queue.put(None)

        thr = threading.Thread(target=reader, daemon=True)
        thr.start()
        qmp = None
        try:
            deadline = time.monotonic() + args.timeout
            while time.monotonic() < deadline and not socket_file.exists() and proc.poll() is None:
                time.sleep(0.1)
            if not socket_file.exists():
                raise RuntimeError('QMP socket not created')
            # QEMU may create its AF_UNIX pathname before entering listen().
            # Refuse to treat that transient race as guest/runtime failure.
            while True:
                try:
                    qmp = QMP(socket_file)
                    break
                except (ConnectionRefusedError, FileNotFoundError):
                    if time.monotonic() >= deadline or proc.poll() is not None:
                        raise
                    time.sleep(0.1)
            first = qmp.execute('query-status', 'status-before')
            if not first.get('running'):
                raise RuntimeError('QMP guest not running before workload')
            while time.monotonic() < deadline:
                try:
                    line = output_queue.get(timeout=min(1., max(.1, deadline-time.monotonic())))
                except queue.Empty:
                    if proc.poll() is not None:
                        break
                    continue
                if line is None:
                    break
                if 'B04A2_DONE status=' in line:
                    break
            observed = validate_markers(''.join(raw_lines))
            second = qmp.execute('query-status', 'status-after')
            if not second.get('running'):
                raise RuntimeError('QMP guest not running after guest DONE')
            qmp.execute('quit', 'owned-quit')
            proc.wait(timeout=10)
            if proc.returncode != 0:
                raise RuntimeError(f'QMP quit gave nonzero QEMU exit {proc.returncode}')
            verdict = 'EXECUTED_PASSED'
        except Exception as exc:
            error = str(exc)
            if proc.poll() is not None:
                error += f'; qemu_exit={proc.returncode}; uart_tail={''.join(raw_lines)[-250:]!r}'
            verdict = 'EXECUTED_FAILED' if any('B04A2_BEGIN' in x for x in raw_lines) else 'NOT_EXECUTED_UNCLASSIFIED'
        finally:
            if qmp is not None:
                qmp_log = qmp.history
                qmp.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            thr.join(timeout=3)
    (out / 'guest.log').write_text(''.join(raw_lines))
    (out / 'qmp.jsonl').write_text(''.join(json.dumps(e, sort_keys=True) + '\n' for e in qmp_log))
    result = {'schema': 'quest3/b04a2d1/1', 'result': verdict,
              'scope': 'synthetic Debian Linux ARM64 full-system diagnostic, NOT AOSP/Horizon',
              'input_sha256': {'kernel': digest(args.kernel), 'initramfs': digest(args.initramfs),
                               'guest_binary': digest(args.guest)},
              'qmp_response_ids': [e.get('id') for e in qmp_log if 'id' in e],
              'guest': observed, 'error': error}
    (out / 'receipt.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print('B04A2_RECEIPT ' + json.dumps(result, sort_keys=True), flush=True)
    if verdict != 'EXECUTED_PASSED':
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--selftest', action='store_true')
    parser.add_argument('--kernel')
    parser.add_argument('--guest')
    parser.add_argument('--initramfs')
    parser.add_argument('--output', default='out')
    parser.add_argument('--timeout', type=int, default=150)
    args = parser.parse_args()
    if args.selftest:
        selftest()
    else:
        if not (args.kernel and args.initramfs and args.guest):
            parser.error('--kernel, --initramfs, and --guest are required')
        run(args)


if __name__ == '__main__':
    main()
