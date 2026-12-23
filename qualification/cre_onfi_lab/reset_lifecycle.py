#!/usr/bin/env python3
"""Bounded synthetic ONFI machine-reset differential; no firmware or target."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cre_asc_lab'))
import qualify as asc

BASE = 0x1e001000


def qmp_message(stream):
    row = stream.readline(65537)
    if not row or len(row) > 65536:
        raise ValueError('QMP framing')
    obj = json.loads(row)
    if not isinstance(obj, dict):
        raise ValueError('QMP object')
    return obj


def qmp_action(stream, command, identity, expect_reset=False):
    stream.write((json.dumps({'execute': command, 'id': identity}) + '\n').encode())
    reply = reset = False
    for _ in range(32):
        obj = qmp_message(stream)
        if obj.get('id') == identity:
            if 'return' not in obj or 'error' in obj:
                raise ValueError('QMP rejection')
            reply = True
        if obj.get('event') == 'RESET':
            reset = True
        if reply and (reset or not expect_reset):
            return reset
    raise ValueError('missing QMP reply/reset event')


def exercise(qemu, root):
    bios, serial, log, qs, ms, stderr = (root / x for x in ('empty.bin', 'serial', 'guest.log', 'q.sock', 'm.sock', 'stderr'))
    bios.write_bytes(bytes(4096))
    result = {'cases': [], 'retired': False}
    with stderr.open('wb') as err:
        proc = subprocess.Popen(asc.command(qemu, root, bios, serial, log) + [
            '-accel', 'qtest', '-S', '-qtest', f'unix:{qs},server=on,wait=off',
            '-qmp', f'unix:{ms},server=on,wait=off'], stdout=subprocess.DEVNULL, stderr=err)
        try:
            asc.wait_for(lambda: qs.exists() and ms.exists(), proc)
            with socket.socket(socket.AF_UNIX) as q, socket.socket(socket.AF_UNIX) as m:
                q.settimeout(8); m.settimeout(8)
                q.connect(str(qs)); m.connect(str(ms))
                with q.makefile('rwb', buffering=0) as qt, m.makefile('rwb', buffering=0) as qm:
                    if 'QMP' not in qmp_message(qm):
                        raise ValueError('QMP greeting')
                    qmp_action(qm, 'qmp_capabilities', 'caps')
                    def cmd(line):
                        qt.write((line + '\n').encode('ascii'))
                        response = qt.readline(512).decode('ascii').strip()
                        if not (response == 'OK' or response.startswith('OK ') or response.startswith('FAIL ')):
                            raise ValueError('QTest framing')
                        return response
                    def wr(offset, value):
                        if cmd(f'writeb {BASE+offset:#x} {value:#x}') != 'OK':
                            raise ValueError('QTest command transport')
                    def rd():
                        words = cmd(f'read {BASE+2:#x} 1').split()
                        if len(words) != 2 or words[0] != 'OK':
                            raise ValueError('QTest read transport')
                        value = int(words[1], 16)
                        if not 0 <= value <= 255:
                            raise ValueError('QTest byte')
                        return value
                    def status():
                        wr(0, 0x70); return rd()
                    def fresh_signature():
                        wr(0, 0x90); wr(1, 0x20)
                        return bytes(rd() for _ in range(4)) == b'ONFI'
                    for label, command, addr in [('partial-id', 0x90, 0x20), ('partial-parameter', 0xec, 0)]:
                        wr(0, 0xff); wr(0, command); wr(1, addr)
                        first = rd()
                        event = qmp_action(qm, 'system_reset', label, True)
                        # QTest may acknowledge transport even when the device rejected access.
                        # Retain transport byte and independently count internal denial records below.
                        post = rd()
                        result['cases'].append({'case': label, 'preResetByte': first,
                            'resetEvent': event, 'postResetByte': post,
                            'freshSignature': fresh_signature()})
                    wr(0, 0xff); wr(0, 0x80)  # synthetic unsupported command
                    pre = status()
                    event = qmp_action(qm, 'system_reset', 'failed-latch', True)
                    post = status()
                    result['cases'].append({'case': 'failed-latch', 'preResetStatus': pre,
                        'resetEvent': event, 'postResetStatus': post,
                        'freshSignature': fresh_signature()})
                    result['aliveAfterWitness'] = proc.poll() is None
        except (OSError, ValueError, RuntimeError, TimeoutError, subprocess.SubprocessError) as exc:
            result['failureClass'] = type(exc).__name__
        finally:
            asc.stop(proc)
            result['retired'] = proc.poll() is not None
    notes = log.read_text(errors='replace') if log.exists() else ''
    result['deniedReads'] = notes.count('CRE_ONFI_REFUSED_READ')
    result['deniedWrites'] = notes.count('CRE_ONFI_REFUSED_WRITE')
    result['stderrSha256'] = asc.sha(stderr)
    return result


def classify(witness, profile):
    rows = witness.get('cases', [])
    if (witness.get('failureClass') or witness.get('retired') is not True or
        witness.get('aliveAfterWitness') is not True or witness.get('deniedWrites') != 1 or
        [r.get('case') for r in rows] != ['partial-id', 'partial-parameter', 'failed-latch'] or
        not all(r.get('resetEvent') is True and r.get('freshSignature') is True for r in rows)):
        return 'HOLD'
    if any(r.get('preResetByte') != 0x4f for r in rows[:2]) or rows[2].get('preResetStatus') != 0x41:
        return 'HOLD'
    if profile == 'baseline' and witness.get('deniedReads') == 0 and all(r.get('postResetByte') == 0x4e for r in rows[:2]) and rows[2].get('postResetStatus') == 0x41:
        return 'EXPECTED_BASELINE_FAILURE'
    if profile == 'candidate' and witness.get('deniedReads') == 2 and all(r.get('postResetByte') == 0 for r in rows[:2]) and rows[2].get('postResetStatus') == 0x40:
        return 'PASS_SYNTHETIC_RESET'
    return 'HOLD'


def main():
    qemu, out, source, profile = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
    if profile not in ('baseline', 'candidate'):
        raise ValueError('fixture profile')
    with tempfile.TemporaryDirectory(prefix='onfi-reset-') as td:
        witness = exercise(qemu, Path(td))
    disposition = classify(witness, profile)
    result = {'schemaVersion': 1, 'profile': profile, 'sourceSha': source, 'upstreamQemuSha': asc.PIN,
        'qemuSha256': asc.sha(qemu), 'scope': 'SYNTHETIC_ONFI_MACHINE_RESET', 'targetBoardBoot': False,
        'physicalParity': False, 'mutationAuthority': 'NONE', 'witness': witness, 'disposition': disposition}
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(disposition)
    return 0 if disposition in ('EXPECTED_BASELINE_FAILURE', 'PASS_SYNTHETIC_RESET') else 2


if __name__ == '__main__':
    raise SystemExit(main())
