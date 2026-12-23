#!/usr/bin/env python3
"""Native QEMU synthetic page-buffer witness; no firmware, persistent storage, or target."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile

BASE = 0x1e001000
COUNT = 2112

def require(cond, label):
    if not cond:
        raise ValueError(label)

def pattern(row, col):
    # Independent reference, modulo decomposition of the candidate pattern.
    return ((col % 256) * 73 + col // 256 + row * 37 + 90) % 256

def expected(row, col=0, stop=COUNT):
    return bytes(pattern(row, i) for i in range(col, stop))

def qmp_message(f):
    b = f.readline(65537)
    require(b and len(b) <= 65536, 'QMP framing')
    v = json.loads(b)
    require(isinstance(v, dict), 'QMP object')
    return v

def qmp(f, command, identity, reset=False):
    f.write((json.dumps({'execute': command, 'id': identity})+'\n').encode())
    reply = event = False
    for _ in range(32):
        row = qmp_message(f)
        if row.get('id') == identity:
            require('return' in row and 'error' not in row, 'QMP rejected')
            reply = True
        if row.get('event') == 'RESET':
            event = True
        if reply and (event or not reset):
            return event
    raise ValueError('QMP reply/reset event missing')

class QTest:
    def __init__(self, stream):
        self.f = stream
        self.transcript = hashlib.sha256()
        self.count = 0

    def cmd(self, line):
        self.f.write((line+'\n').encode('ascii'))
        s = self.f.readline(512).decode('ascii').strip()
        require(s == 'OK' or s.startswith(('OK ','FAIL ')), 'QTest framing')
        self.transcript.update((line+'\n'+s+'\n').encode())
        self.count += 1
        return s

    def wr(self, off, value):
        # QTest can acknowledge even a rejected MMIO write. Internal denial log
        # and a distinct guest-visible status read adjudicate refusal below.
        require(self.cmd(f'writeb {BASE+off:#x} {value:#x}') == 'OK', 'write transport')

    def rd(self):
        parts = self.cmd(f'read {BASE+2:#x} 1').split()
        require(len(parts) == 2 and parts[0] == 'OK', 'read transport')
        result = int(parts[1], 16)
        require(0 <= result <= 255, 'read byte')
        return result

    def status(self):
        self.wr(0, 0x70)
        return self.rd()

    def address(self, row, col):
        self.wr(0,0)
        for v in (col & 255, (col >> 8) & 255,
                  row & 255, (row >> 8) & 255, (row >> 16) & 255):
            self.wr(1, v)

    def start(self, row, col):
        self.address(row,col)
        self.wr(0,0x30)

    def data(self, n):
        return bytes(self.rd() for _ in range(n))

def qtest(qemu, root, asc):
    bios, serial, log, qs, ms, stderr = (root/x for x in ('empty.bin','serial','guest.log','q.sock','m.sock','stderr'))
    bios.write_bytes(bytes(4096))
    result = {'checks': [], 'retired': False}
    with stderr.open('wb') as err:
        proc = subprocess.Popen(asc.command(qemu,root,bios,serial,log)+[
            '-accel','qtest','-S','-qtest',f'unix:{qs},server=on,wait=off',
            '-qmp',f'unix:{ms},server=on,wait=off'], stdout=subprocess.DEVNULL,stderr=err)
        try:
            asc.wait_for(lambda:qs.exists() and ms.exists(),proc)
            with socket.socket(socket.AF_UNIX) as q, socket.socket(socket.AF_UNIX) as m:
                q.settimeout(8); m.settimeout(8)
                q.connect(str(qs)); m.connect(str(ms))
                with q.makefile('rwb',buffering=0) as fq,m.makefile('rwb',buffering=0) as fm:
                    require('QMP' in qmp_message(fm),'QMP greeting')
                    qmp(fm,'qmp_capabilities','caps')
                    t = QTest(fq)
                    def check(cond,label,**data):
                        require(cond,label)
                        result['checks'].append(dict(case=label,**data))
                    check(t.status()==0x40,'ready')
                    for row in range(2):
                        t.start(row,0)
                        b=t.data(COUNT)
                        check(b==expected(row),'full-row-'+str(row),
                              length=len(b), sha256=hashlib.sha256(b).hexdigest())
                        check(t.rd()==0 and t.status()==0x41,'end-refused-'+str(row))
                    t.start(1,2047)
                    b=t.data(65)
                    check(b==expected(1,2047),'data-spare-boundary',length=len(b),
                          sha256=hashlib.sha256(b).hexdigest())
                    t.wr(0,0)
                    for _ in range(4):t.wr(1,0)
                    t.wr(0,0x30); check(t.status()==0x41,'short-address-refused')
                    t.address(0,0); t.wr(1,0); check(t.status()==0x41,'extra-address-refused')
                    t.address(2,0); t.wr(0,0x30); check(t.status()==0x41,'row-oob-refused')
                    t.address(0,COUNT); t.wr(0,0x30); check(t.status()==0x41,'column-oob-refused')
                    t.wr(0,0x80); check(t.status()==0x41,'program-refused')
                    t.start(0,42); check(t.rd()==pattern(0,42),'before-data-write')
                    t.wr(2,0xaa); check(t.status()==0x41,'data-write-refused')
                    t.start(1,13); check(t.data(16)==expected(1,13,29),'before-machine-reset')
                    check(qmp(fm,'system_reset','data',True),'machine-reset-event')
                    check(t.rd()==0 and t.status()==0x41,'stale-buffer-denied')
                    t.wr(0,0xff); check(t.status()==0x40,'command-reset-ready')
                    t.start(1,13); check(t.data(16)==expected(1,13,29),'fresh-buffer')
                    t.wr(0,0xff); check(t.rd()==0 and t.status()==0x41,'command-reset-buffer-denied')
                    t.wr(0,0); t.wr(1,7)
                    check(qmp(fm,'system_reset','partial-address',True),'address-reset-event')
                    t.wr(0,0x30); check(t.status()==0x41,'stale-address-denied')
                    t.wr(0,0xff); t.start(0,0)
                    check(t.data(COUNT)==expected(0),'immutable-row-recovery')
                    result['transcriptSha256']=t.transcript.hexdigest()
                    result['transactions']=t.count
                    result['aliveAfterWitness']=proc.poll() is None
        except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.SubprocessError) as exc:
            result['failureClass']=type(exc).__name__
            result['failureDetail']=str(exc)[:150]
        finally:
            asc.stop(proc)
            result['retired']=proc.poll() is not None
    logs=log.read_text(errors='replace') if log.exists() else ''
    result['deniedReads']=logs.count('CRE_ONFI_REFUSED_READ')
    result['deniedWrites']=logs.count('CRE_ONFI_REFUSED_WRITE')
    result['stderrSha256']=asc.sha(stderr)
    result['pass']=(not result.get('failureClass') and result.get('aliveAfterWitness') is True and
                    result['retired'] and result['deniedReads']==4 and result['deniedWrites']==7 and
                    len(result['checks'])==22)
    return result

def tcg(qemu, root, asc):
    bios, serial, log, stderr = (root/x for x in ('data.bin','data.serial','data.log','data.stderr'))
    # Original synthetic MIPS BIOS writes READ/addresses/confirm, loads four
    # bytes across the invented data/spare boundary, and emits them via ASC.
    words = [0x3c08be00,0x3c09be00,0x35291000]
    for off,value in [(0,0),(1,255),(1,7),(1,1),(1,0),(1,0),(0,0x30)]:
        words += [0x240a0000|value,0xa12a0000|off]
    for _ in range(4):
        words += [0x912a0002,0xa10a0023]
    words += [0x1000ffff,0]
    bios.write_bytes(struct.pack('>'+('I'*len(words)),*words))
    want=expected(1,2047,2051)
    result={'guestSha256':asc.sha(bios),'expectedHex':want.hex()}
    with stderr.open('wb') as err:
        proc=subprocess.Popen(asc.command(qemu,root,bios,serial,log)+['-accel','tcg'],
                              stdout=subprocess.DEVNULL,stderr=err)
        try:
            asc.wait_for(lambda:serial.exists() and serial.read_bytes()==want,proc)
            result['aliveAfterWitness']=proc.poll() is None
        except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.SubprocessError) as exc:
            result['failureClass']=type(exc).__name__
            result['failureDetail']=str(exc)[:150]
        finally:
            asc.stop(proc);result['retired']=proc.poll() is not None
    result['observedHex']=serial.read_bytes().hex() if serial.exists() else ''
    logs=log.read_text(errors='replace') if log.exists() else ''
    result['unexpectedRejections']=logs.count('CRE_ONFI_REFUSED_')+logs.count('CRE_ASC_REFUSED_')
    result['stderrSha256']=asc.sha(stderr)
    result['pass']=(not result.get('failureClass') and result.get('aliveAfterWitness') is True and
                    result['retired'] and result['observedHex']==result['expectedHex'] and
                    result['unexpectedRejections']==0)
    return result

def main():
    qemu,out,source,asc_path=Path(sys.argv[1]).resolve(),Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4])
    require(re.fullmatch(r'[0-9a-f]{40}',source) is not None,'source pin')
    spec=importlib.util.spec_from_file_location('r205_asc_fixture',asc_path)
    asc=importlib.util.module_from_spec(spec);spec.loader.exec_module(asc)
    result=dict(scope='SYNTHETIC_READ_ONLY_PAGE_BUFFER',sourceSha=source,
                upstreamQemuSha=asc.PIN,qemuSha256=asc.sha(qemu),physicalParity=False,
                targetBoardBoot=False,persistentStorage=False,mutationAuthority='NONE',
                actualEcc=False,actualNandTiming=False,qualification='HOLD')
    with tempfile.TemporaryDirectory(prefix='r205-data-') as d:
        result['qtest']=qtest(qemu,Path(d),asc)
    with tempfile.TemporaryDirectory(prefix='r205-data-guest-') as d:
        result['tcg']=tcg(qemu,Path(d),asc)
    if result['qtest']['pass'] and result['tcg']['pass']:
        result['qualification']='PASS_SCOPED_SYNTHETIC'
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['qualification'])
    return 0 if result['qualification'].startswith('PASS') else 2

if __name__=='__main__':
    raise SystemExit(main())
