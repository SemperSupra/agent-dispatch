#!/usr/bin/env python3
"""Quest A11-C: scope-bounded admission regression for real, freshly compiled A10 guest ELFs.
Qualification fixture only; not a general ELF validator or source of acceptance authority.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

SIDE = os.environ.get('SIDE', 'arm')
OUT = Path('out')
OUT.mkdir(exist_ok=True)
BASE = 0x40410000 if SIDE == 'arm' else 0x610000
WIDE = SIDE == 'arm'
HS, PS = (64, 56) if WIDE else (52, 32)
PH = '<IIQQQQQQ' if WIDE else '<IIIIIIII'
CLANG = os.environ.get('CLANG', 'clang-18')
LLD = os.environ.get('LLD', 'ld.lld-18')

def need(ok, message):
    if not ok:
        raise ValueError(message)

def original(raw):
    # The exact narrowed structural predicate in the accepted A10 workflow.
    need(raw[:4] == b'\x7fELF' and raw[5] == 1, 'ELF magic/endian')
    if WIDE:
        need(raw[4] == 2, 'ELF64')
        entry, phoff = struct.unpack_from('<QQ', raw, 24)
        ents, count = struct.unpack_from('<HH', raw, 54)
        ph = [struct.unpack_from(PH, raw, phoff+i*ents) for i in range(count)]
        loads = [(x[4], x[6], x[1]) for x in ph if x[0] == 1]
    else:
        need(raw[4] == 1, 'ELF32')
        entry, phoff = struct.unpack_from('<II', raw, 24)
        ents, count = struct.unpack_from('<HH', raw, 42)
        ph = [struct.unpack_from(PH, raw, phoff+i*ents) for i in range(count)]
        loads = [(x[3], x[5], x[6]) for x in ph if x[0] == 1]
    need(len(loads) == 1 and loads[0][0] == BASE and
         0 < loads[0][1] < 0x10000 and loads[0][2] == 5 and
         entry == BASE, 'ELF explicit layout')
    relative = BASE-(0x40000000 if WIDE else 0)
    need(relative >= 0x100000 and relative+loads[0][1] < 64*1024*1024 and
         not (relative < 0x200000+208 and relative+loads[0][1] > 0x200000),
         'ELF/mailbox bounds')

def guarded(raw):
    need(len(raw) >= HS, 'header extent')
    need(raw[:7] == b'\x7fELF'+bytes([2 if WIDE else 1, 1, 1]), 'ident')
    typ, machine, version = struct.unpack_from('<HHI', raw, 16)
    need((typ, machine, version) == (2, 183 if WIDE else 164, 1), 'target/type/version')
    entry, phoff = struct.unpack_from('<QQ' if WIDE else '<II', raw, 24)
    eh, ents, count = struct.unpack_from('<HHH', raw, 52 if WIDE else 40)
    need(eh == HS and ents == PS and count > 0 and phoff >= HS and
         phoff+ents*count <= len(raw), 'header table')
    for i in range(count):
        x = struct.unpack_from(PH, raw, phoff+i*ents)
        if x[0] != 1:
            continue
        off, va, pa, fs, ms, align = ((x[2], x[3], x[4], x[5], x[6], x[7])
                                       if WIDE else
                                       (x[1], x[2], x[3], x[4], x[5], x[7]))
        need(va == pa == entry == BASE and 0 < fs <= ms and
             off >= phoff+ents*count and off+fs <= len(raw), 'load/entry file binding')
        need(align in (0, 1) or
             (align & (align-1) == 0 and va % align == off % align), 'alignment')
    original(raw)

def assign(raw, pos, fmt, value):
    b = bytearray(raw)
    struct.pack_into(fmt, b, pos, value)
    return bytes(b)

def accepted(f, raw):
    try:
        f(raw)
        return True
    except (ValueError, struct.error, IndexError):
        return False

def main():
    source = OUT / ('witness-'+SIDE+'.s')
    source.write_text('.text\n.global _start\n_start:\n' +
                      ('1:\nb 1b\n' if WIDE else '1:\njump 1b\n'))
    obj = OUT / ('witness-'+SIDE+'.o')
    elf = OUT / ('witness-'+SIDE+'.elf')
    ld = OUT / ('witness-'+SIDE+'.ld')
    ld.write_text(f'ENTRY(_start)\nPHDRS {{ text PT_LOAD FLAGS(5); }}\n'
                  f'SECTIONS {{ . = {BASE:#x}; .text : {{ *(.text*) *(.rodata*) }} :text '
                  '/DISCARD/ : { *(.comment) *(.note*) } }\n')
    cc = [CLANG, '--target=aarch64-linux-gnu'] if WIDE else [CLANG, '--target=hexagon', '-mcpu=hexagonv68']
    subprocess.run(cc + ['-c', str(source), '-o', str(obj)], check=True)
    subprocess.run([LLD, '-static', '-T', str(ld), '-o', str(elf), str(obj)], check=True)
    with (OUT / ('witness-'+SIDE+'.readelf.txt')).open('w') as f:
        subprocess.run(['readelf', '-h', '-l', str(elf)], check=True, stdout=f)
    raw = elf.read_bytes()
    need('LOAD' in (OUT / ('witness-'+SIDE+'.readelf.txt')).read_text(), 'readelf oracle')
    need(accepted(original, raw) and accepted(guarded, raw), 'actual A10 ELF positive admitted')
    entry_pos, phoff_pos = (24, 32) if WIDE else (24, 28)
    phoff = struct.unpack_from('<Q' if WIDE else '<I', raw, phoff_pos)[0]
    fields = {'typ': phoff, 'off': phoff+(8 if WIDE else 4),
              'va': phoff+(16 if WIDE else 8), 'pa': phoff+(24 if WIDE else 12),
              'fs': phoff+(32 if WIDE else 16), 'ms': phoff+(40 if WIDE else 20),
              'flags': phoff+(4 if WIDE else 24), 'align': phoff+(48 if WIDE else 28)}
    size_fmt = '<Q' if WIDE else '<I'
    off, fs, ms = [struct.unpack_from(size_fmt, raw, fields[x])[0] for x in ['off','fs','ms']]
    cases = {
        'magic': assign(raw, 0, 'B', 0),
        'ident_version': assign(raw, 6, 'B', 0),
        'endian': assign(raw, 5, 'B', 2),
        'machine': assign(raw, 18, '<H', 62),
        'type': assign(raw, 16, '<H', 3),
        'elf_version': assign(raw, 20, '<I', 0),
        'header_size': assign(raw, 52 if WIDE else 40, '<H', HS-1),
        'ph_entry_size': assign(raw, 54 if WIDE else 42, '<H', PS-1),
        'phoff_inside_header': assign(raw, phoff_pos, size_fmt, 16),
        'entry': assign(raw, entry_pos, size_fmt, BASE+4),
        'va': assign(raw, fields['va'], size_fmt, BASE+4),
        'pa': assign(raw, fields['pa'], size_fmt, BASE+4),
        'no_load': assign(raw, fields['typ'], '<I', 0),
        'flags': assign(raw, fields['flags'], '<I', 7),
        'filesz_zero': assign(raw, fields['fs'], size_fmt, 0),
        'filesz_gt_memsz': assign(raw, fields['fs'], size_fmt, ms+1),
        'memsz_zero': assign(raw, fields['ms'], size_fmt, 0),
        'off_outside_file': assign(raw, fields['off'], size_fmt, len(raw)+8),
        'off_header_overlap': assign(raw, fields['off'], size_fmt, 0),
        'align_non_power2': assign(raw, fields['align'], size_fmt, 3),
        'align_incongruent': assign(raw, fields['off'], size_fmt, off-1),
    }
    for n in [0, 4, 16, HS-1, HS, HS+PS-1]:
        cases[f'truncate_{n}'] = raw[:n]
    rows = []
    for name, mutated in cases.items():
        prior = accepted(original, mutated)
        strict = accepted(guarded, mutated)
        rows.append({'case':name,'original_admitted':prior,'guard_admitted':strict,
                     'sha256':hashlib.sha256(mutated).hexdigest()})
        need(not strict, 'guard incorrect admission '+name)
    result = {'side': SIDE, 'source': 'A10 exact parser excerpt',
              'compiled_elf_sha256': hashlib.sha256(raw).hexdigest(),
              'compiled_elf_bytes': len(raw), 'positive': True,
              'negatives_rejected': len(cases),
              'original_overadmissions': sum(r['original_admitted'] for r in rows),
              'scope': 'actual newly compiled ET_EXEC synthetic guest, not runtime loader or target',
              'cases': rows}
    (OUT / ('a11c-'+SIDE+'.json')).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k != 'cases'},sort_keys=True))

if __name__ == '__main__':
    main()
