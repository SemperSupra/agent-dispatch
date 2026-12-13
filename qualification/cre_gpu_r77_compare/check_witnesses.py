#!/usr/bin/env python3
"""Reuse the pinned R01 source-tool checker for new bounded instruction forms."""
import pathlib
import sys

def need(ok,message):
    if not ok:
        raise ValueError(message)

mode, checker = sys.argv[1:]
need(mode in ("compare","store"),"unknown mode")
source = pathlib.Path(checker).read_text()
opcode = "ISETP" if mode == "compare" else "STG"
replacements = [
    ('@{$grammar{IADD}}', '@{$grammar{' + opcode + '}}'),
    ('genCode("IADD",', 'genCode("' + opcode + '",'),
    ('import hashlib\n', 'import hashlib\nimport re\n'),
    ('if decoded != [expected_decode]:',
     'if len(decoded) != 1 or re.fullmatch(expected_decode, decoded[0]) is None:'),
]
for old,new in replacements:
    need(source.count(old)==1,"pinned source adapter anchor")
    source=source.replace(old,new,1)
ns={"__name__":"r77_encoding_check"}
exec(compile(source,checker,"exec"),ns)
rows=[]
if mode=="compare":
    # PT may be rendered as the constant one or as the named predicate.
    pt=r"(?:1|0x1|\$pt|\$p7|pt|PT)"
    for signed in (False,True):
        for cmp,name in enumerate(("LT","EQ","LE","GT","NE","GE"),1):
            w=0x5b60038000370207 | cmp<<49 | (1<<48 if signed else 0)
            assembly=f"ISETP.{name}{'' if signed else '.U32'}.AND P0, PT, R2, R3, PT;"
            decode=rf"isetp {name.lower()}{'' if signed else ' u32'} and \$p0 {pt} \$r2 \$r3 {pt}"
            rows.append((assembly,f"{w:016x}",decode))
    for inv in (False,True):
        gate=8 if inv else 0
        w=0x5b60038000300207 | 2<<49 | gate<<16
        rows.append((f"@{'!' if inv else ''}P0 ISETP.EQ.U32.AND P0, PT, R2, R3, PT;",
                     f"{w:016x}",rf"{'not ' if inv else ''}\$p0 isetp eq u32 and \$p0 {pt} \$r2 \$r3 {pt}"))
else:
    for gate,asm,prefix in ((7,"",""),(0,"@P0 ",r"\$p0 "),(8,"@!P0 ",r"not \$p0 ")):
        w=0xeedc200000800002 | gate<<16
        rows.append((asm+"STG.E.32 [R0+0x8], R2;",f"{w:016x}",
                     prefix+r"stg e b32 ncg\[\$r0\s*\+\s*(?:0x8|8)\] \$r2"))
ns["CASES"]=tuple(rows)
ns["main"]()
