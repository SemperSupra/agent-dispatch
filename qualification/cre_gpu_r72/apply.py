#!/usr/bin/env python3
"""Compose the qualified R70 source and additive R72 diagnostic only."""
import hashlib
import pathlib
import subprocess
import sys
p=pathlib.Path(sys.argv[1])
root=pathlib.Path(__file__).resolve().parent
r70=root.parent/"cre_gpu_r70"/"apply.py"
subprocess.run([sys.executable,str(r70),str(p)],check=True,stdout=subprocess.DEVNULL)
assert hashlib.sha256(p.read_bytes()).hexdigest()=="b7eb86df3962c847089ce12af7f16b302f16fbd8d477abfe415dea717147c82c"
s=p.read_text()
def replace(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
replace('#include "hw/qdev-properties.h"', '#include "hw/qdev-properties.h"\n#include "exec/address-spaces.h"\n#include "qemu/main-loop.h"')
replace("    bool cre_r70_enabled;", "    bool cre_r70_enabled;\n    uint64_t cre_r72_page;")
replace("} tegra_gpu;\n", "} tegra_gpu;\n\n"+(root/"contract.inc").read_text()+"\n"+(root/"observe.inc").read_text()+"\n")
replace("            s->cre_r70_blocked = true;", "            cre_r72_observe(s, v);\n            s->cre_r70_blocked = true;")
replace('    DEFINE_PROP_BOOL("cre-r70-empty-runlist", tegra_gpu, cre_r70_enabled, false),','    DEFINE_PROP_BOOL("cre-r70-empty-runlist", tegra_gpu, cre_r70_enabled, false),\n    DEFINE_PROP_UINT64("cre-r72-runlist-page", tegra_gpu, cre_r72_page, 0),')
p.write_text(s)
print(hashlib.sha256(p.read_bytes()).hexdigest())
