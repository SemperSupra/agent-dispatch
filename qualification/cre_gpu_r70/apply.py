#!/usr/bin/env python3
"""Materialize only the exact public donor GPU file in an isolated worktree."""
import hashlib
import pathlib
import sys

p = pathlib.Path(sys.argv[1])
raw = p.read_bytes()
assert hashlib.sha1(("blob " + str(len(raw)) + "\0").encode() + raw).hexdigest() == "2f05a5331a33bff87cb0aac98a8e3773318b63e8"
s = raw.decode()
def replace(a, b):
    global s
    assert s.count(a) == 1, (a, s.count(a))
    s = s.replace(a, b)
replace('#include "hw/sysbus.h"', '#include "hw/sysbus.h"\n#include "hw/qdev-properties.h"')
replace('    uint32_t regs[0x2000000>>2];', '''    uint32_t regs[0x2000000>>2];
    bool cre_r70_enabled;
    bool cre_r70_blocked;
    bool cre_r70_stall_level;
    bool cre_r70_legacy_level;
    uint32_t cre_r70_driver;
    uint32_t cre_r70_legacy;''')
core = pathlib.Path(__file__).with_name("runlist.inc").read_text()
replace('} tegra_gpu;\n', '} tegra_gpu;\n\n' + core + '\n')
replace('    .minimum_version_id = 1,', '    .minimum_version_id = 1,\n    .pre_save = cre_r70_pre_save,\n    .post_load = cre_r70_post_load,')
replace('    TRACE_WRITE(s->iomem.addr, offset, 0, value);',
        '    TRACE_WRITE(s->iomem.addr, offset, 0, value);\n    if (cre_r70_write(s, offset, value, size)) {\n        return;\n    }')
replace('    memset(s->regs, 0, sizeof(s->regs));',
        '    memset(s->regs, 0, sizeof(s->regs));\n    cre_r70_reset(s);')
replace('static void tegra_gpu_class_init(ObjectClass *klass, void *data)',
        '''static Property cre_r70_props[] = {
    DEFINE_PROP_BOOL("cre-r70-empty-runlist", tegra_gpu, cre_r70_enabled, false),
    DEFINE_PROP_END_OF_LIST(),
};

static void tegra_gpu_class_init(ObjectClass *klass, void *data)''')
replace('    dc->realize = tegra_gpu_priv_realize;',
        '    dc->realize = tegra_gpu_priv_realize;\n    device_class_set_props(dc, cre_r70_props);')
p.write_text(s)
print(hashlib.sha256(p.read_bytes()).hexdigest())
