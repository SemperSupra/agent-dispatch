#!/usr/bin/env python3
"""Add fixed diagnostic channel state to an exact R72 candidate GPU source."""

import argparse
import hashlib
from pathlib import Path


R72_GPU_SHA256 = "156f468f9ebb3b720b1d4f83abc35d3246ce17c79fb0ea0b2b2254398780ced6"


def prepare(original, core):
    if hashlib.sha256(original).hexdigest() != R72_GPU_SHA256:
        raise ValueError("unexpected R72 GPU source digest")
    source = original.decode()
    replacements = (
        ("typedef struct tegra_gpu_state {", core + "\ntypedef struct tegra_gpu_state {"),
        ("    uint64_t cre_r72_page;", "    uint64_t cre_r72_page;\n    bool cre_r74_enabled;\n"
         "    CreR74Channel cre_r74_channels[R74_CHANNEL_COUNT];"),
        ("    if (offset+size <= sizeof(s->regs))\n        ret =",
         "    if (!cre_r74_read(s->cre_r74_channels, s->cre_r74_enabled, offset, size, &ret) &&\n"
         "        offset+size <= sizeof(s->regs))\n        ret ="),
        ("    if (cre_r70_write(s, offset, value, size)) {",
         "    if (cre_r74_write(s->cre_r74_channels, s->cre_r74_enabled, offset, size, value)) {\n"
         "        return;\n    }\n    if (cre_r70_write(s, offset, value, size)) {"),
        ("    cre_r70_reset(s);", "    cre_r70_reset(s);\n    cre_r74_reset(s->cre_r74_channels);"),
        ("    return s->cre_r70_enabled ? -EINVAL : 0;",
         "    return (s->cre_r70_enabled || s->cre_r74_enabled) ? -EINVAL : 0;"),
        ('    DEFINE_PROP_UINT64("cre-r72-runlist-page", tegra_gpu, cre_r72_page, 0),',
         '    DEFINE_PROP_UINT64("cre-r72-runlist-page", tegra_gpu, cre_r72_page, 0),\n'
         '    DEFINE_PROP_BOOL("cre-r74-channel-state", tegra_gpu, cre_r74_enabled, false),'),
    )
    for old, new in replacements:
        if source.count(old) != 1:
            raise ValueError("R74 source anchor mismatch: " + old)
        source = source.replace(old, new)
    return source.encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gpu_c", type=Path, help="disposable GPU source already composed with exact R72")
    args = parser.parse_args()
    candidate = prepare(args.gpu_c.read_bytes(), Path(__file__).with_name("channel.inc").read_text())
    args.gpu_c.write_bytes(candidate)
    print(hashlib.sha256(candidate).hexdigest())


if __name__ == "__main__":
    main()
