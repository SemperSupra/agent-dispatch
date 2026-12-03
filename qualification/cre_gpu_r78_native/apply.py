#!/usr/bin/env python3
"""Add the narrow default-off R78 route to an exact disposable R05 donor."""
import hashlib
import pathlib
import subprocess
import sys

def need(ok,message):
    if not ok:
        raise ValueError(message)

donor=pathlib.Path(sys.argv[1])
need(subprocess.check_output(["git","-C",str(donor),"rev-parse","HEAD"],text=True).strip()
     =="1e835d58bbf9ad818047ceba2257f1dcbda3911b","donor revision")
target=donor/"hw/arm/tegra2/ahb/gpu/cre_pcas_fixture.inc"
original=target.read_bytes()
need(hashlib.sha256(original).hexdigest()=="decb66cfc352a8cf10fff3037b702f139f7745b3fb349b05fb19aba612e1e205",
     "exact R05 predecessor")
src=original.decode()
marker="static void cre_pcas_compute(tegra_gpu *s, dma_addr_t pdb, bool big_page_size)\n{"
route='    if (g_strcmp0(g_getenv("CRE_GPU_NATIVE_STG"), "1") == 0) {\n        cre_r05_execute(s, pdb, big_page_size);'
need(src.count(marker)==1 and src.count(route)==1,"unique insertion points")
helper=pathlib.Path(__file__).with_name("compare_store.inc").read_text()
src=src.replace(marker,helper+"\n"+marker,1)
src=src.replace(route,'    if (g_strcmp0(g_getenv("CRE_GPU_NATIVE_STG"), "1") == 0) {\n'
                '        if (g_strcmp0(g_getenv("CRE_GPU_R78_COMPARE"), "1") == 0) {\n'
                '            cre_r78_compare_store(s, pdb, big_page_size);\n'
                '            return;\n'
                '        }\n'
                '        cre_r05_execute(s, pdb, big_page_size);',1)
target.write_bytes(src.encode())
print("R78_OVERLAY",hashlib.sha256(original).hexdigest(),hashlib.sha256(src.encode()).hexdigest())
