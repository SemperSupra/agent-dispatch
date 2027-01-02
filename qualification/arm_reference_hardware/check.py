#!/usr/bin/env python3
"""Independent transcript oracle, no guest or QMP writes."""
import hashlib,re,sys
from pathlib import Path
mode=sys.argv[1]
kind=mode.split('-')[0]
bus='pci' if mode.endswith('-pci') else 'mmio'
transport='pci' if bus=='pci' else 'virtio_mmio'
lines=Path(sys.argv[2]).read_text(errors='replace').splitlines()
def unique(key):
    found=[(i,x.split()) for i,x in enumerate(lines) if x==key or x.startswith(key+' ')]
    if len(found)!=1: raise SystemExit('HOLD marker '+key)
    return found[0]
def order(keys):
    indices=[unique(k)[0] for k in keys]
    if indices!=sorted(indices): raise SystemExit('HOLD order')
base=['ISOLATED_NO_EXTERNAL_ROUTE','ARM_GUEST_CONSOLE_READY','QMP_RUNNING','ARMV7_PL011_BOOT_PASS','TIMER_GIC_PASS']
if kind=='storage':
    keys=base+['BLOCK_BUS','BLOCK_MODEL_PASS','BLOCK_INITIAL_DATA_PASS','BLOCK_GUEST_WRITE_PASS','BLOCK_READONLY_DENY_PASS','BLOCK_IRQ_PASS','BLOCK_HOST_BACKING_PASS','ARM_REFERENCE_FUNCTION_PASS']
elif kind=='network':
    keys=base+['NIC_BUS','NIC_MODEL_PASS','MANAGER_STOPPED_PASS','NIC_CONFIG_READY_PASS','NIC_INITIAL_DATA_PASS','NIC_LINK_DOWN_DENY_PASS','NIC_STATIC_RETAINED','NIC_LINK_UP_RECOVERY_PASS','ARM_REFERENCE_FUNCTION_PASS']
elif kind=='flash':
    keys=base+['FLASH_HOST_BACKEND_COUNT','FLASH_BACKEND','FLASH_MODEL_READ_PASS','FLASH_ERASE_PASS','FLASH_PROGRAM_PASS','FLASH_HOST_BACKING_PASS','ARM_REFERENCE_FUNCTION_PASS']
else: raise SystemExit('HOLD mode')
order(keys)
t=unique('TIMER_GIC_PASS')[1]
if int(t[2])<=int(t[1]) or float(t[3])<1.8: raise SystemExit('HOLD timer')
if kind=='storage':
    b=unique('BLOCK_BUS')[1]
    if len(b)!=4 or b[1]!=bus or not all(transport in x and 'virtio' in x for x in b[2:]): raise SystemExit('HOLD block transport')
    k=unique('BLOCK_IRQ_PASS')[1]
    if int(k[2])<=int(k[1]): raise SystemExit('HOLD block IRQ')
    h=unique('BLOCK_HOST_BACKING_PASS')[1]
    manifest=unique('HOST_BLOCK_MANIFEST')[1]
    def sha(v):return hashlib.sha256(v).hexdigest()
    first=bytes(i%251 for i in range(4096))
    ro=sha(b'\x37'*(4*1024*1024))
    expected=sha(first+bytes(4096)+b'\xa5'*(8*1024*1024-8192))
    if h[1:]!=[expected,ro] or manifest[1:]!=[sha(first),sha(b'\xa5'*4096),ro]:
        raise SystemExit('HOLD backing witness')
elif kind=='flash':
    if unique('FLASH_HOST_BACKEND_COUNT')[1][1:]!=['1'] or unique('FLASH_BACKEND')[1][1:]!=['raw','67108864','False']: raise SystemExit('HOLD host NOR backend')
    m=unique('FLASH_HOST_MANIFEST')[1]
    r=unique('FLASH_MODEL_READ_PASS')[1]
    h=unique('FLASH_HOST_BACKING_PASS')[1]
    def sha(v):return hashlib.sha256(v).hexdigest()
    first=bytes(i%251 for i in range(4096))
    initial=sha(first+b'\xff'*(64*1024*1024-4096))
    expected=sha(bytes(4096)+b'\xff'*(64*1024*1024-4096))
    if m[1:]!=[sha(first),initial] or h[1:]!=[expected] or len(r)!=4 or r[3]!=sha(first) or not 4096<=int(r[2])<=1048576: raise SystemExit('HOLD flash witness')
else:
    b=unique('NIC_BUS')[1]
    if len(b)!=3 or b[1]!=bus or transport not in b[2] or 'virtio' not in b[2]:raise SystemExit('HOLD NIC transport')
    for key in ('NIC_INITIAL_DATA_PASS','NIC_LINK_UP_RECOVERY_PASS'):
        values=list(map(int,unique(key)[1][1:]))
        if len(values)!=8 or values[0]!=1 or values[4]!=1 or not all(values[i+4]>values[i] for i in (1,2,3)):
            raise SystemExit('HOLD packet/IRQ delta')
if unique('ARM_REFERENCE_FUNCTION_PASS')[1][1:]!=[mode]: raise SystemExit('HOLD cell identity')
print('INDEPENDENT_REFERENCE_PASS',mode)
