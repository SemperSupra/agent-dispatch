#!/usr/bin/env python3
"""Public-release-only, source-name donor census; never exports source bodies.

Run on a disposable public runner. Counts candidate source filename families
without implying exact 7590 device bindings, module matches, or GPL license.
"""
from collections import Counter
import hashlib
import json
from pathlib import PurePosixPath, Path
import re
import sys
import tarfile

EXPECTED_BYTES=633140613
EXPECTED_SHA='61e0969cf2c5e4fc3942eeb8da765115f1612fdf11c563428f54f2cfe45bf9dc'
SOURCE_SUFFIX=('.c','.h','.s','.dts','.dtsi','.S','.cc','.cpp','.rs')
FAMILIES={
 'serial_asc':('drivers/tty/serial/','lantiq|asc|uart'),
 'vrx518_pcie':('','vrx518|smartphy|pcie.*intel'),
 'ethernet_switch':('','gswip|xrx500.*eth|lantiq.*eth|switch.*lantiq'),
 'phy_mdio':('','xrx500.*phy|lantiq.*phy|mdio|gphy'),
 'ppe_offload':('','ppe|ppa|offload|datapath'),
 'qca_host':('','qca|qdf|ath10k|ath_dfs|ath_spectral|umac'),
 'nand_controller':('drivers/mtd/','nand'),
 'crypto_eip':('','eip97|eip123|crypto.*xrx500|safexcel'),
 'dsl_mei':('','drv_mei|dsl_cpe|vr11|vrx518'),
 'dect':('','dect|sc144'),
 'fpga':('','fpga|xilinx|spartan'),
 'gpio_pinctrl':('','gpio|pinctrl'),
 'clock_reset':('','clk|clock|reset'),
 'interrupt_timer':('','irq|interrupt|gic|timer'),
 'watchdog':('','watchdog|wdt'),
 'usb':('drivers/usb/','xhci|dwc3|usb'),
 'power_thermal':('','thermal|regulator|power'),
 'telephony_pcm':('','capi|pcm|tdm|slic|telephony'),
}
COMPILED={k:(prefix,re.compile(term)) for k,(prefix,term) in FAMILIES.items()}

class Refusal(ValueError):pass

def require(ok,reason):
 if not ok:raise Refusal(reason)

def classify(path):
 name=path.lower()
 if not (name.endswith(SOURCE_SUFFIX) or name.endswith('/makefile') or name.endswith('/kconfig')):
  return []
 return [k for k,(prefix,pattern) in COMPILED.items() if prefix in name and pattern.search(name)]

def scan_tar(fp,*,nested=False):
 counts=Counter(); source=Counter();depth=1 if nested else 0
 with tarfile.open(fileobj=fp,mode='r|*') as tf:
  for m in tf:
   counts['entries']+=1
   require(counts['entries']<=1000000,'ENTRY_CAP')
   require(0<=m.size<=2*1024**3,'MEMBER_SIZE_CAP')
   path=PurePosixPath(m.name)
   require(not path.is_absolute() and '..' not in path.parts,'UNSAFE_SOURCE_PATH')
   if not m.isfile():continue
   counts['regular']+=1
   if m.name.lower().endswith(('.dts','.dtsi')): counts['deviceTrees']+=1
   if m.name.lower().endswith(SOURCE_SUFFIX): counts['sourceFiles']+=1
   source.update(classify(m.name))
   if not nested and re.search(r'(?:^|/)(?:linux|kernel)[-_][^/]+\.tar(?:\.(?:gz|bz2|xz))?$',m.name.lower()):
    counts['nestedKernelCandidates']+=1
    require(counts['nestedKernelCandidates']<=12,'NESTED_CAP')
    with tf.extractfile(m) as child:
     inner, fam=scan_tar(child,nested=True)
    counts['nestedScanned']+=1
    for key,val in inner.items(): counts['nested_'+key]+=val
    source.update(fam)
 return counts,source

def verify_source(path):
 require(path.is_file() and not path.is_symlink(),'SOURCE_MISSING_OR_LINK')
 require(path.stat().st_size==EXPECTED_BYTES,'SOURCE_SIZE_MISMATCH')
 with path.open('rb') as fh: digest=hashlib.file_digest(fh,'sha256').hexdigest()
 require(digest==EXPECTED_SHA,'SOURCE_SHA_MISMATCH')
 return digest

def receipt(path,source_sha):
 digest=verify_source(path)
 with path.open('rb') as fh: counts,families=scan_tar(fh)
 return {'schema':'cre-public-osp-donor-census/v1','sourceRevision':source_sha,
         'sourceBytes':EXPECTED_BYTES,'sourceSha256':digest,
         'sourceKind':'OFFICIAL_PUBLIC_OSP_SOURCE_ARCHIVE',
         'observedCounts':dict(sorted(counts.items())),
         'sourceNameFamilyCounts':{k:families[k] for k in sorted(FAMILIES)},
         'mode':'F0_FILENAME_CENSUS_ONLY','modinfoMatched':False,
         'modelAdmission':False,'runtimeValidated':False,'physicalParity':False,
         'proprietaryBytesPublished':False}

def main():
 require(len(sys.argv)==4,'USAGE')
 path,out,source_sha=Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3]
 require(re.fullmatch(r'[0-9a-f]{40}',source_sha),'SOURCE_REVISION')
 try:r=receipt(path,source_sha)
 except (Refusal,OSError,tarfile.TarError) as exc:
  r={'schema':'cre-public-osp-donor-census/v1','sourceRevision':source_sha,
     'mode':'NOT_QUALIFIED','failureClass':type(exc).__name__,
     'modelAdmission':False,'proprietaryBytesPublished':False}
  code=2
 else:code=0
 out.open('x').write(json.dumps(r,indent=2,sort_keys=True)+'\n')
 print(r['mode'])
 return code

if __name__=='__main__':raise SystemExit(main())
