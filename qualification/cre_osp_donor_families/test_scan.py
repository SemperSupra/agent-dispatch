"""Public synthetic-only controls for source-name donor scanner."""
import io,tarfile,unittest,hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import scan

def tar_bytes(files):
 b=io.BytesIO()
 with tarfile.open(fileobj=b,mode='w') as t:
  for name,content in files.items():
   i=tarfile.TarInfo(name);i.size=len(content);t.addfile(i,io.BytesIO(content))
 return b.getvalue()

class ScanTests(unittest.TestCase):
 def test_source_name_categories_and_no_code_extraction(self):
  b=tar_bytes({'linux-4.9/drivers/tty/serial/lantiq.c':b'int secret;',
               'linux-4.9/drivers/net/ethernet/intel/vrx518/foo.c':b'code;',
               'linux-4.9/drivers/crypto/eip97.c':b'secret again',
               'linux-4.9/arch/mips/boot/dts/grx500.dts':b'dts'})
  counts,fam,details=scan.scan_tar(io.BytesIO(b))
  self.assertEqual(counts['entries'],4)
  self.assertEqual(counts['deviceTrees'],1)
  self.assertEqual(fam['serial_asc'],1)
  self.assertEqual(fam['vrx518_pcie'],1)
  self.assertEqual(fam['crypto_eip'],1)
 def test_absent_donor_is_zero_not_proof_missing_device(self):
  _,fam,details=scan.scan_tar(io.BytesIO(tar_bytes({'docs/README.txt':b'docs'})))
  self.assertEqual(fam['vrx518_pcie'],0)
 def test_reject_archive_path_traversal(self):
  with self.assertRaisesRegex(scan.Refusal,'UNSAFE_SOURCE_PATH'):
   scan.scan_tar(io.BytesIO(tar_bytes({'../bad.c':b'payload'})))
 def test_nested_file_classification(self):
  child=tar_bytes({'linux/drivers/tty/serial/lantiq.c':b'driver'})
  outer=tar_bytes({'archive/linux-4.9.tar':child})
  cnt,fam,details=scan.scan_tar(io.BytesIO(outer))
  self.assertEqual(cnt['nestedScanned'],1)
  self.assertEqual(fam['serial_asc'],1)
 def test_refuse_wrong_size_before_parse(self):
  with TemporaryDirectory() as d:
   p=Path(d)/'s.tar.gz';p.write_bytes(b'x')
   with self.assertRaisesRegex(scan.Refusal,'SOURCE_SIZE_MISMATCH'):
    scan.verify_source(p)
 def test_refuse_symlink(self):
  with TemporaryDirectory() as d:
   real=Path(d)/'real';real.write_bytes(b'')
   target=Path(d)/'link';target.symlink_to(real)
   with self.assertRaisesRegex(scan.Refusal,'SOURCE_MISSING_OR_LINK'):
    scan.verify_source(target)
 def test_correct_size_wrong_sha_refused(self):
  with TemporaryDirectory() as d:
   p=Path(d)/'not-real';p.write_bytes(b'0'*19)
   with patch.object(scan,'EXPECTED_BYTES',19):
    with self.assertRaisesRegex(scan.Refusal,'SOURCE_SHA_MISMATCH'):
     scan.verify_source(p)
 def test_non_source_files_not_counted(self):
  self.assertEqual(scan.classify('/foo/drivers/crypto/eip97.ko'),[])
  self.assertEqual(scan.classify('/foo/drivers/crypto/eip97.c'),['crypto_eip'])
 def test_malformed_tar_refused(self):
  with self.assertRaises(tarfile.TarError):
   scan.scan_tar(io.BytesIO(b'not tar'))

 def test_exact_driver_source_candidate_bytes_hashed_without_raw_output(self):
  source=b'int vrx518_attach(void) {return 0;}\n'
  name='sources/linux-4.9/drivers/net/ethernet/intel/vrx518/vrx518.c'
  counts,fam,rows=scan.scan_tar(io.BytesIO(tar_bytes({name:source})))
  self.assertEqual(counts['sourcePathCandidatesSeen'],1)
  self.assertEqual(len(rows),1)
  self.assertEqual(rows[0]['family'],'vrx518')
  self.assertEqual(rows[0]['sha256'],hashlib.sha256(source).hexdigest())
  self.assertNotIn(source.decode(),str(rows))
  self.assertFalse(rows[0]['moduleBinaryMatched'])
 def test_oversized_source_hash_is_bounded_and_not_promoted(self):
  src={'drivers/net/ethernet/intel/vrx518/foo.c':b'toolong'}
  with patch.object(scan,'MAX_DETAIL_BYTES',3):
   cnt,fam,rows=scan.scan_tar(io.BytesIO(tar_bytes(src)))
  self.assertEqual(cnt['sourcePathCandidatesNotRetained'],1)
  self.assertEqual(rows,[])
 def test_binary_blob_not_mistaken_for_source_code(self):
  cnt,fam,rows=scan.scan_tar(io.BytesIO(tar_bytes({'drivers/net/ethernet/intel/vrx518/firmware.bin':b'closed payload'})))
  self.assertEqual(rows,[])
  self.assertEqual(cnt['sourcePathCandidatesSeen'],0)

 def test_family_budget_preserves_rare_driver_candidates(self):
  entries={}
  for i in range(19):
   entries[f'sources/kernel/linux/drivers/net/datapath/dpm/gswip30/gswip_{i}.c']=b'generic switch'
  entries['sources/kernel/linux/drivers/net/ethernet/intel/vrx518/vrx518.c']=b'pcie'
  entries['sources/kernel/linux/drivers/crypto/eip97.c']=b'crypto'
  with patch.object(scan,'MAX_DETAILS_PER_FAMILY',2):
   counts,fam,rows=scan.scan_tar(io.BytesIO(tar_bytes(entries)))
  self.assertEqual(counts['sourcePathCandidatesSeen'],21)
  self.assertEqual(counts['sourcePathCandidatesNotRetained'],17)
  self.assertEqual(counts['sourceFamilySeen_ethernet_ppe'],19)
  self.assertEqual(counts['sourceFamilySeen_vrx518'],1)
  self.assertEqual(counts['sourceFamilySeen_crypto_eip'],1)
  self.assertEqual({x['family'] for x in rows},{'ethernet_ppe','vrx518','crypto_eip'})
  self.assertEqual(len(rows),4)

if __name__=='__main__':unittest.main()
