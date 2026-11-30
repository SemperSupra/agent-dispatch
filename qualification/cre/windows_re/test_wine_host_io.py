"""Parser counterexamples and actual bounded Linux syscall/effect checks."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("wine_host_io", Path(__file__).with_name("wine_host_io.py"))
sensor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sensor)


class TraceHealth(unittest.TestCase):
    work = Path("/tmp/cre-test")

    def parse(self, text):
        return sensor.parse_trace(text.encode(), self.work)

    def test_complete_success_and_failed_call_are_distinct(self):
        events, health = self.parse('12 read(3</tmp/cre-test/input.txt>, "a"..., 4096) = 13\n'
                                   '12 write(4</tmp/cre-test/d2u123.tmp>, "a"..., 11) = 11\n'
                                   '12 write(4</tmp/cre-test/d2u123.tmp>, "a", 1) = -1 ENOSPC (No space left on device)\n'
                                   '12 read(3</tmp/cre-test/input.txt>, "", 4096) = 0\n'
                                   '12 +++ exited with 0 +++\n')
        self.assertTrue(health["complete"])
        self.assertEqual([13, 11], [e["bytes"] for e in events])
        self.assertEqual("ENOSPC", health["scoped_failed_calls"][0]["errno"])
        self.assertEqual(1, health["scoped_zero_byte_calls"])

    def test_interleaved_unfinished_calls_are_joined_by_tid(self):
        events, health = self.parse('12 read(3</tmp/cre-test/input.txt>,  <unfinished ...>\n'
                                   '13 write(4</tmp/cre-test/d2u123.tmp>, "a"..., 11 <unfinished ...>\n'
                                   '12 <... read resumed>"a"..., 13) = 13\n'
                                   '13 <... write resumed>) = 11\n'
                                   '12 --- SIGCHLD {si_signo=SIGCHLD} ---\n'
                                   '13 +++ exited with 0 +++\n'
                                   '12 +++ exited with 0 +++\n')
        self.assertTrue(health["complete"], health)
        self.assertEqual([12, 13], [e["host_tid"] for e in events])

    def test_device_descriptor_annotations_do_not_become_fixture_bytes(self):
        # Native strace 6.13 decorates /dev/null used by Wine usage output.
        events, health = self.parse('12 write(9</dev/null<char 1:3>>, "U", 1) = 1\n'
                                   '12 read(8</dev/loop0<block 7:0>>, "x", 1) = 1\n'
                                   '12 write(9</tmp/cre-test/input.txt<char 1:3>>, "x", 1) = 1\n'
                                   '12 read(3</tmp/cre-test/input.txt>, "a", 1) = 1\n'
                                   '12 +++ exited with 0 +++\n')
        self.assertTrue(health["complete"], health)
        self.assertEqual(4, health["completed_read_write_calls"])
        self.assertEqual([("read", "input.txt", 1)],
                         [(e["call"], e["file"], e["bytes"]) for e in events])

    def test_unknown_malformed_or_missing_evidence_never_becomes_complete(self):
        cases = {
            "empty": "",
            "no_termination": '12 read(3</tmp/cre-test/input.txt>, "x", 1) = 1\n',
            "truncated": '12 +++ exited with 0 +++',
            "no_pid": 'read(3</tmp/cre-test/input.txt>, "x", 1) = 1\n',
            "unknown_result": '12 read(3</tmp/cre-test/input.txt>, "x", 1) = ?\n12 +++ exited with 0 +++\n',
            "unmatched_return": '12 <... read resumed>"x", 1) = 1\n12 +++ exited with 0 +++\n',
            "missing_return": '12 read(3</tmp/cre-test/input.txt>, <unfinished ...>\n12 +++ exited with 0 +++\n',
            "wrong_call": '12 read(3</tmp/cre-test/input.txt>, <unfinished ...>\n12 <... write resumed>"x", 1) = 1\n12 +++ exited with 0 +++\n',
            "impossible_return": '12 read(3</tmp/cre-test/input.txt>, "x", 1) = 14\n12 +++ exited with 0 +++\n',
            "missing_errno": '12 read(3</tmp/cre-test/input.txt>, 0, 1) = -1\n12 +++ exited with 0 +++\n',
            "after_exit": '12 +++ exited with 0 +++\n12 read(3</tmp/cre-test/input.txt>, "x", 1) = 1\n',
            "unknown_device_annotation": '12 write(9</dev/null<unknown 1:3>>, "U", 1) = 1\n12 +++ exited with 0 +++\n',
            "unclosed_device_annotation": '12 write(9</dev/null<char 1:3>, "U", 1) = 1\n12 +++ exited with 0 +++\n',
        }
        for name, trace in cases.items():
            with self.subTest(name=name):
                self.assertFalse(self.parse(trace)[1]["complete"])

    def test_scope_has_component_boundary_and_fixed_names(self):
        events, health = self.parse('12 read(3</tmp/cre-test2/input.txt>, "x", 1) = 1\n'
                                   '12 write(4</tmp/cre-test/sub/input.txt>, "x", 1) = 1\n'
                                   '12 read(3<pipe:[1]>, "x", 1) = 1\n'
                                   '12 +++ exited with 0 +++\n')
        self.assertTrue(health["complete"])
        self.assertEqual([], events)

    def test_snapshot_refuses_symlink_and_oversize(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"file"
            p.write_bytes(b"x" * 1025)
            with self.assertRaises(ValueError): sensor.fixture_bytes(p)
            link=Path(d)/"link";link.symlink_to(p)
            with self.assertRaises(OSError): sensor.fixture_bytes(link)
            self.assertIsNone(sensor.fixture_bytes(Path(d)/"missing"))

    def test_wrong_reference_rejected_before_output_creation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"wrong.exe";p.write_bytes(b"not the pinned PE")
            output=Path(d)/"out"
            run=subprocess.run([sys.executable,str(Path(sensor.__file__)),"--reference",str(p),"--outputdir",str(output)],capture_output=True,timeout=5)
            self.assertEqual(2,run.returncode)
            self.assertFalse(output.exists())
            self.assertIn(b"pinned dos2unix",run.stderr)

    def test_unavailable_tracer_retains_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);program=root/"fixture";program.write_text("unused")
            result=sensor.probe(str(root/"missing-strace"),sys.executable,program,root,"unavailable",[])
            self.assertIsNone(result["exit_code"])
            self.assertFalse(result["capture"]["complete"])
            self.assertTrue(result["capture"]["capture_errors"])
            self.assertEqual([],result["transfers"])


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("strace"), "Linux strace backend unavailable")
class NativeHostSensor(unittest.TestCase):
    """These prove Linux host sensing, not Wine or released-PE behavior."""
    script = '''import os,sys,time
if "--hang" in sys.argv:time.sleep(5)
if "--unknown" in sys.argv:sys.exit(1)
if "--denied" in sys.argv:
    fd=os.open("input.txt",os.O_RDONLY)
    try:os.write(fd,b"x")
    except OSError:sys.exit(3)
    sys.exit(99)
source=os.open("input.txt",os.O_RDONLY)
data=os.read(source,4096);os.close(source)
target=os.open("d2u123.tmp",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
os.write(target,data.replace(b"\\r\\n",b"\\n"));os.close(target)
os.rename("d2u123.tmp","output.txt")
'''

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as d:
            run=subprocess.run([shutil.which("strace"),"-o",str(Path(d)/"probe"),"/usr/bin/true"],capture_output=True,timeout=5)
        if run.returncode:
            raise unittest.SkipTest("actual strace prerequisite failed: " + run.stderr.decode(errors="replace")[:500])

    def test_actual_positive_negative_and_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);program=root/"fixture.py";program.write_text(self.script)
            positive=sensor.probe(shutil.which("strace"),sys.executable,program,root,"positive",[])
            self.assertTrue(positive["capture"]["complete"],positive)
            self.assertEqual(0,positive["exit_code"])
            self.assertTrue(positive["input_unchanged"])
            self.assertEqual(sensor.digest(sensor.OUTPUT),positive["output_sha256"])
            self.assertEqual(13,sum(e["bytes"] for e in positive["transfers"] if e["file"]=="input.txt" and e["call"]=="read"))
            self.assertEqual(11,sum(e["bytes"] for e in positive["transfers"] if e["file"]=="d2u123.tmp" and e["call"]=="write"))
            repeated=sensor.probe(shutil.which("strace"),sys.executable,program,root,"repeated",[])
            self.assertTrue(repeated["capture"]["complete"],repeated)
            self.assertEqual(positive["output_sha256"],repeated["output_sha256"])
            self.assertEqual([(e["file"],e["call"],e["bytes"]) for e in positive["transfers"]],[(e["file"],e["call"],e["bytes"]) for e in repeated["transfers"]])
            negative=sensor.probe(shutil.which("strace"),sys.executable,program,root,"negative",["--unknown"])
            self.assertTrue(negative["capture"]["complete"],negative)
            self.assertEqual(1,negative["exit_code"])
            self.assertEqual([],negative["transfers"])
            self.assertIsNone(negative["output_sha256"])
            with mock.patch.object(sensor,"TRACE_TIMEOUT",0.05):
                timeout=sensor.probe(shutil.which("strace"),sys.executable,program,root,"timeout",["--hang"])
            self.assertFalse(timeout["capture"]["complete"])
            self.assertIn("timed out",timeout["capture"]["capture_errors"][0])
            denied=sensor.probe(shutil.which("strace"),sys.executable,program,root,"denied",["--denied"])
            self.assertTrue(denied["capture"]["complete"],denied)
            self.assertEqual(3,denied["exit_code"])
            self.assertEqual("EBADF",denied["capture"]["scoped_failed_calls"][0]["errno"])
            self.assertTrue(denied["input_unchanged"])
            with mock.patch.object(sensor,"TRACE_LIMIT",512):
                capped=sensor.probe(shutil.which("strace"),sys.executable,program,root,"capped",[])
            self.assertFalse(capped["capture"]["complete"])
            self.assertTrue(any("retention limit" in e for e in capped["capture"]["capture_errors"]),capped)
            (root/"receipt.json").write_text(json.dumps({"positive":positive,"negative":negative,"timeout":timeout}))


if __name__ == "__main__":
    unittest.main()
