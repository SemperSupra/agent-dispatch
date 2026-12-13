import pathlib
import struct
import tempfile
import unittest
from capture import A, B, read_capture, correlate

def frame(src, dst, kind, ident=17, seq=1, payload=b"synthetic", code=0,
          version=4, ihl=5, frag=0, total=None):
    msg = struct.pack("!BBHHH",kind,code,0,ident,seq)+payload
    ip = struct.pack("!BBHHHBBH4s4s",version*16+ihl,0,
                     20+len(msg) if total is None else total,0,frag,64,1,0,src,dst)
    return b"\x00"*12+b"\x08\x00"+ip+msg

def exchange():
    return [frame(A,B,8,17),frame(B,A,0,17),
            frame(B,A,8,18),frame(A,B,0,18)]

def pcap(frames, end="<", snaplen=65535, linktype=1):
    return struct.pack(end+"IHHIIII",0xa1b2c3d4,2,4,0,0,snaplen,linktype)+b"".join(
        struct.pack(end+"IIII",0,i,len(p),len(p))+p for i,p in enumerate(frames))

class EvidenceControls(unittest.TestCase):
    def read(self, data):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/"capture.pcap"
            p.write_bytes(data)
            return read_capture(p)

    def both(self, a, b):
        return correlate({"a":self.read(pcap(a)),"b":self.read(pcap(b))})

    def test_exact_two_way(self):
        self.assertTrue(all(self.both(exchange(),exchange()).values()))

    def test_one_vantage_only(self):
        frames=exchange()
        self.assertFalse(any(self.both(frames,[]).values()))

    def test_disjoint_union_false_positive(self):
        f=exchange()
        a=self.read(pcap(f[:2]))
        b=self.read(pcap(f[2:]))
        self.assertEqual(len({(s,k) for s,k,_,_ in a|b}),4)
        self.assertFalse(any(correlate({"a":a,"b":b}).values()))

    def test_mismatched_identifier(self):
        f=[frame(A,B,8,17),frame(B,A,0,99)]
        checks=self.both(f,f)
        self.assertTrue(checks["arequestCaptured"] and checks["breplyCaptured"])
        self.assertFalse(checks["aMatchedEcho"])

    def test_mismatched_sequence(self):
        f=[frame(A,B,8,17,1),frame(B,A,0,17,2)]
        self.assertFalse(self.both(f,f)["aMatchedEcho"])

    def test_mismatched_payload(self):
        f=[frame(A,B,8,payload=b"a"),frame(B,A,0,payload=b"b")]
        self.assertFalse(self.both(f,f)["aMatchedEcho"])

    def test_duplicate_and_reorder(self):
        f=exchange()
        self.assertTrue(all(self.both(f+f,list(reversed(f))).values()))

    def test_invalid_ipv4_and_icmp(self):
        f=[frame(A,B,8,version=6),frame(A,B,8,ihl=4),
           frame(A,B,8,frag=0x2000),frame(A,B,8,frag=1),
           frame(A,B,8,total=21),frame(A,B,8,total=65000),frame(A,B,8,code=1)]
        self.assertEqual(self.read(pcap(f)),set())

    def test_both_endiannesses(self):
        self.assertEqual(self.read(pcap(exchange(),"<")),self.read(pcap(exchange(),">")))

    def test_truncated_record(self):
        for data in (pcap(exchange())[:-1],pcap([])+b"\x00"):
            with self.subTest(data_length=len(data)), self.assertRaises(ValueError):
                self.read(data)

    def test_wrong_link_type_and_frame_bound(self):
        for data in (pcap([],linktype=101),pcap(exchange(),snaplen=10)):
            with self.subTest(data_length=len(data)), self.assertRaises(ValueError):
                self.read(data)

    def test_capture_packet_budget(self):
        p=exchange()[0]
        self.assertEqual(len(self.read(pcap([p]*10000))),1)
        with self.assertRaises(ValueError):
            self.read(pcap([p]*10001))

if __name__=="__main__":
    unittest.main()
