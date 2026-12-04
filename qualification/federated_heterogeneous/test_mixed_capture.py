import pathlib, socket, struct, tempfile, unittest
from mixed import W, PEERS, PORT, read_tcp, flow_match, no_peer_payload, capture_complete, STAGES

def frame(src,dst,sp,dp,seq,ack,payload,frag=0,ihl=5):
    tcp=struct.pack("!HHIIBBHHH",sp,dp,seq,ack,5<<4,0x18,1024,0,0)+payload
    ip=struct.pack("!BBHHHBBH4s4s",0x40+ihl,0,20+len(tcp),0,frag,64,6,0,socket.inet_aton(src),socket.inet_aton(dst))
    return b'\0'*12+b'\x08\x00'+ip+tcp

def pcap(frames,end="<"):
    return struct.pack(end+"IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1)+b''.join(
        struct.pack(end+"IIII",0,i,len(p),len(p))+p for i,p in enumerate(frames))

def read(data):
    with tempfile.TemporaryDirectory() as d:
        path=pathlib.Path(d)/"capture"
        path.write_bytes(data)
        return read_tcp(path)

TOKEN=b"baseline-a\n"
REPLY=b"echo:a:"+TOKEN
REQ=frame(W,PEERS["a"],40001,PORT,123,456,TOKEN)
RES=frame(PEERS["a"],W,PORT,40001,456,123+len(TOKEN),REPLY)

class CaptureControls(unittest.TestCase):
    def setUp(self):self.a=read(pcap([REQ,RES]))
    def test_same_flow(self):self.assertTrue(flow_match(self.a,self.a,"a",TOKEN))
    def test_missing_vantage(self):self.assertFalse(flow_match(self.a,set(),"a",TOKEN))
    def test_disjoint(self):self.assertFalse(flow_match(read(pcap([REQ])),read(pcap([RES])),"a",TOKEN))
    def test_wrong_port(self):
        bad=read(pcap([REQ,frame(PEERS["a"],W,PORT,40002,456,123+len(TOKEN),REPLY)]))
        self.assertFalse(flow_match(bad,bad,"a",TOKEN))
    def test_wrong_ack(self):
        bad=read(pcap([REQ,frame(PEERS["a"],W,PORT,40001,456,124+len(TOKEN)+10,REPLY)]))
        self.assertFalse(flow_match(bad,bad,"a",TOKEN))
    def test_wrong_payload(self):
        bad=read(pcap([REQ,frame(PEERS["a"],W,PORT,40001,456,123+len(TOKEN),b"bad")]))
        self.assertFalse(flow_match(bad,bad,"a",TOKEN))
    def test_wrong_peer(self):self.assertFalse(flow_match(self.a,self.a,"b",TOKEN))
    def test_duplicate_reorder(self):self.assertTrue(flow_match(self.a,read(pcap([RES,REQ,REQ,RES])),"a",TOKEN))
    def test_endian(self):self.assertEqual(self.a,read(pcap([REQ,RES],">")))
    def test_negative_present(self):self.assertFalse(no_peer_payload(self.a,"a",TOKEN))
    def test_negative_absent(self):self.assertTrue(no_peer_payload(self.a,"a",b"partition-a\n"))
    def test_fragment(self):self.assertFalse(read(pcap([frame(W,PEERS["a"],40001,PORT,123,456,TOKEN,frag=0x2000)])))
    def test_truncation(self):
        with self.assertRaises(ValueError):read(pcap([REQ,RES])[:-1])
    def test_invalid_ip_header(self):self.assertFalse(read(pcap([frame(W,PEERS["a"],40001,PORT,123,456,TOKEN,ihl=4)])))
    def test_drain_incomplete(self):self.assertFalse(capture_complete(self.a))
    def test_drain_all_expected(self):
        frames=[]
        for stage,wup,aup,bup in STAGES:
            for role,up in (("a",aup),("b",bup)):
                if not (wup and up):continue
                token=(stage+"-"+role+"\n").encode()
                sp=40001+len(frames)
                frames.extend([frame(W,PEERS[role],sp,PORT,123,456,token),
                    frame(PEERS[role],W,PORT,sp,456,123+len(token),b"echo:"+role.encode()+b":"+token)])
        self.assertTrue(capture_complete(read(pcap(frames))))
        self.assertFalse(capture_complete(read(pcap(frames[:-1]))))

if __name__=="__main__":unittest.main()
