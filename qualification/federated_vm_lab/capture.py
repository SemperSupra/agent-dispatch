"""Bounded synthetic Ethernet/IPv4 ICMP evidence, not a native Mesh protocol parser."""
import hashlib
import socket
import struct

A = socket.inet_aton("192.0.2.1")
B = socket.inet_aton("192.0.2.2")
MAGIC = {b"\xd4\xc3\xb2\xa1":"<", b"\xa1\xb2\xc3\xd4":">",
         b"\x4d\x3c\xb2\xa1":"<", b"\xa1\xb2\x3c\x4d":">"}

def read_capture(path, payload_size=None):
    events = set()
    with path.open("rb") as f:
        hdr = f.read(24)
        if len(hdr) != 24 or hdr[:4] not in MAGIC:
            raise ValueError("pcap header")
        end = MAGIC[hdr[:4]]
        major, minor = struct.unpack(end+"HH", hdr[4:8])
        snaplen, linktype = struct.unpack(end+"II", hdr[16:24])
        if (major, minor) != (2, 4) or linktype != 1 or not 1 <= snaplen <= 262144:
            raise ValueError("pcap format")
        for _ in range(10000):
            h = f.read(16)
            if not h:
                return events
            if len(h) != 16:
                raise ValueError("pcap record")
            _, _, n, original = struct.unpack(end+"IIII", h)
            if n > min(snaplen, 65536) or original < n:
                raise ValueError("frame bound")
            p = f.read(n)
            if len(p) != n:
                raise ValueError("frame truncation")
            if n != original or n < 34 or p[12:14] != b"\x08\x00":
                continue
            ihl = (p[14] & 15)*4
            total, = struct.unpack("!H", p[16:18])
            frag, = struct.unpack("!H", p[20:22])
            if p[14] >> 4 != 4 or ihl < 20 or total < ihl+8 or 14+total > n:
                continue
            if frag & 0x3fff or p[23] != 1:
                continue
            src, dst = p[26:30], p[30:34]
            if (src,dst) not in ((A,B),(B,A)):
                continue
            icmp = p[14+ihl:14+total]
            if icmp[0] not in (0,8) or icmp[1] != 0:
                continue
            if payload_size is not None and len(icmp[8:]) != payload_size:
                continue
            events.add(("a" if src == A else "b",
                        "request" if icmp[0] == 8 else "reply",
                        icmp[4:8], hashlib.sha256(icmp[8:]).digest()))
        if f.read(1):
            raise ValueError("pcap packet budget")
    return events

def correlate(captures):
    """Require each event at both vantages, then pair by identifier/sequence/payload.
    Local timestamps are not globally ordered; this does not establish full causality.
    """
    common = captures["a"] & captures["b"]
    checks = {}
    for role, peer in (("a","b"),("b","a")):
        for kind in ("request","reply"):
            checks[role+kind+"Captured"] = any(
                s == role and k == kind for s,k,_,_ in common)
        checks[role+"MatchedEcho"] = any(
            s == role and k == "request" and (peer,"reply",identity,payload) in common
            for s,k,identity,payload in common)
    return checks
