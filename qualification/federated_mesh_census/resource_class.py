#!/usr/bin/env python3
"""Classify witnessed UNIX resources against fixed conventional public categories.

No arbitrary resource names, messages, credentials, or raw traces leave memory.
Path class and descriptor type do not establish causal role or service ownership.
"""
import collections,json,re,unittest
from ipc_witness import HOST_LINE,MAX_LINES,host_connects

CONVENTIONAL={
    "SYSTEM_LOG":{"/dev/log","/run/systemd/journal/dev-log","/var/run/systemd/journal/dev-log"},
    "JOURNAL":{"/run/systemd/journal/socket","/var/run/systemd/journal/socket"},
    "NAME_SERVICE_CACHE":{"/run/nscd/socket","/var/run/nscd/socket"},
    "SYSTEM_MESSAGE_BUS":{"/run/dbus/system_bus_socket","/var/run/dbus/system_bus_socket"},
    "SERVICE_NOTIFICATION":{"/run/systemd/notify","/var/run/systemd/notify"},
}
KINDS={"SOCK_STREAM","SOCK_DGRAM","SOCK_SEQPACKET","SOCK_RAW","SOCK_RDM"}

def resource_class(path):
    if path is None:return "UNDECODED"
    return next((k for k,v in CONVENTIONAL.items() if path in v),"OTHER_ABSOLUTE_UNIX")

def facts(raw,exe):
    producer,rows,scope=host_connects(raw,exe)
    marker=re.compile(r"^\s*(\d+)\s+execve\("+re.escape(json.dumps(exe))+r",.*\)\s+=\s+0\s*$")
    active=False;fds={};records=[];gaps=0
    for i,line in enumerate(raw.splitlines()):
        if i>=MAX_LINES:raise ValueError("trace budget")
        m=marker.match(line)
        if m:
            if active:raise ValueError("multiple exec")
            active=True;continue
        if not active:continue
        if "<unfinished ...>" in line or "resumed>" in line:
            gaps+=1;continue
        m=HOST_LINE.match(line)
        if not m:continue
        pid,name,args,ret,_=m.groups();ret=int(ret)
        if int(pid)!=producer:continue
        fields=args.split(",")
        if name=="socket" and ret>=0:
            tokens=fields[1].strip().split("|") if len(fields)>1 else []
            kind=tokens[0].strip() if tokens else ""
            fds[ret]=kind if kind in KINDS and fields[0].strip() in ("AF_UNIX","AF_LOCAL") else "UNKNOWN"
        elif name=="close" and ret==0:
            try:fds.pop(int(fields[0]),None)
            except ValueError:gaps+=1
        elif (name in ("dup","dup2","dup3") and ret>=0) or (name=="fcntl" and ret>=0 and "F_DUPFD" in args):
            try:fds[ret]=fds.get(int(fields[0]),"UNKNOWN")
            except ValueError:gaps+=1
        elif name=="connect":
            try:
                fd=int(fields[0]);records.append((fd,fds.get(fd,"UNKNOWN")))
            except ValueError:gaps+=1
    coherent=bool(rows and active and not gaps and not scope["foreignSocketOrConnectLines"]
        and not scope["unfinishedOrResumedLines"] and [x[0] for x in rows]==[x[0] for x in records]
        and all(x[2]=="UNIX" and x[3]=="UNIX" and x[4] is not None for x in rows)
        and all(x[1]!="UNKNOWN" for x in records))
    return {"claim":"CONVENTIONAL_RESOURCE_PATH_AND_SOCKET_KIND" if coherent else "UNKNOWN",
        "orderedDescriptorKindWitness":coherent,
        "resourceClasses":dict(collections.Counter(resource_class(x[4]) for x in rows)) if coherent else {},
        "descriptorKinds":dict(collections.Counter(x[1] for x in records)) if coherent else {},
        "resourceCausalRoleVerified":False,"endpointOwnerVerified":False,"meshSpecificResourceVerified":False}

class Controls(unittest.TestCase):
    def trace(self,path="/dev/log",kind="SOCK_DGRAM"):
        return ('11 execve("/.cre-qemu-static", ["x"], []) = 0\n'
                '11 socket(AF_UNIX, '+kind+'|SOCK_CLOEXEC, 0) = 3\n'
                '11 connect(3, {sa_family=AF_UNIX, sun_path="'+path+'"}, 110) = -1 ENOENT (No such file or directory)\n')
    def test_generic_logging_class(self):
        r=facts(self.trace(),"/.cre-qemu-static")
        self.assertEqual(r["resourceClasses"],{"SYSTEM_LOG":1});self.assertEqual(r["descriptorKinds"],{"SOCK_DGRAM":1})
        self.assertFalse(r["resourceCausalRoleVerified"])
    def test_exact_other_and_no_leak(self):
        r=facts(self.trace("/private/fixture","SOCK_STREAM"),"/.cre-qemu-static")
        self.assertEqual(r["resourceClasses"],{"OTHER_ABSOLUTE_UNIX":1})
        self.assertNotIn("fixture",json.dumps(r))
        self.assertEqual(resource_class("/dev/log-other"),"OTHER_ABSOLUTE_UNIX")
    def test_dup_and_reuse(self):
        t=self.trace().replace("11 connect(3", "11 dup(3) = 4\n11 close(3) = 0\n11 connect(4")
        self.assertEqual(facts(t,"/.cre-qemu-static")["descriptorKinds"],{"SOCK_DGRAM":1})
        t=t.replace("11 connect(4","11 close(4) = 0\n11 connect(4")
        self.assertFalse(facts(t,"/.cre-qemu-static")["orderedDescriptorKindWitness"])
    def test_refuse_gap_and_foreign(self):
        for suffix in ("12 socket(AF_UNIX, SOCK_DGRAM, 0) = 4\n","11 connect(3, <unfinished ...>\n"):
            self.assertFalse(facts(self.trace()+suffix,"/.cre-qemu-static")["orderedDescriptorKindWitness"])
    def test_standard_classes(self):
        for k,paths in CONVENTIONAL.items():
            for path in paths:self.assertEqual(resource_class(path),k)

if __name__=="__main__":unittest.main()
