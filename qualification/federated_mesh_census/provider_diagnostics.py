#!/usr/bin/env python3
"""D0c: bounded startup resource diagnostics. No provider or host changes.

Classify only closed syscall/errno/resource families. Raw paths, ioctl arguments,
data and diagnostics remain disposable. Missing search candidates are not
automatically blocking dependencies; no causation inferred from sequence alone.
"""
import collections,json,pathlib,re,unittest
P=pathlib.Path
EXTRA_TRACE="open,openat,access,faccessat,faccessat2,newfstatat,stat,readlink,readlinkat,ioctl"
MAX_LINES=20000
PATH_OPS={"open","openat","access","faccessat","faccessat2","newfstatat","stat","readlink","readlinkat"}
ERRNOS={"ENOENT","EACCES","EPERM","ENOTDIR","EROFS","EINVAL","ENODEV","ENXIO","ENOTTY","EOPNOTSUPP","ENOSYS","EAGAIN","EFAULT","ENOTSOCK","EAFNOSUPPORT"}
IOCTLS={"SIOCGIFCONF","SIOCGIFFLAGS","SIOCGIFHWADDR","SIOCGIFADDR","SIOCGIFINDEX","SIOCGIFNAME","SIOCGIFNETMASK",
        "SIOCGIFMTU","SIOCGIFBRDADDR","SIOCGIFTXQLEN","FIONREAD","FIONBIO","TCGETS","TIOCGWINSZ"}
LINE=re.compile(r"^\s*(\d+)\s+([a-zA-Z0-9_]+)\((.*)\)\s+=\s+(-?\d+)(?:\s+([A-Z][A-Z0-9_]+))?")
QUOTED=re.compile(r'^(?:[^,"]+,\s*)?"([^"\\]{1,2048})"(?=[,\s)])')
GUEST=re.compile(r"^\s*\d+\s+([a-zA-Z0-9_]+)\((.*)\)\s+=\s+(-?\d+)(?:\s+errno=(\d+))?")

def path_class(path):
    if not path or not path.startswith("/"):return "RELATIVE_OR_UNDECODED"
    if any(x==".." for x in path.split("/")):return "UNKNOWN"
    parts=P(path).parts
    if len(parts)<2:return "ROOT"
    first=parts[1]
    if first in ("lib","lib64") or path.startswith(("/usr/lib/","/usr/lib64/")):return "LIBRARY_SEARCH"
    if first in ("proc","sys","dev","run","var","tmp","etc"):return first.upper()
    if first in ("bin","sbin","usr"):return "SYSTEM_TREE"
    return "OTHER"

def ioctl_class(args):
    a=args.split(",",2)
    if len(a)<2:return "UNKNOWN"
    token=a[1].strip()
    if token in IOCTLS:return token
    return "OTHER_OR_UNDECODED"

def summarize_host(raw,exe):
    marker=re.compile(r"^\s*(\d+)\s+execve\("+re.escape(json.dumps(exe))+r",.*\)\s+=\s+0\s*$")
    producer=None;counts=collections.Counter();errors=collections.Counter();paths=collections.Counter();ioctls=collections.Counter()
    distinct={};foreign=0;gaps=0
    for i,line in enumerate(raw.splitlines()):
        if i>=MAX_LINES:raise ValueError("trace budget")
        m=marker.match(line)
        if m:
            if producer is not None:raise ValueError("multiple target execs")
            producer=int(m[1]);continue
        if producer is None:continue
        if "<unfinished ...>" in line or "resumed>" in line:
            if re.search(r"\b(?:open|openat|access|faccessat|faccessat2|newfstatat|stat|readlink|readlinkat|ioctl)\b",line):gaps+=1
            continue
        m=LINE.match(line)
        if not m:continue
        pid,name,args,ret,err=m.groups()
        if name not in PATH_OPS and name!="ioctl":continue
        if int(pid)!=producer:foreign+=1;continue
        ret=int(ret);state="SUCCESS" if ret>=0 else err if err in ERRNOS else "OTHER_FAILURE"
        counts[name]+=1
        if ret<0:errors[state]+=1
        if name=="ioctl":ioctls[(ioctl_class(args),state)]+=1
        else:
            p=QUOTED.match(args)
            cls=path_class(p[1] if p else None)
            if ret<0:
                paths[(cls,state)]+=1
                if p:distinct.setdefault((cls,state),set()).add(p[1])
    return {"targetExecObserved":producer is not None,"diagnosticSyscalls":dict(counts),
            "failedDiagnosticErrnos":dict(errors),"foreignDiagnosticLines":foreign,"diagnosticTraceGaps":gaps,
            "failedPathClasses":[{"family":a,"result":b,"count":n,"distinctDecodedPaths":len(distinct.get((a,b),set()))} for (a,b),n in sorted(paths.items())],
            "ioctlClasses":[{"request":a,"result":b,"count":n} for (a,b),n in sorted(ioctls.items())],
            "claim":"RESOURCE_CLASS_OBSERVATION_ONLY"}

def summarize_guest(raw):
    counts=collections.Counter();ioctls=collections.Counter();unknown=0
    for line in raw.splitlines():
        m=GUEST.match(line)
        if not m:continue
        name,args,ret,err=m.groups()
        if name not in PATH_OPS and name!="ioctl":continue
        counts[name]+=1
        if name=="ioctl":ioctls[("SUCCESS" if int(ret)>=0 else err if err else "UNKNOWN")]+=1
    return {"diagnosticSyscalls":dict(counts),"ioctlReturnCategories":dict(ioctls)}

def unit_order(after,before,known_names):
    def cls(x):
        if x in ("network.target","network-online.target"):return "NETWORK"
        if x in ("local-fs.target","remote-fs.target"):return "FILESYSTEM"
        if x in ("sysinit.target","basic.target","multi-user.target"):return "SYSTEM_INIT"
        if x.endswith(".service"):return "OTHER_SERVICE"
        if x.endswith(".target"):return "OTHER_TARGET"
        return "OTHER"
    result={}
    for direction,values in (("after",after),("before",before)):
        names=set(x for v in values for x in v.split())
        result[direction]={"classes":dict(collections.Counter(cls(x) for x in names)),
                           "namedEntries":len(names),"matchingUnitFilenames":len(names&known_names)}
    return result

class Controls(unittest.TestCase):
    def test_path_classes(self):
        for p,c in [("/lib/a","LIBRARY_SEARCH"),("/usr/lib64/x","LIBRARY_SEARCH"),("/proc/net/x","PROC"),("/var/run/x","VAR"),("relative","RELATIVE_OR_UNDECODED"),("/tmp/../etc","UNKNOWN")]:
            self.assertEqual(path_class(p),c)
    def test_closed_host_summary(self):
        raw='11 execve("/.cre-qemu-static", ["x"], []) = 0\n11 openat(AT_FDCWD, "/private/path", O_RDONLY) = -1 ENOENT (No such file or directory)\n11 ioctl(3, SIOCGIFCONF, {}) = -1 ENODEV (No such device)\n11 ioctl(3, 0x1234, 0) = -1 EINVAL (Invalid argument)\n'
        r=summarize_host(raw,"/.cre-qemu-static");self.assertTrue(r["targetExecObserved"])
        self.assertEqual(r["failedDiagnosticErrnos"],{"ENOENT":1,"ENODEV":1,"EINVAL":1})
        self.assertEqual(r["failedPathClasses"][0]["family"],"OTHER");self.assertNotIn("/private/path",json.dumps(r))
        self.assertEqual({x["request"] for x in r["ioctlClasses"]},{"SIOCGIFCONF","OTHER_OR_UNDECODED"})
    def test_foreign_and_gap(self):
        raw='11 execve("/.cre-qemu-static", ["x"], []) = 0\n12 ioctl(3, TCGETS, {}) = -1 ENOTTY (Inappropriate ioctl for device)\n11 openat(AT_FDCWD, <unfinished ...>\n'
        r=summarize_host(raw,"/.cre-qemu-static")
        self.assertEqual(r["foreignDiagnosticLines"],1);self.assertEqual(r["diagnosticTraceGaps"],1);self.assertEqual(r["diagnosticSyscalls"],{})
    def test_guest_errnos(self):
        r=summarize_guest("1 ioctl(3,0x1234,0) = -1 errno=19 (No such device)\n1 ioctl(3,0,0) = 0\n")
        self.assertEqual(r["ioctlReturnCategories"],{"19":1,"SUCCESS":1})
    def test_unit_order_no_names(self):
        r=unit_order(["network.target opaque.service"],["basic.target"],{"network.target"})
        self.assertEqual(r["after"],{"classes":{"NETWORK":1,"OTHER_SERVICE":1},"namedEntries":2,"matchingUnitFilenames":1})
        self.assertNotIn("opaque",json.dumps(r))

if __name__=="__main__":unittest.main()
