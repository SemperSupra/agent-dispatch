#!/usr/bin/env python3
"""D0g: bounded pathname/family and post-run guest resource observation.

Do not print addresses, paths, raw traces, protocol data, or infer readiness.
Never create a directory, socket, trust data, or substitute an endpoint here.
Resolve only within the disposable guest root, including stock guest symlinks.
"""
import collections,pathlib,re,stat,unittest,tempfile,json
from loader import resolve_guest
P=pathlib.Path
FAMILY=re.compile(r"\bsa_family=(AF_[A-Z0-9_]+)\b")
UNIX_PATH=re.compile(r'\bsun_path="(/[A-Za-z0-9_./+-]{1,103})"(?=[,}])')
ABSTRACT=re.compile(r'\bsun_path=@"')
RELATIVE=re.compile(r'\bsun_path="([^/"\\][^"\\]{0,102})"(?=[,}])')

def shape(args):
    m=FAMILY.search(args)
    if not m:return "UNDECODED",None
    fam=m[1]
    if fam not in ("AF_UNIX","AF_LOCAL"):
        return fam if fam in ("AF_INET","AF_INET6","AF_NETLINK","AF_PACKET") else "OTHER_FAMILY",None
    if ABSTRACT.search(args):return "UNIX_ABSTRACT",None
    m=UNIX_PATH.search(args)
    if m:
        path=m[1]
        if any(c in (".","..") for c in path.split("/")):return "UNIX_UNSAFE_OR_UNDECODED",None
        return "UNIX_ABSOLUTE",path
    if RELATIVE.search(args):return "UNIX_RELATIVE",None
    return "UNIX_UNDECODED",None

def canonical_parent(root,path):
    """Resolve the parent even when a final directory component is missing.
    Never follow a host symlink. A missing intermediate component is UNKNOWN
    unless the loader's bounded guest resolver establishes its parent.
    """
    parent=P(path).parent
    try:
        p,n=resolve_guest(root,str(parent))
        return ("DIRECTORY_PRESENT" if stat.S_ISDIR(p.lstat().st_mode) else "PARENT_NOT_DIRECTORY",
                "/"+p.relative_to(root).as_posix(),n)
    except FileNotFoundError:
        # A missing leaf parent may still be resolved via an existing prefix.
        try:
            p,n=resolve_guest(root,str(parent.parent))
            if not stat.S_ISDIR(p.lstat().st_mode):return "PARENT_UNKNOWN",None,0
            leaf=p/parent.name
            if leaf.is_symlink() or leaf.exists():return "PARENT_ABSENT",None,0
            return "PARENT_ABSENT","/"+leaf.relative_to(root).as_posix(),n
        except (OSError,ValueError):return "PARENT_ABSENT",None,0
    except (OSError,ValueError):return "PARENT_UNKNOWN",None,0

def canonical_endpoint(root,path):
    state,parent,links=canonical_parent(root,path)
    if parent is None:return None
    return str(P(parent)/P(path).name)

def parent_family(path):
    if path is None:return "UNRESOLVED"
    if path=="/var/run" or path.startswith("/var/run/"):return "VOLATILE_RUN"
    if path=="/var/tmp" or path.startswith("/var/tmp/"):return "VOLATILE_TMP"
    if path=="/var" or path.startswith("/var/"):return "OTHER_VOLATILE"
    if path=="/run" or path.startswith("/run/"):return "RUN_ALIAS_OR_TREE"
    if path=="/tmp" or path.startswith("/tmp/"):return "TMP_ALIAS_OR_TREE"
    if path=="/dev" or path.startswith("/dev/"):return "DEVICE_TREE"
    if path=="/etc" or path.startswith("/etc/"):return "CONFIG_TREE"
    return "OTHER_TREE"

def facts(root,binds,consumers,provider,library_paths=()):
    # Caller supplies only already attributed watched-scope events. Use
    # post-run snapshot, not an assertion of directory state at syscall time.
    sources=[provider,*library_paths]
    if len(sources)>64:raise ValueError("source object budget")
    raw=[]
    for p in sources:
        if p.stat().st_size>32*1024*1024:raise ValueError("source byte budget")
        raw.append(p.read_bytes())
    if sum(map(len,raw))>64*1024*1024:raise ValueError("total source byte budget")
    ccanon={q for p in consumers if (q:=canonical_endpoint(root,p)) is not None}
    rows=[]
    for args,status,role in binds:
        typ,path=shape(args)
        row={"addressShape":typ,"result":status,"traceeRole":role,
             "literalConsumerMatch":False,"canonicalConsumerMatch":False,
             "postRunParentState":"UNDECODED","resolvedParentFamily":"UNRESOLVED",
             "exactLiteralInProvider":False,"exactLiteralInClosureObjects":0}
        if path is not None:
            state,parent,links=canonical_parent(root,path)
            cpath=canonical_endpoint(root,path)
            literal=path.encode("ascii")+b"\0"
            row.update(literalConsumerMatch=path in consumers,
                       canonicalConsumerMatch=cpath is not None and cpath in ccanon,
                       postRunParentState=state,resolvedParentFamily=parent_family(parent),
                       parentAliasTraversalCount=links,
                       exactLiteralInProvider=literal in raw[0],
                       exactLiteralInClosureObjects=sum(literal in b for b in raw[1:]))
        rows.append(row)
    return {"observedBindCount":len(rows),"consumerCandidates":len(consumers),
            "consumerCanonicalCandidates":len(ccanon),"bindObservations":rows,
            "claim":"BOUNDED_POST_RUN_RESOURCE_CONTEXT","providerReadyVerified":False}

class Controls(unittest.TestCase):
    def test_shapes(self):
        for a,w in [('3,{sa_family=AF_UNIX, sun_path="/tmp/fixture"},110',"UNIX_ABSOLUTE"),
                    ('3,{sa_family=AF_UNIX, sun_path=@"fixture"},110',"UNIX_ABSTRACT"),
                    ('3,{sa_family=AF_UNIX, sun_path="fixture"},110',"UNIX_RELATIVE"),
                    ('3,{sa_family=AF_UNIX, sun_path="/tmp/../fixture"},110',"UNIX_UNSAFE_OR_UNDECODED"),
                    ('3,{sa_family=AF_NETLINK},12',"AF_NETLINK")]:
            self.assertEqual(shape(a)[0],w)
    def test_alias_and_no_publication(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);(root/"var").mkdir();(root/"var/tmp").mkdir();(root/"tmp").symlink_to("/var/tmp")
            p=root/"provider";p.write_bytes(b"/tmp/fixture\0")
            r=facts(root,[('3,{sa_family=AF_UNIX, sun_path="/tmp/fixture"},110',"ENOENT","PROCESS")],{"/var/tmp/fixture"},p)
            a=r["bindObservations"][0]
            self.assertTrue(a["canonicalConsumerMatch"]);self.assertFalse(a["literalConsumerMatch"])
            self.assertTrue(a["exactLiteralInProvider"]);self.assertEqual(a["resolvedParentFamily"],"VOLATILE_TMP")
            self.assertNotIn("fixture",json.dumps(r))
    def test_missing_and_host_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);(root/"var").mkdir();(root/"tmp").symlink_to("/var/tmp")
            # Guest alias may point at absent directory. Do not follow host /var.
            state,_,_=canonical_parent(root,"/tmp/fixture");self.assertEqual(state,"PARENT_ABSENT")
            self.assertNotEqual(canonical_parent(root,"/tmp/fixture")[0],"DIRECTORY_PRESENT")
    def test_relative_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            p=P(d)/"provider";p.write_bytes(b"fixture")
            r=facts(P(d),[('3,{sa_family=AF_UNIX, sun_path="fixture"},110',"ENOENT","PROCESS")],set(),p)
            self.assertEqual(r["bindObservations"][0]["postRunParentState"],"UNDECODED")

if __name__=="__main__":unittest.main()
