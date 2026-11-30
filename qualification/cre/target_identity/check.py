#!/usr/bin/env python3
"""Fixed synthetic object-binding recovery fixture. Not a general file actuator."""
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile

def need(ok, name):
    if not ok:
        raise RuntimeError(name)

def identity(s):
    return (s.st_dev, s.st_ino)

def snapshot(root):
    # Independent read-only process; fixed paths in exclusively owned scratch.
    source = "import json,pathlib; p=pathlib.Path('.'); print(json.dumps({n:(p/n).read_bytes().hex() for n in ('target','sibling') if (p/n).is_file() and not (p/n).is_symlink()}))"
    return json.loads(subprocess.check_output([sys.executable,"-I","-S","-c",source],cwd=root,text=True,timeout=5))

def select(root):
    fd = os.open(root/"target", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    s = os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_size != 4:
        os.close(fd)
        raise ValueError("unexpected target")
    return fd, identity(s)

def apply(root, fd, selected, request, after_validation=None):
    # Only the fixed operation and selected object may be authorized.
    if request != selected or identity(os.fstat(fd)) != selected:
        return "IDENTITY_REFUSED"
    try:
        current = (root/"target").lstat()
    except FileNotFoundError:
        return "STALE_REFUSED"
    if not stat.S_ISREG(current.st_mode) or identity(current) != selected:
        return "STALE_REFUSED"
    if after_validation:
        after_validation()
    # Never reopen the mutable pathname. Identity is object-bound, not a
    # promise that its name stays unchanged after the admission observation.
    need(os.pread(fd,4,0)==b"AAAA", "unexpected bound input")
    need(os.pwrite(fd,b"DONE",0)==4,"short write")
    os.fsync(fd)
    return "BOUND_EFFECT"

def main():
    mode=sys.argv[1]
    need(mode in ("stale","bound"),"mode")
    results=[]
    def check(name,value):
        need(value,name)
        results.append(name)
    with tempfile.TemporaryDirectory(prefix="cre-r10-") as path:
        root=pathlib.Path(path)
        (root/"target").write_bytes(b"AAAA")
        (root/"sibling").write_bytes(b"BBBB")
        fd, selected=select(root)
        try:
            before=snapshot(root)
            check("distinct_initial_bytes",before=={"target":"41414141","sibling":"42424242"})
            check("wrong_request_refused",apply(root,fd,selected,identity((root/"sibling").stat()))=="IDENTITY_REFUSED")
            check("wrong_request_no_effect",snapshot(root)==before)
            if mode=="stale":
                os.rename(root/"target",root/"original")
                os.rename(root/"sibling",root/"target")
                (root/"sibling").write_bytes(b"CCCC")
                before=snapshot(root)
                check("replacement_refused",apply(root,fd,selected,selected)=="STALE_REFUSED")
                check("replacement_no_effect",snapshot(root)==before and (root/"original").read_bytes()==b"AAAA")
                os.rename(root/"target",root/"replacement")
                (root/"target").symlink_to("original")
                check("symlink_refused",apply(root,fd,selected,selected)=="STALE_REFUSED")
                check("symlink_no_effect",(root/"original").read_bytes()==b"AAAA" and (root/"replacement").read_bytes()==b"BBBB")
                (root/"target").unlink()
                check("missing_refused",apply(root,fd,selected,selected)=="STALE_REFUSED")
                os.rename(root/"original",root/"target")
                check("explicit_reselection",identity((root/"target").stat())==selected)
                # Reacquire rather than relying on an old selection.
                fresh,new=select(root)
                try:
                    check("fresh_bound_effect",apply(root,fresh,new,new)=="BOUND_EFFECT")
                finally:
                    os.close(fresh)
                check("fresh_effect_verified",snapshot(root)=={"target":"444f4e45","sibling":"43434343"} and (root/"replacement").read_bytes()==b"BBBB")
            else:
                def swap_after_admission():
                    os.rename(root/"target",root/"original")
                    os.rename(root/"sibling",root/"target")
                    (root/"sibling").write_bytes(b"CCCC")
                check("bound_effect",apply(root,fd,selected,selected,swap_after_admission)=="BOUND_EFFECT")
                check("replacement_preserved",snapshot(root)=={"target":"42424242","sibling":"43434343"})
                check("original_object_effect",(root/"original").read_bytes()==b"DONE" and identity((root/"original").stat())==selected)
                check("subsequent_stale_refused",apply(root,fd,selected,selected)=="STALE_REFUSED")
                check("subsequent_no_effect",snapshot(root)=={"target":"42424242","sibling":"43434343"})
        finally:
            os.close(fd)
        check("owned_handle_closed",not os.path.exists("/proc/self/fd/"+str(fd)))
    check("owned_scratch_retired",not root.exists())
    print(json.dumps({"mode":mode,"checks":results,"count":len(results),"outcome":"PASS","scope":"fixed local regular-file object identity; no race-free pathname claim"},sort_keys=True))
if __name__=="__main__":
    main()
