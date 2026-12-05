#!/usr/bin/env python3
"""D0h: screen only ordinary stock-declared temporary storage.

No endpoint-specific creation, trust data, stock script execution, privilege
expansion or external network. The original provider alone can create sockets.
Use existing writable empty /var tmpfs and /var/run, with verified stock /tmp
alias. Keep the directory treatment independent of PID-file provisioning.
"""
import errno,os,pathlib,random,stat,unittest,tempfile
P=pathlib.Path

def stock_alias(root):
    t=root/"tmp"
    if not stat.S_ISLNK(t.lstat().st_mode):raise ValueError("stock tmp alias missing")
    if os.readlink(t) not in ("/var/tmp","var/tmp","./var/tmp"):raise ValueError("stock tmp alias unsupported")
    return True

def install_tmp(root,present,uid,gid):
    if uid==0 or gid==0:raise ValueError("root target refused")
    stock_alias(root)
    if not (os.statvfs(root).f_flag&os.ST_RDONLY):raise ValueError("stock root writable")
    v=root/"var";run=v/"run";tmp=v/"tmp"
    if not stat.S_ISDIR(v.lstat().st_mode) or os.statvfs(v).f_flag&os.ST_RDONLY:raise ValueError("runtime not writable")
    if not stat.S_ISDIR(run.lstat().st_mode) or run.stat().st_uid!=uid:raise ValueError("runtime treatment missing")
    if tmp.exists() or tmp.is_symlink():raise ValueError("tmp collision")
    if present:
        tmp.mkdir(mode=0o700);os.chown(tmp,uid,gid)
    r,w=os.pipe();pid=os.fork()
    if pid==0:
        os.close(r);code=255
        try:
            os.setgroups([]);os.setgid(gid);os.setuid(uid)
            f=tmp/".cre-tmp-write-probe"
            fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            os.close(fd);f.unlink();code=0
        except OSError as e:code=e.errno or 255
        finally:os.write(w,str(code).encode("ascii"));os.close(w);os._exit(0)
    os.close(w);data=os.read(r,16);os.close(r);_,status=os.waitpid(pid,0)
    if status or not data.isdigit():raise ValueError("probe failed")
    code=int(data)
    if code!=(0 if present else errno.ENOENT):raise ValueError("tmp treatment mismatch")
    if present and any(tmp.iterdir()):raise ValueError("probe residue")
    return {"stockTmpAliasVerified":True,"tmpDirectoryPresent":present,"nonrootWriteProbe":errno.errorcode.get(code,"SUCCESS" if code==0 else "UNKNOWN"),
            "probeResidueAbsent":True,"noEndpointOrTrustDataCreated":True}

def schedule(target):
    a=[False,True];random.Random(91+int(target)).shuffle(a)
    return [{"block":b,"runtime":"PRESENT_RW","tmpPresent":v} for b,order in ((1,a),(2,list(reversed(a)))) for v in order]

def evaluate(rows):
    if len(rows)!=4 or {x["block"] for x in rows}!={1,2}:raise ValueError("treatment cardinality")
    cells=[]
    for b in (1,2):
        group=[x for x in rows if x["block"]==b]
        if len(group)!=2 or {x["tmpPresent"] for x in group}!={True,False}:raise ValueError("treatment imbalance")
        for r in group:
            o=r["observation"];p=o.get("provider",{});t=o.get("tmpTreatment",{})
            if o["status"]!="OBSERVED_PROVIDER_STARTUP" or t.get("tmpDirectoryPresent")!=r["tmpPresent"]:raise ValueError("incomplete treatment")
            l=p["lineageWitness"]
            cells.append({"block":b,"tmpPresent":r["tmpPresent"],"lineageComplete":l["lineageComplete"],"bindResults":l["lineageBindResults"],
                          "matchedEndpointBindResults":l["matchedEndpointBindResults"],
                          "matchedEndpointListenCount":l["matchedEndpointListenCount"],
                          "launcherRunningAtObservation":p["runningAtObservation"],
                          "launcherReaped":p["launcherReaped"]})
    return {"cells":cells,"claim":"ORDINARY_TEMPORARY_STORAGE_SCREEN_ONLY","providerReadyVerified":False}

class Controls(unittest.TestCase):
    def test_schedule(self):
        for target in ("7590","3000"):
            a=schedule(target);self.assertEqual(a,schedule(target))
            self.assertEqual([x["tmpPresent"] for x in a[:2]],list(reversed([x["tmpPresent"] for x in a[2:]])))
    def test_stock_alias(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);t=root/"tmp";t.symlink_to("/var/tmp");self.assertTrue(stock_alias(root));t.unlink();t.symlink_to("/etc")
            with self.assertRaises(ValueError):stock_alias(root)
    def test_evaluate_requires_treatments(self):
        with self.assertRaises(ValueError):evaluate([])
        rows=[]
        for c in schedule("7590"):
            rows.append({**c,"observation":{"status":"OBSERVED_PROVIDER_STARTUP","tmpTreatment":{"tmpDirectoryPresent":c["tmpPresent"]},
            "provider":{"runningAtObservation":False,"launcherReaped":True,"lineageWitness":{"lineageComplete":True,"lineageBindResults":{"ENOENT":1},
            "matchedEndpointBindResults":{},"matchedEndpointListenCount":0}}}})
        self.assertEqual(len(evaluate(rows)["cells"]),4);self.assertFalse(evaluate(rows)["providerReadyVerified"])
        rows[0]["observation"]["tmpTreatment"]["tmpDirectoryPresent"]=not rows[0]["tmpPresent"]
        with self.assertRaises(ValueError):evaluate(rows)

if __name__=="__main__":unittest.main()
