"""No native guest or network. Test fixed-target independent readback contract."""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"scripts"))
import truenas_session_garm_census as g
from truenas_session_hot_observer import digest
from truenas_session_manifest import SessionError


class CensusTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "auth.me":{"pw_uid":950,"pw_name":"synthetic-private-principal","privilege":{"roles":["FULL_ADMIN"]},
                       "secret":"SYNTHETIC_SECRET_MARKER"},
            "core.get_jobs":[],
            "system.version":g.SYSTEM_VERSION,
            "system.host_id":"synthetic-guest",
            "system.info":{"boottime":{"$date":123},"physmem":8*2**30},
            "pool.query":[{"name":g.POOL,"guid":"123","status":"ONLINE","healthy":True}],
            "docker.config":{"pool":g.POOL},
            "docker.status":{"status":"RUNNING"},
            "app.query":[],
            "pool.dataset.query":[{"id":g.POOL}],
            "filesystem.listdir":[{"name":"baseline","type":"DIRECTORY"}],
            "filesystem.statfs":{"fstype":"zfs","dest":g.ROOT,"source":g.POOL,"avail_blocks":2**20,"blocksize":4096},
        }
        self.binding={"session_id":"fixture-session","capsule_id":"fixture-garm","manifest_sha256":"a"*64,
                      "provider":g.PROVIDER,"target_version":g.VERSION,"foundry_commit":g.FOUNDRY_REF,
                      "guest_identity_sha256":digest(self.data["system.host_id"]),
                      "boot_identity_sha256":digest(self.data["system.info"]["boottime"]),
                      "pool_identity_sha256":digest("123")}
        self.calls=[]

    def capture(self,start,mutate=None):
        def read(method, params):
            self.calls.append((method,copy.deepcopy(params)))
            value=copy.deepcopy(self.data[method])
            return mutate(method,value) if mutate else value
        ticks=iter([start,start+1])
        return g.collect(read,self.binding,max_sample_ns=10,clock_ns=lambda:next(ticks))

    def compare(self,base=None,pre=None,post=None,**kwargs):
        return g.compare(self.binding,base or self.capture(10),pre or self.capture(20),post or self.capture(40),
                         operation_started_ns=22,operation_finished_ns=39,max_sample_ns=10,
                         max_gap_ns=10,min_storage_bytes=2**30,**kwargs)

    def test_exact_scoped_projection_and_read_allowlist(self):
        s=self.capture(10)
        self.assertEqual(set(m for m,_ in self.calls),g.METHODS)
        self.assertEqual(sum(m=="auth.me" for m,_ in self.calls),2)
        self.assertEqual(sum(m=="core.get_jobs" for m,_ in self.calls),2)
        self.assertEqual(s["active_job_counts"],[0,0])
        self.assertNotIn("SYNTHETIC_SECRET_MARKER",str(s))
        self.assertNotIn("synthetic-private-principal",str(s))
        self.assertFalse(s["internal_datasets_observed"])
        query=[p for m,p in self.calls if m=="pool.dataset.query"][0]
        self.assertNotIn("exclude_internal_datasets",query[1]["extra"])
        job_query=[p for m,p in self.calls if m=="core.get_jobs"][0]
        self.assertEqual(job_query[1],{"select":["id","state"],"extra":{"raw_result":False}})

    def test_clean_is_not_complete_membrane(self):
        r=self.compare()
        self.assertEqual(r["classification"],"SCOPED_CENSUS_CLEAN_NOT_ADMITTED")
        self.assertTrue(r["no_inflight_jobs_reported"])
        for k in ("zero_unintended_residue","resource_guardrail_proven","source_custody_attested",
                  "native_launch_authorized","product_acceptance_inferred"):
            self.assertIs(r[k],False)

    def test_credential_limited_inventory_refuses(self):
        self.data["auth.me"]["privilege"]["roles"]=["READONLY_ADMIN"]
        with self.assertRaisesRegex(SessionError,"GARM_CENSUS_UNVERIFIED"):
            self.capture(10)
        self.assertFalse(any(m=="core.get_jobs" for m,_ in self.calls))

    def test_role_changes_inside_capture_refuse(self):
        count=0
        def mutate(method,value):
            nonlocal count
            if method=="auth.me":
                count+=1
                if count==2: value["pw_uid"]+=1
            return value
        with self.assertRaises(SessionError): self.capture(10,mutate)

    def test_inflight_jobs_before_or_after_refuse_clean(self):
        base,pre=self.capture(10),self.capture(20)
        for active in ([{"id":1,"state":"WAITING"}],[{"id":2,"state":"RUNNING"}]):
            self.data["core.get_jobs"]=active
            r=self.compare(base,pre,self.capture(40))
            self.assertEqual(r["classification"],"ACTIVE_JOBS_REPORTED")

    def test_malformed_or_wrong_job_states_refuse(self):
        for value in (None,{},[{"id":True,"state":"WAITING"}],[{"id":1,"state":"SUCCESS"}],
                      [{"id":1,"state":"RUNNING"},{"id":1,"state":"WAITING"}]):
            with self.subTest(value=value),self.assertRaises(SessionError):
                self.data["core.get_jobs"]=value
                self.capture(10)

    def test_owned_or_foreign_app_residue(self):
        base,pre=self.capture(10),self.capture(20)
        for name in (g.APP,"unexpected"):
            self.data["app.query"]=[{"id":name,"state":"STOPPED"}]
            self.assertEqual(self.compare(base,pre,self.capture(40))["classification"],"SCOPED_CENSUS_CONTAMINATED")

    def test_dataset_child_and_root_kind_drift(self):
        base,pre=self.capture(10),self.capture(20)
        self.data["pool.dataset.query"].append({"id":g.DATASET+"/child"})
        self.assertEqual(self.compare(base,pre,self.capture(40))["classification"],"SCOPED_CENSUS_CONTAMINATED")
        self.data["pool.dataset.query"].pop()
        self.data["filesystem.listdir"][0]["type"]="FILE"
        self.assertEqual(self.compare(base,pre,self.capture(40))["classification"],"SCOPED_CENSUS_CONTAMINATED")

    def test_dirty_pre_cannot_be_laundered_by_clean_post(self):
        base=self.capture(10)
        self.data["pool.dataset.query"].append({"id":g.DATASET})
        pre=self.capture(20)
        self.data["pool.dataset.query"].pop()
        self.assertEqual(self.compare(base,pre,self.capture(40))["classification"],"SCOPED_CENSUS_CONTAMINATED")

    def test_wrong_version_and_same_sample_reboot(self):
        self.data["system.version"]="TrueNAS-26.0.0-BETA.3"
        with self.assertRaises(SessionError): self.capture(10)
        self.data["system.version"]=g.SYSTEM_VERSION
        count=0
        def mutate(method,value):
            nonlocal count
            if method=="system.info":
                count+=1
                if count==2: value["boottime"]={"$date":456}
            return value
        with self.assertRaises(SessionError): self.capture(10,mutate)

    def test_wrong_mount_source_or_duplicate_dataset_refuses(self):
        self.data["filesystem.statfs"]["source"]="otherpool"
        with self.assertRaises(SessionError): self.capture(10)
        self.data["filesystem.statfs"]["source"]=g.POOL
        self.data["pool.dataset.query"].append({"id":g.POOL})
        with self.assertRaises(SessionError): self.capture(10)

    def test_bad_health_and_storage_are_distinct(self):
        base,pre=self.capture(10),self.capture(20)
        self.data["docker.status"]["status"]="FAILED"
        self.assertEqual(self.compare(base,pre,self.capture(40))["classification"],"SCOPED_HEALTH_UNVERIFIED")
        self.data["docker.status"]["status"]="RUNNING"
        self.data["filesystem.statfs"]["avail_blocks"]=1
        self.assertEqual(self.compare(base,pre,self.capture(40))["classification"],"STORAGE_FLOOR_REFUSED")

    def test_census_cannot_cross_operation_boundaries(self):
        base,pre=self.capture(10),self.capture(20)
        for post in (self.capture(20),self.capture(35),self.capture(100)):
            with self.subTest(post=post["started_monotonic_ns"]),self.assertRaises(SessionError):
                self.compare(base,pre,post)

    def test_cross_manifest_or_forged_complete_scope_refuses(self):
        base,pre,post=self.capture(10),self.capture(20),self.capture(40)
        for key,value in (("binding_sha256","b"*64),("internal_datasets_observed",True),
                          ("source_custody_attested",True),("full_admin_role_reported",False),
                          ("active_job_counts",[False,False])):
            with self.subTest(key=key),self.assertRaises(SessionError):
                self.compare(base,pre,{**post,key:value})

    def test_error_body_is_not_retained(self):
        def fail(method,value): raise RuntimeError("SYNTHETIC_SECRET_MARKER")
        with self.assertRaises(SessionError) as cm: self.capture(10,fail)
        self.assertNotIn("SYNTHETIC_SECRET_MARKER",str(cm.exception))


if __name__=="__main__": unittest.main()
