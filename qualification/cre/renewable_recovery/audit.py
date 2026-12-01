#!/usr/bin/env python3
"""Independent actual-workcell evidence reconciliation; not an executor."""
import hashlib, json, os, pathlib, subprocess
temp = pathlib.Path(os.environ["RUNNER_TEMP"])
out = temp/"cre-renewable-evidence"
bundle = (temp/"cre-renewable-work/fixture.zip").read_bytes()
digest = hashlib.sha256(bundle).hexdigest()
p, c, g = (json.loads((out/n).read_text()) for n in
           ("producer.json","consumer.json","parent.json"))
def need(ok, message):
    if not ok:
        raise RuntimeError(message)
checkout = subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
need(checkout == os.environ["CRE_EXPECTED_CHECKOUT"] == p["checkout"], "source checkout")
need(p["schema"]=="cre.renewable-recovery-producer/1" and
     c["schema"]=="cre.renewable-recovery-consumer/1" and
     g["schema"]=="cre.renewable-recovery-parent/1", "schemas")
need(all(r["historical_archive_reused"] is False for r in (p,c,g)), "historical substitution")
need(all(r["bundle_sha256"]==digest for r in (p,c,g)), "bundle binding")
need(p["bundle_bytes"]==c["bundle_bytes"]==len(bundle), "size")
need(c["outcome"]==g["outcome"]=="PASS", "terminal verdicts")
need(g["before"]==g["after"]=={"bytes":len(bundle),"sha256":digest,"seals":c["effective_seals"]} and
     c["effective_seals"] & 15 == 15, "parent witness seals")
need(all(g[k] is True for k in ("unsealed_refused","wrong_expected_refused","original_preserved","closed_refused")), "parent controls")
need(c["independent_rebuild_equal"] is True and
     c["guest_sha256"]==p["member_sha256"]["recover-mips"], "guest rebuild")
need(c["negative_admission"]==["wrong_digest","changed_archive","wrong_source","missing_member"], "negative admission")
need(c["protection"]==["write_denied","shrink_denied","grow_denied","shared_map_denied","private_cow_original_preserved"], "native protection")
actual = c["fresh_runtime_cases"]
expected = [("renewed_positive",0,"0efffaaa"),("renewed_malformed",42,"ffffffff"),("renewed_second",0,"00808080")]
need([(v["case"],v["exit"],v["output"]) for v in actual]==expected, "independent case oracle")
common={"exact_identity","effective_provider_config","exact_mount_modes","terminal_state","protected_input_unchanged","output_scope","owned_inventory_empty"}
for v in actual:
    keys=common|({"guest_malformed_refusal","scratch_preserved"} if v["exit"]==42 else {"guest_success_and_denial_path","independent_recovered_bytes"})
    need(set(v["checks"])==keys and all(x is True for x in v["checks"].values()), "runtime controls")
need(c["owned_container_inventory_empty"] is True and c["owned_image_retired"] is True, "retirement")
paths = [
    ".github/workflows/cre-renewable-recovery.yml",
    "qualification/cre/renewable_recovery/fixture.py",
    "qualification/cre/renewable_recovery/main.go",
    "qualification/cre/renewable_recovery/go.mod",
    "qualification/cre/renewable_recovery/verify_evidence.py",
    "qualification/cre/renewable_recovery/audit.py",
    "qualification/cre/renewable_recovery/operate.py",
    "qualification/cre/protected_recovery/produce.py",
    "qualification/cre/protected_recovery/recover.S",
    "qualification/cre/protected_recovery/LICENSE",
    "qualification/cre/primitive_smoke/sealed/sealed.go",
    "qualification/cre/primitive_smoke/sealed/sealed_linux_amd64.go",
]
manifest={path:hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest() for path in paths}
need(manifest["qualification/cre/protected_recovery/recover.S"]==p["member_sha256"]["recover.S"], "source bytes")
receipt={"schema":"cre.renewable-recovery-audit/1","scope":"source-known public synthetic MIPS fixture, Linux amd64 disposable Docker QEMU; not general containment",
         "outcome":"PASS","checkout":checkout,"run_id":os.environ["CRE_RUN_ID"],
         "run_attempt":os.environ["CRE_RUN_ATTEMPT"],"bundle_sha256":digest,"bundle_bytes":len(bundle),
         "native_runtime_controls":sum(len(v["checks"]) for v in actual),
         "source_sha256":manifest,"historical_archive_reused":False}
(out/"audit.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
print("INDEPENDENT_RENEWABLE_RECOVERY_AUDIT_PASS",digest)
