#!/usr/bin/env python3
import json,sys
from pathlib import Path
def check(c,m):
 if not c:raise SystemExit(m)
r=json.loads(Path(sys.argv[1]).read_bytes());v,head=sys.argv[2:];t=r["tcg"]
check(r["sourceSha"]==head and r["experiment"]=="cre-asc-irq-native/v3-nonrunning-reset","identity")
check(r["upstreamQemuSha"]=="698104725efad4b29079d857dfdebbd804e34c99" and len(r["qemuSha256"])==64,"QEMU identity")
check(t["firstBootGuestCP0Witness"] and t["resetEvent"] and t["launcherRetired"] and t["guestAssertionCountPerBoot"]==19,"first guest/reset/retirement")
check(t["beforeResetCpu"]["ip2"] and t["beforeResetCpu"]["running"] is False,"before reset")
check(t["afterResetCpu"]["runstate"] in ("paused","prelaunch") and t["afterResetCpu"]["running"] is False and not t["afterResetCpu"]["ip2"],"reset runstate and IP2")
if v=="baseline":
 check(r["qualification"]=="NOT_QUALIFIED" and int(t["afterResetCpu"]["pc"],16)&0xffffffff!=0xbfc00000 and t["stage"]=="observe_reset_cpu" and t["serialHex"]=="41424350","baseline negative")
else:
 check(r["qualification"]=="PASS_SCOPED_SYNTHETIC" and r["actualSyntheticIRQDelivery"] and int(t["afterResetCpu"]["pc"],16)&0xffffffff==0xbfc00000,"corrected reset vector")
 check(t["rebootGuestCP0Witness"] and t["serialHex"]=="4142435041424350" and t["afterRebootCpu"]["ip2"] and t["guestAliveAfterWitness"] and t["pass"] and t["unexpectedRejections"]==0,"second guest witness")
check(not r["physicalParity"] and not r["targetBoardBoot"] and not r["interruptExceptionHandlerQualified"],"scope")
print("VALIDATED_ASC_RUNSTATE_PAIR_MEMBER",v)
