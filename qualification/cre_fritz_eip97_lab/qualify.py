#!/usr/bin/env python3
"""Real QEMU 10.2 QTest and separate source-known MIPS TCG EIP97 lab.

Only artificial register state, a private synthetic test-only diagnostic port,
and exact previously observed public AVM source offsets. No crypto algorithms,
DMA, interrupt engine, original firmware or physical chip is executed here.
"""
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

UPSTREAM_QEMU = "698104725efad4b29079d857dfdebbd804e34c99"
AVM_SOURCE_SHA = "61e0969cf2c5e4fc3942eeb8da765115f1612fdf11c563428f54f2cfe45bf9dc"
HEADER_SHA = "4f68a8fb76f9910accff758be8423f03e53a32535872508b7bcba8510bc3f432"
BASE = 0x1c000000  # synthetic only, not actual FRITZ board address
VERSION = BASE + 0x1fffc
OPTIONS = BASE + 0x1fff8
CLOCK_STATE = BASE + 0x1ffe4
CLOCK_ON = BASE + 0x1ffe8
CLOCK_OFF = BASE + 0x1ffec
VERSION_VALUE = 0xe1970001  # test identifier, NOT a vendor silicon version
GUEST_OUTPUT = bytes((1, 0, 0x45))
REQUIRED_DEFINES = {
    "EIP97_VERSION": 0x1fffc,
    "EIP97_OPTIONS": 0x1fff8,
    "EIP97_CLOCK_STATE": 0x1ffe4,
    "EIP97_FORCE_CLOCK_ON": 0x1ffe8,
    "EIP97_FORCE_CLOCK_OFF": 0x1ffec,
}

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def check_source_contract(path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    if (doc.get("schema") != "cre.fritz.eip97-source-contract/v1" or
        doc.get("status") != "F0_EXACT_VENDOR_SOURCE_METADATA" or
        doc.get("archiveSha256") != AVM_SOURCE_SHA or
        doc.get("sourceFiles",{}).get("sources/eip97/eip97-regs.h",{}).get("sha256") != HEADER_SHA or
        doc.get("nativeQemuQualified") is not False or
        doc.get("stockDriverBinaryMatched") is not False):
        raise ValueError("SOURCE_CONTRACT_NOT_ADMITTED")
    candidates = doc.get("header",{}).get("numericCandidates")
    if not isinstance(candidates,list):
        raise ValueError("SOURCE_CANDIDATES_MISSING")
    got = {}
    for item in candidates:
        if not isinstance(item,dict) or not isinstance(item.get("name"),str) or not isinstance(item.get("numericValue"),int):
            raise ValueError("SOURCE_CANDIDATE_INVALID")
        if item["name"] in got:
            raise ValueError("SOURCE_CANDIDATE_DUPLICATE")
        got[item["name"]] = item["numericValue"]
    if any(got.get(name) != value for name, value in REQUIRED_DEFINES.items()):
        raise ValueError("SOURCE_REGISTER_OFFSETS_UNVERIFIED")
    return {"sourceArchiveSha256":AVM_SOURCE_SHA,
            "registerHeaderSha256":HEADER_SHA,
            "sourceContractReceiptSha256":sha(path),
            "verifiedSourceRegisterOffsets":REQUIRED_DEFINES}

def synthetic_mips_bios(path):
    # MIPS32 BE, KSEG1 0xbc020000 aliases synthetic PA 0x1c020000.
    # Big-endian word loads/stores hit EIP97 synthetic clock registers.
    # A DIFFERENT synthetic diagnostic port at KSEG1 0xbb000000 emits
    # byte 1 (on), byte 0 (off), then ASCII "E". No original firmware.
    words = [
        0x3c08bc02,  # lui t0, 0xbc02
        0x240a0001,  # addiu t2, zero, 1
        0xad0affe8,  # sw t2,-24(t0) -> synthetic CLOCK_ON
        0x8d0bffe4,  # lw t3,-28(t0) -> synthetic CLOCK_STATE
        0x00000000,  # nop
        0x3c0cbb00,  # lui t4,0xbb00 -> separate diagnostic port
        0xa18b0000,  # sb t3,0(t4), expect 1
        0xad0affec,  # sw t2,-20(t0) -> synthetic CLOCK_OFF
        0x8d0bffe4,  # lw t3,-28(t0), expect 0
        0x00000000,  # nop
        0xa18b0000,  # sb t3,0(t4)
        0x240b0045,  # addiu t3,zero,ASCII E
        0xa18b0000,  # sb t3,0(t4)
        0x1000ffff,  # infinite guest loop; host always retires process
        0x00000000,
    ]
    path.write_bytes(struct.pack(">"+len(words)*"I",*words))

def wait_for(predicate, proc, seconds=15):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if predicate():
            return
        if proc.poll() is not None:
            raise RuntimeError("QEMU_EXITED_BEFORE_WITNESS")
        time.sleep(0.025)
    raise TimeoutError("QEMU_WITNESS_DEADLINE")

def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

def command(binary,bios,diag,log):
    return [str(binary),"-machine","cre-eip97-lab","-cpu","24Kf",
            "-m","32","-nodefaults","-display","none","-monitor","none",
            "-serial","none","-nic","none","-bios",str(bios),
            "-chardev",f"file,id=crediag,path={diag}",
            "-d","guest_errors","-D",str(log)]

def qtest(binary,root):
    bios=root/"qtest-bios.bin";bios.write_bytes(b"\0"*4096)
    diag=root/"qtest-diag.bin";log=root/"qtest.log";sock=root/"q.sock"
    proc=subprocess.Popen(command(binary,bios,diag,log)+[
        "-accel","qtest","-S","-qtest",f"unix:{sock},server=on,wait=off"],
        stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    transactions=[]
    try:
        wait_for(sock.exists,proc)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(8)
            client.connect(str(sock))
            f=client.makefile("rwb",buffering=0)
            def ask(cmd):
                f.write((cmd+"\n").encode("ascii"))
                answer=f.readline(512).decode("ascii").strip()
                transactions.append({"command":cmd,"response":answer})
                if not answer.startswith(("OK","FAIL")):
                    raise ValueError("BAD_QTEST_RESPONSE")
                return answer
            def read(addr):
                response=ask(f"readl {addr:#x}")
                match=re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)",response)
                if not match: raise ValueError("NO_QTEST_READBACK")
                return int(match.group(1),16)
            def write(addr,value):
                if ask(f"writel {addr:#x} {value:#x}") != "OK":
                    raise ValueError("QTEST_POSITIVE_WRITE_FAILED")
            start = {"version":read(VERSION),"options":read(OPTIONS),
                     "clockBefore":read(CLOCK_STATE)}
            write(CLOCK_ON,1)
            after_on=read(CLOCK_STATE)
            ask(f"writel {CLOCK_ON:#x} 0x0")  # refused: wrong value
            ask(f"writel {VERSION:#x} 0x1")   # refused: read-only register
            ask(f"readl {BASE+0x100:#x}")     # refused: unimplemented register
            after_denials=read(CLOCK_STATE)
            write(CLOCK_OFF,1)
            after_off=read(CLOCK_STATE)
            f.close()
    finally:
        stop(proc)
        stderr=proc.stderr.read()
        proc.stderr.close()
    logs=log.read_text(errors="replace")
    result={
        "resetVersion":start["version"],
        "resetOptions":start["options"],
        "clockBefore":start["clockBefore"],
        "clockAfterOn":after_on,"clockAfterDenials":after_denials,
        "clockAfterOff":after_off,
        "acceptedOn":logs.count("CRE_EIP97_V1 SYNTH_CLOCK_ON"),
        "acceptedOff":logs.count("CRE_EIP97_V1 SYNTH_CLOCK_OFF"),
        "deniedWrites":logs.count("CRE_EIP97_V1 REFUSED_WRITE"),
        "deniedReads":logs.count("CRE_EIP97_V1 REFUSED_READ"),
        "qtestEventCount":len(transactions),
        "processRetired":proc.poll() is not None,
        "guestErrorsSha256":sha(log),
        "transcriptSha256":hashlib.sha256(json.dumps(transactions,sort_keys=True).encode()).hexdigest(),
        "transport": "QTEST_HOST_EXTERNAL",
    }
    result["pass"] = (
        start == {"version":VERSION_VALUE,"options":0,"clockBefore":0}
        and (after_on,after_denials,after_off)==(1,1,0)
        and (result["acceptedOn"],result["acceptedOff"],
             result["deniedWrites"],result["deniedReads"])==(1,1,2,1)
        and result["processRetired"]
    )
    return result

def tcg(binary,root):
    bios=root/"mips-guest.bin";synthetic_mips_bios(bios)
    diag=root/"tcg-diag.bin";log=root/"tcg.log"
    proc=subprocess.Popen(command(binary,bios,diag,log)+["-accel","tcg"],
                          stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        wait_for(lambda: diag.exists() and diag.read_bytes()==GUEST_OUTPUT,proc)
        alive=proc.poll() is None
    finally:
        stop(proc)
        stderr=proc.stderr.read()
        proc.stderr.close()
    logs=log.read_text(errors="replace")
    result={"guestSha256":sha(bios),"witnessHex":diag.read_bytes().hex() if diag.exists() else "",
            "guestAliveAfterEffect":alive,"processRetired":proc.poll() is not None,
            "clockOnEvents":logs.count("CRE_EIP97_V1 SYNTH_CLOCK_ON"),
            "clockOffEvents":logs.count("CRE_EIP97_V1 SYNTH_CLOCK_OFF"),
            "deniedEvents":logs.count("CRE_EIP97_V1 REFUSED_"),
            "deviceInternalSensor":"QEMU_EIP97_SYNTHETIC_HANDLER",
            "guestCPUExecution":"MIPS24KF_TCG_ORIGINAL_SYNTHETIC_BIOS"}
    result["pass"]=(result["witnessHex"]==GUEST_OUTPUT.hex() and
                   alive and result["processRetired"] and
                   result["clockOnEvents"]==1 and result["clockOffEvents"]==1 and
                   result["deniedEvents"]==0)
    return result

def main():
    if len(sys.argv)!=5:
        raise SystemExit("USAGE: qualify.py qemu-system-mips source.json receipt.json exact_sha")
    binary=Path(sys.argv[1]).resolve()
    src=Path(sys.argv[2]).resolve()
    out=Path(sys.argv[3])
    exact_sha=sys.argv[4]
    if not re.fullmatch(r"[0-9a-f]{40}",exact_sha):
        raise ValueError("SOURCE_CHECKOUT_REVISION")
    accepted_source=check_source_contract(src)
    receipt={"schema":"cre.fritz.eip97-native-synthetic/v1",
             "sourceRevision":exact_sha,
             "upstreamQemuRevision":UPSTREAM_QEMU,
             "qemuBinarySha256":sha(binary),
             "sourceContract":accepted_source,
             "qualification":"NOT_QUALIFIED",
             "sourceRegisterOffsetsBound":True,
             "stockAvmDriverExecuted":False,
             "hardwareFidelityVerified":False,
             "cryptoAlgorithmExecuted":False,
             "DMAEngineImplemented":False,
             "IRQEngineImplemented":False,
             "CRELiveAdapterConnected":False,
             "mutationAuthority":"NONE"}
    try:
        with tempfile.TemporaryDirectory(prefix="cre-eip97-") as tmp:
            root=Path(tmp)
            receipt["qtest"]=a=qtest(binary,root)
            receipt["tcg"]=b=tcg(binary,root)
        if a["pass"] and b["pass"]:
            receipt["qualification"]="PASS_SYNTHETIC_QTEST_AND_MIPS_TCG"
    except (OSError,ValueError,TimeoutError,RuntimeError,subprocess.SubprocessError) as e:
        receipt["failureClass"]=type(e).__name__
    with out.open("x",encoding="utf-8") as fp:
        json.dump(receipt,fp,sort_keys=True,indent=2);fp.write("\n")
    print(receipt["qualification"])
    return 0 if receipt["qualification"]=="PASS_SYNTHETIC_QTEST_AND_MIPS_TCG" else 2

if __name__=="__main__":
    raise SystemExit(main())
