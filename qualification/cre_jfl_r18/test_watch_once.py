#!/usr/bin/env python3
"""R18 native localhost HMAC presence -> mocked SSH admission holdout.

Uses the REAL compiled R15 Go UDP listener/sender on IPv4 loopback, plus
the REAL R16 offline ephemeral SSH host-key pin parser. SSH is deliberately
MOCKED: no network SSH host and no physical Jetson or remote commands.
"""
import argparse
import concurrent.futures
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ME=Path(__file__).with_name("watch_once.py")
spec=importlib.util.spec_from_file_location("jfl_r18",ME)
watch=importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)
ps=watch.pinned_ssh
DEVICE="jfl-nano-1234567890abcdef01234567"

def write_private(path,value):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    path.write_bytes(value if isinstance(value,bytes) else value.encode())
    path.chmod(0o600)

def fixture(base):
    local=base/"private"
    local.mkdir(mode=0o700)
    write_private(local/"enrollment.key",bytes(range(32)))
    write_private(local/"enrollment.json",json.dumps({
        "device_id":DEVICE,"ssh_host_key_verified":False,
        "remote_execution_enabled":False
    }))
    fake_root=base/"fixture-stock-root"
    hostdir=fake_root/"etc/ssh"
    hostdir.mkdir(parents=True)
    (fake_root/"etc/nv_tegra_release").write_text("# R32 synthetic fixture")
    admitted=ps.pair(fake_root,local,True,ps.ACK)
    assert admitted["pass"] is True
    owner=base/"local-owner-test-ed25519"
    p=subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(owner)],
                     capture_output=True,timeout=10)
    if p.returncode:
        raise RuntimeError("ephemeral SSH key generation failed")
    assert owner.stat().st_mode&0o777==0o600
    return local,owner

def port():
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1",0))
    n=sock.getsockname()[1]
    sock.close()
    if n<1024:
        return port()
    return n

def ns(folder,owner,binary,which,execute=True):
    args=argparse.Namespace()
    args.controller_dir=folder
    args.listener=binary
    args.bind="127.0.0.1:"+str(port())
    args.ssh_user="hiltest"
    args.ssh_private_key=owner
    args.presence=folder/(which+"-presence.json")
    args.output=folder/(which+"-ssh.json")
    args.window=2
    args.execute=execute
    args.ack=watch.ACK if execute else ""
    return args

def emit(binary,key,bind):
    p=subprocess.run([
        str(binary),"-mode","send","-key",str(key),
        "-id",DEVICE,"-controller",bind
    ],capture_output=True,text=True,timeout=6)
    if p.returncode:
        raise RuntimeError("real Go HMAC sender rejected localhost: "+p.stderr[:200])

def run_one(args,binary,key,fn):
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        future=executor.submit(watch.watch,args)
        time.sleep(.15)
        emit(binary,key,args.bind)
        return future.result(timeout=6)

def refuses(fn):
    try:
        fn()
    except (ValueError,OSError,subprocess.TimeoutExpired):
        return True
    return False

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--beacon",required=True,type=Path)
    args=p.parse_args()
    if not args.beacon.is_file():
        raise RuntimeError("actual source-built Go beacon required")
    with tempfile.TemporaryDirectory() as d:
        base=Path(d)
        local,owner=fixture(base)
        observed=[]
        def fake_ssh(folder,presence,username,private_key,output,execute):
            doc=json.loads(ps.private_file(presence).read_text())
            if (doc.get("pass") is not True or
                doc.get("device_id")!=DEVICE or
                doc.get("source_ip")!="127.0.0.1" or
                doc.get("device_commands_executed") is not False):
                raise ValueError("Go listener failed actual HMAC evidence admission")
            observed.append({"exec":execute,"presence":presence})
            if execute:
                ps.write_private(output,(json.dumps({
                    "schema":ps.SCHEMA,"pass":True,
                    "mode":"MOCK_SSH_ONLY",
                    "actual_remote_ssh_executed":False,
                    "physical_jetson_tested":False})+"\n").encode())
            return {"pass":True,"mode":"MOCK_READONLY_ONLY"}
        with patch.object(ps,"observe",side_effect=fake_ssh):
            positive=ns(local,owner,args.beacon,"positive",True)
            answer=run_one(positive,args.beacon,local/"enrollment.key",fake_ssh)
            assert answer["pass"] is True
            assert answer["mode"]=="AUTHENTICATED_LOCAL_PRESENCE_PLUS_PINNED_READONLY_SSH"
            assert answer["physical_owner_jetson_identified"] is False
            assert positive.output.exists() and positive.presence.exists()
            assert positive.presence.stat().st_mode&0o777==0o600
            assert positive.output.stat().st_mode&0o777==0o600
            assert observed[-1]["exec"] is True
            assert refuses(lambda:watch.eligible(positive))

            unsigned=ns(local,owner,args.beacon,"unsigned",True)
            wrong_key=base/"foreign.key"
            write_private(wrong_key,bytes(range(32,64)))
            before=len(observed)
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as e:
                failed=e.submit(watch.watch,unsigned)
                time.sleep(.15)
                emit(args.beacon,wrong_key,unsigned.bind)
                assert refuses(lambda:failed.result(timeout=5))
            assert len(observed)==before and not unsigned.output.exists()
            assert not unsigned.presence.exists()

            no_exec=ns(local,owner,args.beacon,"presence-only",False)
            result=run_one(no_exec,args.beacon,local/"enrollment.key",fake_ssh)
            assert result["pass"] is True
            assert result["mode"]=="AUTHENTICATED_LOCAL_PRESENCE_ONLY"
            assert result["private_ssh_evidence_written"] is False
            assert not no_exec.output.exists()
            assert observed[-1]["exec"] is False

        invalid=ns(local,owner,args.beacon,"invalid-approval",True)
        invalid.ack=""
        assert refuses(lambda:watch.eligible(invalid))
        invalid.ack=watch.ACK
        invalid.bind="8.8.8.8:45881"
        assert refuses(lambda:watch.eligible(invalid))
        invalid.bind="0.0.0.0:45881"
        assert refuses(lambda:watch.eligible(invalid))
        invalid.bind="127.0.0.1:45881"
        invalid.ssh_user="root"
        assert refuses(lambda:watch.eligible(invalid))
        invalid.ssh_user="hiltest"
        pinned=local/"known_hosts"
        backup=pinned.read_bytes()
        write_private(pinned,b"jfl-nano-bad-identity ssh-ed25519 AAAAAAAAAAAAAA\n")
        assert refuses(lambda:watch.eligible(invalid))
        write_private(pinned,backup)
        invalid.presence=local/"foreign"/"presence.json"
        assert refuses(lambda:watch.eligible(invalid))
        invalid.presence=local/"fresh-presence.json"
        assert watch.eligible(invalid)[0]==DEVICE

        print(json.dumps({
            "pass":True,
            "fidelity":"REAL_GO_HMAC_LOCALHOST_MOCKED_SSH_ONLY",
            "actual_go_listener_and_sender_loopback":True,
            "actual_authenticated_positive_presence":True,
            "signed_wrong_key_packet_dropped":True,
            "no_ssh_before_signed_presence":True,
            "explicit_single_readonly_action_authorized":True,
            "presence_only_mode_does_not_call_ssh_execution":True,
            "reused_receipts_refused":True,
            "foreign_known_hosts_refused":True,
            "public_and_wildcard_binds_refused":True,
            "root_user_refused":True,
            "remote_ssh_transport_mocked":True,
            "physical_owner_jetson_connected":False,
            "remote_hardware_mutation_authorized":False
        },sort_keys=True,indent=2))

if __name__=="__main__":
    main()
