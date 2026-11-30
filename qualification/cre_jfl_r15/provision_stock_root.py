#!/usr/bin/env python3
"""JFL R15 local ONLY Nano SD-rootfs provisioning, safely overlay an owner-held base.

Cannot download/repackage NVIDIA stock media or modify QSPI/fuses. With --apply,
adds only read-only HIL service, opt-in signed LAN presence and an existing
user's SSH authorized public key to an *explicit mounted rootfs directory*.
The controller enrollment secret remains private/local and is never committed.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import sys

SCHEMA="cre.jfl.nano-sd-local-bootstrap/1"
ACK="I_AUTHORIZE_READONLY_HIL_ENROLLMENT"
DEV_ID=re.compile(r"^jfl-nano-[a-f0-9]{24}$")
USER=re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
BOARDS=("nano-a02","nano-b01")
BOOT_ID_RE=r"[A-Fa-f0-9-]+"
PIN_COMMAND="ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<OWNER_PRIVATE_KNOWN_HOSTS>"
UNIT_INVENTORY="""[Unit]
Description=JFL local one-time read-only Jetson inventory
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/usr/local/lib/jfl-hil/run-inventory
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/jfl-hil
[Install]
WantedBy=multi-user.target
"""
UNIT_BEACON="""[Unit]
Description=JFL HMAC-authenticated LAN presence (one-way, no commands)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/lib/jfl-hil/run-beacon
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target
"""
UNIT_TIMER="""[Unit]
Description=JFL bounded opt-in presence timer
[Timer]
OnBootSec=45s
OnUnitInactiveSec=90s
AccuracySec=5s
Unit=jfl-hil-presence.service
[Install]
WantedBy=timers.target
"""
SH_INVENTORY="""#!/bin/sh
set -eu
umask 077
mkdir -p /var/lib/jfl-hil
boot_id="$(cat /proc/sys/kernel/random/boot_id)"
case "$boot_id" in *[!a-fA-F0-9-]*|'') exit 2;; esac
exec /usr/bin/python3 /usr/local/lib/jfl-hil/readonly_hil.py --output "/var/lib/jfl-hil/boot-$boot_id.json"
"""

def sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for part in iter(lambda:f.read(1048576),b""):h.update(part)
    return h.hexdigest()

def path_inside(root,p):
    if not str(p).startswith(str(root)+os.sep):
        raise ValueError("path escapes declared stock root")
    current=p
    while current!=root:
        if current.is_symlink():
            raise ValueError("symlink in stock root write path: "+str(current.relative_to(root)))
        current=current.parent
    return p

def safe_write(root,rel,blob,mode=0o644):
    p=path_inside(root,root/rel)
    if p.exists():
        raise ValueError("won't replace existing boot/rootfs data: "+str(rel))
    p.parent.mkdir(parents=True,exist_ok=True)
    path_inside(root,p)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(blob)
    os.chmod(p,mode)

def admitted_stock_root(root,user):
    if root==Path("/") or not root.is_dir() or root.is_symlink():
        raise ValueError("no host root or non-directory stock filesystem")
    for rel in ("etc/nv_tegra_release","etc/os-release",
                "boot/extlinux/extlinux.conf","etc/passwd","etc/systemd/system"):
        p=path_inside(root,root/rel)
        if not p.exists():
            raise ValueError("not an inspected existing NVIDIA Jetson Nano rootfs: missing "+rel)
    release=(root/"etc/nv_tegra_release").read_text(errors="replace")[:256]
    if "# R32" not in release and "# R32." not in release and "R32" not in release:
        raise ValueError("unknown Nano stock JetPack/L4T release")
    extlinux=(root/"boot/extlinux/extlinux.conf").read_text(errors="replace")[:8192]
    if "LINUX" not in extlinux and "linux" not in extlinux:
        raise ValueError("no working existing stock extlinux kernel path")
    if (root/"etc/os-release").stat().st_size<12:
        raise ValueError("stock OS identity absent")
    users=(root/"etc/passwd").read_text(errors="replace").splitlines()
    found=[x.split(":") for x in users if x.startswith(user+":")]
    if len(found)!=1 or len(found[0])<7 or found[0][5]!="/home/"+user:
        raise ValueError("existing local user must be provisioned first: "+user)
    try:uid=int(found[0][2])
    except ValueError:raise ValueError("unexpected local user UID")
    try:gid=int(found[0][3])
    except ValueError:raise ValueError("unexpected local user GID")
    if (uid<1000 or uid>65000 or gid<1000 or gid>65000 or
        not (root/"home"/user).is_dir()):
        raise ValueError("local user/home not admitted")
    if not (root/"usr/bin/python3").exists() and not (root/"usr/bin/python3").is_symlink():
        raise ValueError("stock rootfs lacks required Python 3")
    return {"l4t_release_head":release.splitlines()[0][:100],"username":user,"uid":uid,"gid":gid,
            "stock_extlinux_intact":True}

def public_key(path):
    txt=path.read_text(errors="strict").strip()
    parts=txt.split()
    if len(parts)<2 or len(parts)>3 or parts[0]!="ssh-ed25519":
        raise ValueError("owner-provided public SSH key must be one ssh-ed25519 key")
    import base64
    try:
        decoded=base64.b64decode(parts[1],validate=True)
    except Exception as e:raise ValueError("invalid owner public SSH key") from e
    if len(decoded)<40 or len(decoded)>512 or not decoded.startswith(b"\x00\x00\x00\x0bssh-ed25519"):
        raise ValueError("invalid Ed25519 key material")
    return (parts[0]+" "+parts[1]+"\n").encode()

def private_controller(ip,port):
    address=ipaddress.ip_address(ip)
    if not address.is_private or address.is_unspecified or address.is_multicast:
        raise ValueError("private LAN controller address required")
    if not (1024<=port<=65535):
        raise ValueError("unprivileged TCP/UDP port required")
    return str(address),port

def beacon_binary(path):
    b=path.read_bytes()
    if len(b)<100000 or b[:6]!=b"\x7fELF\x02\x01" or int.from_bytes(b[18:20],"little")!=183:
        raise ValueError("original cross-compiled static AArch64 beacon binary missing")
    return b

def provision(args):
    root=args.root.resolve()
    if not USER.fullmatch(args.user):
        raise ValueError("invalid local user")
    if args.board not in BOARDS:
        raise ValueError("only inventoried Nano A02/B01 candidate profiles")
    stock=admitted_stock_root(root,args.user)
    owner=public_key(args.owner_key)
    controller=private_controller(args.controller_ip,args.controller_port)
    beacon=beacon_binary(args.beacon)
    source=args.collector.read_bytes()
    if b"cre.jfl.owner-device-readonly-inventory/1" not in source:
        raise ValueError("not the existing JFL read-only inventory code")
    target_files=[
       "etc/jfl-hil/enrollment.key","etc/jfl-hil/device-id",
       "usr/local/lib/jfl-hil/readonly_hil.py","usr/local/lib/jfl-hil/run-inventory",
       "usr/local/lib/jfl-hil/run-beacon","usr/local/bin/jfl-hil-beacon",
       "etc/systemd/system/jfl-hil-inventory.service",
       "etc/systemd/system/jfl-hil-presence.service",
       "etc/systemd/system/jfl-hil-presence.timer"
    ]
    for rel in target_files:
        if path_inside(root,root/rel).exists():
            raise ValueError("refuse reuse of existing HIL enrollment or service: "+rel)
    sshdir=path_inside(root,root/"home"/args.user/".ssh")
    authorized=path_inside(root,sshdir/"authorized_keys")
    if sshdir.exists() and (not sshdir.is_dir() or sshdir.is_symlink()):
        raise ValueError("existing .ssh directory invalid")
    if authorized.exists() and (authorized.is_symlink() or not authorized.is_file()):
        raise ValueError("existing authorized_keys not a safe regular file")
    if args.private_host_dir.exists():
        raise ValueError("controller private output directory must be new")
    result={
        "schema":SCHEMA,
        "board_profile_requested":args.board,
        "board_profile_physical_verified":False,
        "stock_release":stock["l4t_release_head"],
        "owner_username":args.user,
        "stock_extlinux_left_unchanged":True,
        "stock_bootloader_partitions_touched":False,
        "stock_kernel_or_dtb_replaced":False,
        "stock_image_downloaded_or_redistributed":False,
        "ssh_public_key_enrollment_requested":True,
        "sshd_service_status":"EXISTING_OS_CONFIGURATION_NOT_CHANGED",
        "controller_destination":str(controller[0])+":"+str(controller[1]),
        "controller_auto_commands":False,
        "network_beacon_authenticated_one_way_only":True,
        "physical_hardware_booted":False,
        "real_hil_recovery_verified":False,
        "firmware_flash_or_fuse_programming":False,
        "read_only_inventory_at_boot":True,
        "operation":"DRY_RUN_PLAN" if not args.apply else "LOCAL_OWNER_STOCK_ROOT_OVERLAY_APPLIED"
    }
    if not args.apply:
        return result
    if args.ack!=ACK:
        raise ValueError("apply requires explicit owner enrollment acknowledgement")
    secret=secrets.token_bytes(32)
    devid="jfl-nano-"+secrets.token_hex(12)
    args.private_host_dir.mkdir(mode=0o700,parents=True,exist_ok=False)
    os.chmod(args.private_host_dir,0o700)
    old=os.umask(0o077)
    try:
        private_key=args.private_host_dir/"enrollment.key"
        fd=os.open(private_key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f:f.write(secret)
        run_beacon=(
          "#!/bin/sh\nset -eu\n"
          "id=\"$(cat /etc/jfl-hil/device-id)\"\n"
          "exec /usr/local/bin/jfl-hil-beacon -mode send "
          "-key /etc/jfl-hil/enrollment.key -id \"$id\" "
          "-controller '"+controller[0]+":"+str(controller[1])+"'\n"
        ).encode()
        data=[
            ("etc/jfl-hil/enrollment.key",secret,0o600),
            ("etc/jfl-hil/device-id",(devid+"\n").encode(),0o600),
            ("usr/local/lib/jfl-hil/readonly_hil.py",source,0o644),
            ("usr/local/lib/jfl-hil/run-inventory",SH_INVENTORY.encode(),0o755),
            ("usr/local/lib/jfl-hil/run-beacon",run_beacon,0o755),
            ("usr/local/bin/jfl-hil-beacon",beacon,0o755),
            ("etc/systemd/system/jfl-hil-inventory.service",UNIT_INVENTORY.encode(),0o644),
            ("etc/systemd/system/jfl-hil-presence.service",UNIT_BEACON.encode(),0o644),
            ("etc/systemd/system/jfl-hil-presence.timer",UNIT_TIMER.encode(),0o644)
        ]
        for rel,blob,mode in data:
            safe_write(root,rel,blob,mode)
        for service,unit in (("multi-user.target.wants/jfl-hil-inventory.service","../jfl-hil-inventory.service"),
                             ("timers.target.wants/jfl-hil-presence.timer","../jfl-hil-presence.timer")):
            target=path_inside(root,root/"etc/systemd/system"/service)
            target.parent.mkdir(parents=True,exist_ok=True)
            if target.exists() or target.is_symlink():
                raise ValueError("Unexpected systemd activation link already exists")
            target.symlink_to(unit)
        inventory_dir=path_inside(root,root/"var/lib/jfl-hil")
        inventory_dir.mkdir(parents=True,exist_ok=True)
        os.chmod(inventory_dir,0o700)
        sshdir.mkdir(mode=0o700,parents=True,exist_ok=True)
        os.chmod(sshdir,0o700)
        if os.geteuid()==0:
            os.chown(sshdir,stock["uid"],stock["gid"])
        elif sshdir.stat().st_uid!=stock["uid"]:
            raise ValueError("SSH directory requires root ownership correction; apply with sudo")
        if authorized.exists():
            existing=authorized.read_bytes()
            if owner not in existing.splitlines(keepends=True):
                with authorized.open("ab") as f:
                    if existing and not existing.endswith(b"\n"):f.write(b"\n")
                    f.write(owner)
        else:
            safe_write(root,("home/"+args.user+"/.ssh/authorized_keys"),owner,0o600)
        os.chmod(authorized,0o600)
        if os.geteuid()==0:
            os.chown(authorized,stock["uid"],stock["gid"])
        elif authorized.stat().st_uid!=stock["uid"]:
            raise ValueError("SSH key file ownership requires sudo on mounted rootfs")
        # Controller is explicitly local only. Enroll via pinned SSH host key
        # in a subsequent offline pairing step; never accept TOFU or send secrets
        # to GitHub Actions.
        receipt={
          "schema":SCHEMA,"device_id":devid,
          "controller_private_key_path":str(private_key),
          "controller_bind":controller[0]+":"+str(controller[1]),
          "ssh_host_key_verified":False,"remote_execution_enabled":False,
          "source_binary_sha256":hashlib.sha256(beacon).hexdigest(),
          "physical_hardware_attested":False
        }
        desc=args.private_host_dir/"enrollment.json"
        fd=os.open(desc,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:
            json.dump(receipt,f,sort_keys=True,indent=2);f.write("\n")
        result["enrolled_id"]=devid
        result["private_host_pairing_descriptor_written"]=True
        result["private_host_secret_not_publicly_exported"]=True
    finally:
        os.umask(old)
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--user",required=True)
    p.add_argument("--board",choices=BOARDS,required=True)
    p.add_argument("--owner-key",type=Path,required=True)
    p.add_argument("--beacon",type=Path,required=True)
    p.add_argument("--collector",type=Path,required=True)
    p.add_argument("--controller-ip",required=True)
    p.add_argument("--controller-port",type=int,default=45881)
    p.add_argument("--private-host-dir",type=Path,required=True)
    p.add_argument("--apply",action="store_true",default=False)
    p.add_argument("--ack",default="")
    a=p.parse_args()
    try:
        result=provision(a)
        print(json.dumps(result,sort_keys=True,indent=2))
        return 0
    except (ValueError,OSError) as e:
        print("JFL_HIL_STOCK_OVERLAY_REFUSED: "+str(e),file=sys.stderr)
        return 2
if __name__=="__main__":
    sys.exit(main())
