#!/usr/bin/env python3
"""Independent finite child, observing an inherited sealed public archive."""
import errno
import fcntl
import hashlib
import json
import mmap
import os

FD = 3
SIZE = 18894
DIGEST = "508e9fc3e55cc32815b98d76361c046fb87f5188b725fbad3ff6bd1009c45f0a"

def need(ok, name):
    if not ok:
        raise RuntimeError(name)

def read_digest():
    data = os.pread(FD, SIZE + 1, 0)
    need(len(data) == SIZE and os.fstat(FD).st_size == SIZE, "size")
    return hashlib.sha256(data).hexdigest()

def deny(name, effect):
    try:
        effect()
    except OSError as exc:
        need(exc.errno == errno.EPERM, name + " unexpected denial")
    else:
        raise RuntimeError(name + " unexpectedly allowed")
    print(name + " PASS", flush=True)

def main():
    before = read_digest()
    seals = fcntl.fcntl(FD, fcntl.F_GET_SEALS)
    need(before == DIGEST and seals & 15 == 15, "inherited bytes or effective seals")
    print("independent_descriptor_pin PASS", flush=True)
    deny("write_denied", lambda: os.pwrite(FD, b"X", 0))
    deny("shrink_denied", lambda: os.ftruncate(FD, SIZE - 1))
    deny("grow_denied", lambda: os.ftruncate(FD, SIZE + 1))
    def shared():
        with mmap.mmap(FD, SIZE, flags=mmap.MAP_SHARED,
                       prot=mmap.PROT_READ | mmap.PROT_WRITE) as view:
            view[0] ^= 1
    deny("shared_write_map_denied", shared)
    with mmap.mmap(FD, SIZE, flags=mmap.MAP_PRIVATE,
                   prot=mmap.PROT_READ | mmap.PROT_WRITE) as view:
        old = view[0]
        view[0] ^= 1
        need(view[0] != old, "private COW did not change")
    need(read_digest() == before and fcntl.fcntl(FD, fcntl.F_GET_SEALS) == seals,
         "shared bytes changed")
    print("private_cow_original_preserved PASS", flush=True)
    print(json.dumps({"bytes": SIZE, "sha256": before, "effective_seals": seals,
                      "outcome": "PASS", "scope": "independent inherited descriptor"}, sort_keys=True))
    os.close(FD)

if __name__ == "__main__":
    main()
