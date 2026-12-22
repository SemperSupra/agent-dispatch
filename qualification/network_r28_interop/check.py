#!/usr/bin/env python3
"""Independent transcript oracle for R28; errors/missing witnesses hold."""
import re,sys
from pathlib import Path
def exactly(lines,key):
    matches=[i for i,line in enumerate(lines) if line==key or line.startswith(key+' ')]
    if len(matches)!=1: raise SystemExit('HOLD missing/duplicate '+key)
    return matches[0]
def ordered(lines,keys):
    indices=[exactly(lines,k) for k in keys]
    if indices!=sorted(indices): raise SystemExit('HOLD order '+str(keys))
def cache(path):
    for first in (1,2):
        for policy in ('clear','retain'):
            lines=(path/f'{first}-{policy}.log').read_text().splitlines()
            keys=['WARM_CACHE_PASS','WITHDRAWAL_RELOAD_PASS']
            if policy=='clear': keys+=['CLEARED_CACHE_RECOVERY_PASS']
            else:
                found=[k for k in ('RETAINED_OLD_CACHE','RELOADED_FRESH_CACHE') if k in lines]
                if len(found)!=1: raise SystemExit('HOLD cache outcome')
                keys+=found
            ordered(lines,keys)
            other=3-first
            ip=f'fd42:41::{66+11*first}'
            alt=f'fd42:41::{66+11*other}'
            for k in (f'forwarded service.test to fd42:41::{first}',f'cached service.test is {ip}',f'forwarded fresh.test to fd42:41::{other}'):
                if not any(k in line for line in lines): raise SystemExit('HOLD cache log '+k)
            if policy=='clear' and not any(f'forwarded service.test to fd42:41::{other}' in line for line in lines):
                raise SystemExit('HOLD alternate peer')
            print(first,policy,keys[-1])
def guest(path):
    lines=path.read_text(errors='replace').splitlines()
    ordered(lines,['ISOLATED_NO_EXTERNAL_ROUTE','GUEST_CONSOLE_READY','GUEST_VERSION_PASS','GUEST_LEASE_READY','NATIVE_DNS_PASS initial','DETACHED','GUEST_LEASE_ABSENT','RESTORED','GUEST_LEASE_REACQUIRED','NATIVE_DNS_PASS recovered','NATIVE_RECOVERY_PASS'])
    def data(prefix):
        return lines[exactly(lines,prefix)].split()
    times=[float(data(k)[1]) for k in ['GUEST_LEASE_READY','DETACHED','GUEST_LEASE_ABSENT','RESTORED','GUEST_LEASE_REACQUIRED']]
    if times!=sorted(times) or not 1<=times[2]-times[1]<=150 or times[4]-times[3]>90: raise SystemExit('HOLD time')
    for phase,key in [('initial','GUEST_LEASE_READY'),('recovered','GUEST_LEASE_REACQUIRED')]:
        address=data(key)[2]
        if data('NATIVE_DNS_PASS '+phase)[2]!=address or not any('query[AAAA] service.test from '+address in l for l in lines): raise SystemExit('HOLD resolver identity')
    print('GUEST_REFERENCE_PASS','outage_seconds',round(times[2]-times[1],3),'reacquisition_seconds',round(times[4]-times[3],3))
if __name__=='__main__':
    {'cache':cache,'guest':guest}[sys.argv[1]](Path(sys.argv[2]))
