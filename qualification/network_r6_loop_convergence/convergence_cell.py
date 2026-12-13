#!/usr/bin/env python3
"""Synthetic observation-admission contract; pure functions, no actuator."""
import itertools,json

DOMAINS=('route','prefix','address','topology')
VALUES=('match','mismatch','unknown')

def evaluate(request,receipt):
    # Receipt producer and trust binding are external; this tests only the structural contract.
    if type(receipt) is not dict or set(receipt)!={'target','request','revision','epoch','complete','retired','observations'}:
        return 'REFUSED'
    for field in ('target','request','revision','epoch'):
        if type(receipt[field]) is not type(request[field]) or receipt[field]!=request[field]:return 'REFUSED'
    if receipt['complete'] is not True or receipt['retired'] is not True:return 'REFUSED'
    obs=receipt['observations']
    if type(obs) is not dict or set(obs)!=set(DOMAINS):return 'REFUSED'
    for domain in DOMAINS:
        v=obs[domain]
        if type(v) is not dict or set(v)!={'expected','observed'}:return 'REFUSED'
        if v['expected'] not in VALUES or v['observed'] not in VALUES:return 'REFUSED'
    if any(v['expected']!=v['observed'] for v in obs.values()):return 'DISAGREEMENT'
    if any(v['observed']=='unknown' for v in obs.values()):return 'UNKNOWN'
    if any(v['observed']=='mismatch' for v in obs.values()):return 'NOT_CONVERGED'
    return 'CONVERGED'

def fixture(a,b):
    return {'target':'synthetic-target','request':'synthetic-request','revision':7,'epoch':11,'complete':True,'retired':True,
            'observations':{d:{'expected':x,'observed':y} for d,x,y in zip(DOMAINS,a,b)}}

def main():
    from copy import deepcopy
    request={'target':'synthetic-target','request':'synthetic-request','revision':7,'epoch':11}
    # Independent exhaustive oracle using enumeration indices, not candidate branches.
    vectors=list(itertools.product(VALUES,repeat=4))
    totals={k:0 for k in ('CONVERGED','NOT_CONVERGED','UNKNOWN','DISAGREEMENT')}
    for i,a in enumerate(vectors):
        for j,b in enumerate(vectors):
            if i!=j: want='DISAGREEMENT'
            elif i==0:want='CONVERGED'
            elif 'unknown' in a:want='UNKNOWN'
            else:want='NOT_CONVERGED'
            r=fixture(a,b);before=deepcopy(r)
            got=evaluate(request,r)
            assert got==want,(i,j,got,want)
            assert evaluate(request,r)==want and r==before,'non-idempotent or mutation'
            totals[got]+=1
    baseline=fixture(('match',)*4,('match',)*4)
    negatives=[]
    for field,bad in [('target','other'),('request','old'),('revision',6),('revision',True),('epoch',10),('complete',1),('complete',False),('retired',False),('retired','true')]:
        r=deepcopy(baseline);r[field]=bad;negatives.append(r)
    for field in baseline:
        r=deepcopy(baseline);del r[field];negatives.append(r)
    for domain in DOMAINS:
        r=deepcopy(baseline);del r['observations'][domain];negatives.append(r)
        r=deepcopy(baseline);r['observations'][domain]['observed']='absent-but-unverified';negatives.append(r)
        r=deepcopy(baseline);r['observations'][domain]['expected']=True;negatives.append(r)
        r=deepcopy(baseline);r['observations'][domain]['extra']='unknown';negatives.append(r)
    r=deepcopy(baseline);r['observations']['unexpected']={'expected':'match','observed':'match'};negatives.append(r)
    negatives.extend([None,[],True])
    for r in negatives: assert evaluate(request,r)=='REFUSED',r
    # Route withdrawal alone cannot imply address retirement.
    r=fixture(('match','match','mismatch','match'),('match','match','mismatch','match'))
    assert evaluate(request,r)=='NOT_CONVERGED'
    print(json.dumps({'batch':'convergence','status':'pass','matrix_cases':len(vectors)**2,'repeat_evaluations':len(vectors)**2,'totals':totals,'negative_controls':len(negatives),'residual_address_control':True},sort_keys=True))

if __name__=='__main__':main()
