#!/usr/bin/env python3
"""Independent Python CPU-side oracle for Go-generated GPU R01 reference artifacts.
Validates actual bytes, arithmetic, triangle geometry, and mutation negatives.
Not evidence of GPU instruction/driver execution or physical hardware.
"""
import argparse
import hashlib
import json
from pathlib import Path

def digest(data): return hashlib.sha256(data).hexdigest()
def edge(a,b,p): return (b[0]-a[0])*(p[1]-a[1])-(b[1]-a[1])*(p[0]-a[0])

def check_vec(raw):
    d=json.loads(raw); a,b,z=d['a'],d['b'],d['out']
    assert len(a)==len(b)==len(z)==64
    for i in range(64):
        assert type(a[i])==type(b[i])==type(z[i])==int
        assert a[i]==3*i-7 and b[i]==i*i-2*i+5
        assert z[i]==i*i+i-2

def check_mat(raw):
    d=json.loads(raw); a,b,z=d['a'],d['b'],d['out']
    assert len(a)==len(b)==len(z)==4
    for r in range(4):
        assert len(a[r])==len(b[r])==len(z[r])==4
        for c in range(4):
            assert type(z[r][c])==int
            assert a[r][c]==r+c+1
            assert b[r][c]==(2 if r==c else 0)
            assert z[r][c]==sum(a[r][k]*b[k][c] for k in range(4))==2*(r+c+1)

def check_image(data):
    header=b'P6\n128 96\n255\n'
    assert data.startswith(header)
    body=data[len(header):]
    assert len(body)==128*96*3
    a,b,c=(36,164),(128,24),(224,160)
    assert edge(a,b,c)>0
    for y in range(96):
        for x in range(128):
            p=(2*x+1,2*y+1)
            inside=all((edge(a,b,p)>=0,edge(b,c,p)>=0,edge(c,a,p)>=0))
            want=b'\xd8\x50\x37' if inside else b'\x10\x18\x20'
            off=3*(y*128+x)
            assert body[off:off+3]==want, (x,y)

def rejected(fn, bad):
    try: fn(bad)
    except (AssertionError,ValueError,TypeError,KeyError,IndexError): return True
    raise AssertionError('intentionally corrupted artifact was accepted')

def main(root):
    root=Path(root)
    v,m,p=[(root/name).read_bytes() for name in ('vector.json','matrix.json','triangle.ppm')]
    r=json.loads((root/'producer-receipt.json').read_text())
    assert r['schema']=='cre.gpu.reference/1' and r['fidelity']=='CPU_SOFTWARE_ORACLE_ONLY'
    assert all(r[k] is False for k in ('physical_gpu_executed','maxwell_isa_executed','tegra_device_executed','gpu_performance_claim'))
    assert r['vector_sha256']==digest(v) and r['matrix_sha256']==digest(m) and r['triangle_sha256']==digest(p)
    check_vec(v);check_mat(m);check_image(p)
    corrupted=json.loads(v);corrupted['out'][3]+=1
    bad_vec=json.dumps(corrupted).encode()
    corrupted=json.loads(m);corrupted['out'][1][2]+=1
    bad_mat=json.dumps(corrupted).encode()
    bad_pixel=bytearray(p);bad_pixel[-1]^=1
    negative={'vector_tamper':rejected(check_vec,bad_vec),
              'matrix_tamper':rejected(check_mat,bad_mat),
              'pixel_tamper':rejected(check_image,bytes(bad_pixel)),
              'truncated_ppm':rejected(check_image,p[:-3])}
    verdict={'schema':'cre.gpu.reference.independent/1','producer_fidelity':r['fidelity'],
             'positive':['vector_add','matmul4x4','triangle_ppm'],
             'negative_controls':negative, 'all_pass':all(negative.values()),
             'physical_gpu_executed':False,'maxwell_isa_executed':False,
             'tegra_device_executed':False}
    (root/'independent-verdict.json').write_text(json.dumps(verdict,indent=2,sort_keys=True)+'\n')
    print(json.dumps(verdict,sort_keys=True))
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('artifact_dir');args=ap.parse_args();main(args.artifact_dir)
