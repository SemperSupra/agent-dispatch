#!/usr/bin/env python3
"""Compare independently executed Go CPU and Mesa CPU raster outputs.

Inputs are *exact public-runner artifacts*, not re-created synthetic evidence.
This intentionally does not claim GPU ISA, Tegra device or physical silicon.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

W,H=128,96
HEADER=b'P6\n128 96\n255\n'
REFERENCE_SHA="cc65f325dfdcea861ed5f344ed3e6a19945cf3f4c4aac8a398b3941cc2cdb837"
MESA_SHA="9c4a27a0ff7a26c43390ed960a94c0f8bdbcddd9058743ad770fc716bb3dc56e"
BG=(16,24,32)
FG=(216,80,55)

def sha(b): return hashlib.sha256(b).hexdigest()
def edge(a,b,p): return (b[0]-a[0])*(p[1]-a[1])-(b[1]-a[1])*(p[0]-a[0])
def similar(a,b): return all(abs(int(x)-int(y))<=1 for x,y in zip(a,b))
def pixel(data,x,y): return data[len(HEADER)+3*(y*W+x):len(HEADER)+3*(y*W+x)+3]
def check_ppm(data):
    assert data.startswith(HEADER),"incorrect PPM header"
    assert len(data)==len(HEADER)+W*H*3,"invalid PPM size"

def compare(ref,mesa):
    check_ppm(ref);check_ppm(mesa)
    a,b,c=(36,164),(128,24),(224,160)
    assert edge(a,b,c)>0
    exact_differences=0
    core=0
    edge_zone=0
    first_diffs=[]
    diff=bytearray(W*H*3)
    for y in range(H):
        for x in range(W):
            p=(2*x+1,2*y+1)
            margin=min(edge(a,b,p),edge(b,c,p),edge(c,a,p))
            r,m=pixel(ref,x,y),pixel(mesa,x,y)
            if r!=m:
                exact_differences+=1
                if len(first_diffs)<12:first_diffs.append([x,y,list(r),list(m)])
            if margin>=400:
                assert similar(r,FG) and similar(m,FG),(x,y,"strict interior")
                core+=1
            elif margin<=-400:
                assert similar(r,BG) and similar(m,BG),(x,y,"strict background")
                core+=1
            else:
                edge_zone+=1
            at=3*(y*W+x)
            diff[at:at+3]=b'\xff\x22\x22' if r!=m else b'\x30\x30\x30'
    assert core>11000 and edge_zone<1000,(core,edge_zone)
    return {'strict_core_pixels':core,'edge_zone_pixels':edge_zone,
            'exact_pixel_differences':exact_differences,
            'first_differences':first_diffs},bytes(diff)

def refuse(fn,*args):
    try:fn(*args)
    except AssertionError:return True
    raise AssertionError('intentionally invalid cross-backend output accepted')

def chunk(tag,body):
    return struct.pack('>I',len(body))+tag+body+struct.pack('>I',zlib.crc32(tag+body)&0xffffffff)
def png(rows,w,h):
    data=b''.join(b'\0'+row for row in rows)
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(data,9))+chunk(b'IEND',b'')

def main(reference,mesa,out):
    reference=Path(reference).read_bytes()
    mesa=Path(mesa).read_bytes()
    assert sha(reference)==REFERENCE_SHA,"wrong retained Go source artifact"
    assert sha(mesa)==MESA_SHA,"wrong retained Mesa source artifact"
    summary,diff=compare(reference,mesa)
    corrupt_go=bytearray(reference)
    off=len(HEADER)+3*(40*W+64)
    corrupt_go[off:off+3]=b'\0\0\0'
    corrupt_mesa=bytearray(mesa)
    corrupt_mesa[len(HEADER):len(HEADER)+3]=b'\xff\xff\xff'
    flipped=HEADER+b''.join(mesa[len(HEADER)+y*W*3:len(HEADER)+(y+1)*W*3] for y in range(H-1,-1,-1))
    negatives={
      'go_interior_corruption':refuse(compare,bytes(corrupt_go),mesa),
      'mesa_background_corruption':refuse(compare,reference,bytes(corrupt_mesa)),
      'mesa_vertical_flip':refuse(compare,reference,flipped),
      'ref_digest_mutation':refuse(lambda: assert_pin(bytes(corrupt_go),REFERENCE_SHA)),
      'mesa_digest_mutation':refuse(lambda: assert_pin(bytes(corrupt_mesa),MESA_SHA)),
    }
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    refbytes=reference[len(HEADER):]
    mesabytes=mesa[len(HEADER):]
    montage_rows=[refbytes[y*W*3:(y+1)*W*3]+mesabytes[y*W*3:(y+1)*W*3] for y in range(H)]
    diff_rows=[diff[y*W*3:(y+1)*W*3] for y in range(H)]
    montage=png(montage_rows,2*W,H)
    heat=png(diff_rows,W,H)
    (out/'side-by-side.png').write_bytes(montage)
    (out/'difference.png').write_bytes(heat)
    verdict={
      'schema':'cre.gpu.cross-backend/1',
      'fidelity':'TWO_INDEPENDENT_HOST_CPU_RASTER_BACKENDS',
      'source_artifacts':[
        {'run_id':46435632558,'artifact_id':15386728784,'ppm_sha256':REFERENCE_SHA},
        {'run_id':46435944216,'artifact_id':15387362374,'ppm_sha256':MESA_SHA},
      ],
      'comparison':summary,'negative_controls':negatives,
      'montage_sha256':sha(montage),'difference_sha256':sha(heat),
      'maxwell_isa_executed':False,'tegra_device_executed':False,
      'physical_gpu_executed':False,'pass':all(negatives.values())
    }
    (out/'comparison-verdict.json').write_text(json.dumps(verdict,sort_keys=True,indent=2)+'\n')
    print(json.dumps(verdict,sort_keys=True))
    assert verdict['pass']

def assert_pin(data,expected):
    assert sha(data)==expected,"artifact digest disagreement"

if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('--reference',required=True)
    a.add_argument('--mesa',required=True)
    a.add_argument('--out',required=True)
    args=a.parse_args()
    main(args.reference,args.mesa,args.out)
