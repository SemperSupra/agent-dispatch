#!/usr/bin/env python3
"""Independent, bounded CPU geometry oracle for actual Mesa OSMesa raster pixels."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib

W,H=128,96
HEADER=b'P6\n128 96\n255\n'
BG=(16,24,32)
FG=(216,80,55)

def require(condition, reason):
    if not condition:
        raise AssertionError(reason)

def sha(b): return hashlib.sha256(b).hexdigest()
def edge(a,b,p): return (b[0]-a[0])*(p[1]-a[1])-(b[1]-a[1])*(p[0]-a[0])
def pixel_matches(observed,expected): return all(abs(int(x)-y)<=1 for x,y in zip(observed,expected))
def verify_image(data):
    require(data.startswith(HEADER), 'PPM header invalid')
    body=data[len(HEADER):]
    require(len(body)==W*H*3, 'PPM dimensions invalid')
    A,B,C=(36,164),(128,24),(224,160)
    require(edge(A,B,C)>0, 'geometry orientation invalid')
    inside=outside=0
    for y in range(H):
        for x in range(W):
            p=(2*x+1,2*y+1)
            margin=min(edge(A,B,p),edge(B,C,p),edge(C,A,p))
            rgb=body[3*(y*W+x):3*(y*W+x)+3]
            if margin>=400:
                require(pixel_matches(rgb,FG), (x,y,'interior mismatch'))
                inside+=1
            elif margin<=-400:
                require(pixel_matches(rgb,BG), (x,y,'background mismatch'))
                outside+=1
    require(inside>1500 and outside>5000, (inside,outside))
    return {'strict_interior_pixels':inside,'strict_background_pixels':outside,
            'edge_margin_units':400,'ppm_sha256':sha(data)}

def refused(data):
    try: verify_image(data)
    except AssertionError: return True
    raise AssertionError('malformed/corrupted image was accepted')

def chunk(tag,body):
    return struct.pack('>I',len(body))+tag+body+struct.pack('>I',zlib.crc32(tag+body)&0xffffffff)
def encode_png(ppm):
    require(ppm.startswith(HEADER) and len(ppm)==len(HEADER)+W*H*3, 'PNG input invalid')
    rgb=ppm[len(HEADER):]
    scan=b''.join(b'\0'+rgb[y*W*3:(y+1)*W*3] for y in range(H))
    return (b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',W,H,8,2,0,0,0))+
            chunk(b'IDAT',zlib.compress(scan,9))+chunk(b'IEND',b''))

def main(root):
    root=Path(root)
    image=(root/'triangle-mesa.ppm').read_bytes()
    renderer=(root/'renderer.txt').read_text(encoding='utf-8').splitlines()
    require(renderer and ('llvmpipe' in renderer[0].lower() or 'softpipe' in renderer[0].lower()), 'software renderer required')
    geometry=verify_image(image)
    wrong_core=bytearray(image);center=len(HEADER)+3*(40*W+64);wrong_core[center:center+3]=b'\0\0\0'
    wrong_bg=bytearray(image);wrong_bg[len(HEADER):len(HEADER)+3]=b'\xff\xff\xff'
    negatives={'corrupt_interior':refused(bytes(wrong_core)),
               'corrupt_background':refused(bytes(wrong_bg)),
               'truncated_ppm':refused(image[:-3]),
               'flipped_vertical':refused(HEADER+b''.join(
                   image[len(HEADER)+y*W*3:len(HEADER)+(y+1)*W*3]
                   for y in range(H-1,-1,-1)))}
    png=encode_png(image)
    (root/'triangle-mesa.png').write_bytes(png)
    receipt={'schema':'cre.gpu.mesa-raster/1','fidelity':'MESA_CPU_SOFTWARE_RENDER_ONLY',
             'renderer':renderer[0],'renderer_version':renderer[1] if len(renderer)>1 else 'UNKNOWN',
             'positive_geometry':geometry,'negative_controls':negatives,
             'png_sha256':sha(png),'png_size':len(png),
             'physical_gpu_executed':False,'maxwell_isa_executed':False,
             'tegra_device_executed':False,
             'pass':all(negatives.values())}
    (root/'independent-verdict.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
    require(receipt['pass'], 'independent verdict denied')
if __name__=='__main__':
    if len(sys.argv)!=2: sys.exit('usage: verify_mesa.py artifact_dir')
    main(sys.argv[1])
