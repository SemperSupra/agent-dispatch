#!/usr/bin/env python3
"""Read exact retained public diagnostic DTB with its qualified parser.
This inventory describes source-declared provider edges, not runtime binding.
"""
import argparse
import hashlib
import json
import pathlib
import zipfile

ART_SHA = 'fd49bdaa2a21e1e0ff0771c2a92ec997a026ea5d9c4048b1b948ac756e0a95b5'
DTB_SHA = '562c8c9038952abfb9bb9e8af353e1af9a29f72050df57cb0dac36c45757ae7f'
# Existing parser-only prefix retained in prior qualification artifact.
def require(ok, message):
    if not ok:
        raise ValueError(message)


def phandle_map(nodes, cells):
    result = {}
    for path, props in nodes.items():
        for name in ('phandle', 'linux,phandle'):
            if name in props:
                value = cells(props[name])
                require(len(value) == 1 and value[0] not in (0, 0xffffffff), 'invalid phandle')
                h = value[0]
                require(h not in result or result[h] == path, 'duplicate phandle')
                result[h] = path
    return result


def references(nodes, cells, handles, path, prop, width):
    data = cells(nodes[path].get(prop, b''))
    rows = []
    i = 0
    while i < len(data):
        h = data[i]
        i += 1
        require(h in handles, 'unknown provider phandle')
        provider = handles[h]
        n = cells(nodes[provider].get(width, b''))
        require(len(n) == 1 and n[0] <= 16 and i + n[0] <= len(data), 'invalid provider argument width')
        args = data[i:i+n[0]]
        i += n[0]
        rows.append({'provider': provider, 'arguments': args})
    return rows


def inventory(nodes, cells):
    handles = phandle_map(nodes, cells)
    def refs(p, prop, width):
        return references(nodes, cells, handles, p, prop, width)
    def desc(p):
        return {'path': p, 'compatible': nodes[p].get('compatible', b'').rstrip(b'\0').decode().split('\0'),
                'reg_cells': cells(nodes[p].get('reg', b'')), 'clocks': refs(p, 'clocks', '#clock-cells')}
    wrappers = []
    suppliers = set()
    smmu = '/soc/apps-smmu@15000000'
    for addr in ('9c0000', 'ac0000'):
        p = '/soc/qcom,qupv3_' + ('0' if addr == '9c0000' else '1') + '_geni_se@' + addr
        edges = refs(p, 'interconnects', '#interconnect-cells')
        names = nodes[p]['interconnect-names'].rstrip(b'\0').decode().split('\0')
        require(len(edges) == 2*len(names) == 6, 'ICC source/destination pair count')
        im = refs(p, 'iommus', '#iommu-cells')
        require(len(im) == 1 and im[0]['provider'] == smmu and len(im[0]['arguments']) == 2, 'SMMU route mismatch')
        suppliers.update(x['provider'] for x in edges)
        wrappers.append({'consumer': p, 'iommu': im[0], 'paths': [{'name': name, 'source': edges[2*i], 'destination': edges[2*i+1]} for i,name in enumerate(names)]})
    require(len(suppliers) == 6, 'wrapper provider census mismatch')
    smmu_desc = desc(smmu)
    require(smmu_desc['compatible'] == ['qcom,qsmmu-v500'], 'unexpected SMMU generation')
    smmu_desc['interconnects'] = refs(smmu, 'interconnects', '#interconnect-cells')
    require(len(smmu_desc['interconnects']) == 2, 'SMMU ICC path mismatch')
    suppliers.update(x['provider'] for x in smmu_desc['interconnects'])
    require(len(suppliers) == 7, 'transitive ICC frontier mismatch')
    return {'wrappers': wrappers, 'smmu': smmu_desc, 'icc_providers': [desc(p) for p in sorted(suppliers)], 'scope': 'source-declared topology, not actual binding, DMA or bandwidth service'}


def self_test(cells):
    n = {'/a': {'phandle': b'\0\0\0\x01', '#clock-cells': b'\0\0\0\x01'}, '/b': {'clocks': b'\0\0\0\x01\0\0\0\x02'}}
    require(references(n,cells,phandle_map(n,cells),'/b','clocks','#clock-cells') == [{'provider':'/a','arguments':[2]}], 'valid reference rejected')
    cases = [
        {'/a': {'phandle': b'\0\0\0\x01'}, '/b': {'phandle': b'\0\0\0\x01'}},
        {'/a': n['/a'], '/b': {'clocks': b'\0\0\0\x02\0\0\0\x01'}},
        {'/a': n['/a'], '/b': {'clocks': b'\0\0\0\x01'}},
        {'/a': {'phandle': b'\0\0\0\x01', '#clock-cells': b'\0\0\0\x11'}, '/b': n['/b']},
    ]
    for bad in cases:
        try:
            references(bad,cells,phandle_map(bad,cells),'/b','clocks','#clock-cells')
        except ValueError:
            pass
        else:
            raise ValueError('negative provider graph accepted')
    return {'positive': 1, 'negative': len(cases)}


def main():
    import tempfile
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('archive', type=pathlib.Path)
    args = ap.parse_args()
    require(hashlib.sha256(args.archive.read_bytes()).hexdigest() == ART_SHA, 'unexpected artifact identity')
    with zipfile.ZipFile(args.archive) as z, tempfile.TemporaryDirectory() as td:
        require(z.testzip() is None, 'bad archive CRC')
        dtb = z.read('composed.dtb')
        require(hashlib.sha256(dtb).hexdigest() == DTB_SHA, 'unexpected DTB identity')
        parser = z.read('vendor-probe.py').decode().split("base=parse(")[0]
        env = {}
        exec(parser, env)
        p = pathlib.Path(td)/'source.dtb'
        p.write_bytes(dtb)
        result = inventory(env['parse'](p), env['cells'])
        result['self_test'] = self_test(env['cells'])
        result['input_sha256'] = DTB_SHA
        result['archive_sha256'] = ART_SHA
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
