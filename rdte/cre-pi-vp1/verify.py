#!/usr/bin/env python3
"""Independent consumer of original synthetic Pi VP1 QMP/QTest/GDB native receipts."""
import argparse
import copy
import hashlib
import json
import re
from pathlib import Path


class Refusal(Exception):
    pass


def need(ok, text):
    if not ok:
        raise Refusal(text)


def evidence(data, tape, gdb, source_sha):
    need(data.get('schema') == 'cre-pi-vp1/v1', 'schema')
    need(data.get('classification') == 'public synthetic no-media', 'scope')
    need(data.get('board') in ('raspi2b','raspi3b'), 'board')
    need(data.get('source_sha256') == source_sha, 'source hash')
    need(data.get('verdict') == 'EXECUTED_PASSED' and data.get('forced_kill') is False, 'native result')
    need(data.get('initial_paused') is True and data.get('final_paused') is True, 'pause')
    need(data.get('process_exit') == 0 and data.get('quit_ack') is True, 'retirement')
    argv = data.get('argv', [])
    need(isinstance(argv,list) and '-S' in argv and '-nodefaults' in argv and '-net' in argv
         and argv[argv.index('-net')+1] == 'none' and '-machine' in argv
         and argv[argv.index('-machine')+1] == data['board'], 'machine controls')
    need(not any(x in argv for x in ('-kernel','-dtb','-initrd','-drive')), 'unexpected boot/media')
    need(data.get('qemu_version','').startswith('QEMU emulator version '), 'qemu version')
    need(len(tape) <= 100 and all(isinstance(t,dict) and isinstance(t.get('raw'),str)
        and type(t.get('ns')) is int for t in tape), 'tape schema/bound')
    need(all(x['ns'] < y['ns'] for x,y in zip(tape,tape[1:])), 'host time order')
    def frames(channel,direction):
        return [(t,json.loads(t['raw'])) for t in tape if t.get('channel')==channel and t.get('direction')==direction]
    sends = frames('command','send'); recvs = frames('command','recv')
    reqs = [(t,p) for t,p in sends if 'execute' in p]
    need(len(reqs)>=7, 'missing QMP commands')
    replies = {}
    for t,p in recvs:
        if 'id' in p:
            need(p['id'] not in replies and 'return' in p and 'error' not in p, 'reply ID/shape')
            replies[p['id']]=p['return']
    need(set(p['id'] for _,p in reqs)==set(replies), 'missing/extra QMP reply')
    def result_of(op):
        return [replies[p['id']] for _,p in reqs if p.get('execute')==op]
    need(len(result_of('query-status'))==2 and all(r.get('running') is False for r in result_of('query-status')), 'native status')
    cpu = result_of('query-cpus-fast')
    need(len(cpu)==1 and isinstance(cpu[0],list) and len(cpu[0])==data.get('cpu_count') and len(cpu[0])>=1, 'CPU inventory')
    blocks = result_of('query-block')
    need(len(blocks)==1 and isinstance(blocks[0],list)
         and len([b for b in blocks[0] if b.get('inserted')])==data.get('media_count')==0, 'media inventory')
    reset = [(t,p) for t,p in reqs if p.get('execute')=='system_reset']
    need(len(reset)==1 and len(result_of('system_reset'))==1, 'reset request/ack')
    need(data.get('host_reset_command_ns',0)<=reset[0][0]['ns'], 'reset source chronology')
    obs = [(t,p) for t,p in frames('observer','recv') if p.get('event')=='RESET']
    need(len(obs)==1, 'observer reset cardinality')
    event, payload=obs[0]
    need(event['ns']>=reset[0][0]['ns'] and event['ns']==data.get('observer_reset_event_ns'), 'observer clock bind')
    need(payload.get('data',{}).get('guest') is False and payload.get('data',{}).get('reason')=='host-qmp-system-reset', 'QMP event cause')
    need(data.get('observer_reset_event')=='RESET' and data.get('observer_guest_origin') is False
         and data.get('observer_reset_reason')=='host-qmp-system-reset', 'summary concordance')
    need(len(result_of('quit'))==1 and result_of('quit')[0]=={}, 'quit ack')
    test = [t for t in tape if t.get('channel')=='qtest']
    need(len(test)==4 and [x['direction'] for x in test]==['send','recv','send','recv'], 'QTest wire pairs')
    need(test[0]['raw']==test[2]['raw']=='readl 0x3f201018', 'QTest exact read-only register')
    vals=[]
    for row in (test[1],test[3]):
        match=re.fullmatch(r'OK 0x([0-9a-fA-F]+)', row['raw'])
        need(match is not None, 'QTest source frame')
        vals.append(int(match.group(1),16))
    need(vals[0]==vals[1]==data.get('qtest_pl011_before')==data.get('qtest_pl011_after'), 'QTest summary bind')
    match=re.search(r'\$\d+\s*=\s*(0x[0-9a-fA-F]+)',gdb)
    need(match is not None and int(match.group(1),16)==data.get('gdb_pc'), 'GDB raw PC bind')
    return dict(board=data['board'], cpu_count=len(cpu[0]), qtest_pl011=vals[0], gdb_pc=data['gdb_pc'],
                reset_reason=payload['data']['reason'], reset_event_ns=event['ns'], source_sha256=source_sha)


def audit(folder, source_sha):
    need(set(p.name for p in folder.iterdir())=={'gdb.txt','qmp-tape.jsonl','qemu-stderr.txt','result.json'}, 'archive member set')
    blobs={x.name:x.read_bytes() for x in folder.iterdir()}
    need(all(len(x)<=1048576 for x in blobs.values()), 'artifact size bound')
    data=json.loads(blobs['result.json']); tape=[json.loads(line) for line in blobs['qmp-tape.jsonl'].splitlines()]
    gdb=blobs['gdb.txt'].decode()
    summary=evidence(data,tape,gdb,source_sha)
    tamper=[('result_failed',dict(verdict='EXECUTED_FAILED')), ('wrong_source',dict(source_sha256='0'*64)),
            ('unpaused',dict(final_paused=False)), ('extra_media',dict(media_count=1)),
            ('cpu_mismatch',dict(cpu_count=0)), ('gdb_mismatch',dict(gdb_pc=123)),
            ('qtest_mismatch',dict(qtest_pl011_after=0)), ('guest_origin',dict(observer_guest_origin=True)),
            ('unknown_reason',dict(observer_reset_reason=None)), ('bad_exit',dict(process_exit=1)),
            ('missing_quit',dict(quit_ack=False))]
    negatives=0
    for name,patch in tamper:
        try: evidence(dict(data,**patch),tape,gdb,source_sha)
        except Refusal: negatives+=1
        else: raise Refusal('negative admitted: '+name)
    for name,replacement in [('qtest_raw','OK 0xdead'),('reset_cause','guest-reset')]:
        mutated=copy.deepcopy(tape)
        if name=='qtest_raw':
            found=False
            for row in mutated:
                if row.get('channel')=='qtest' and row.get('direction')=='recv':
                    row['raw']=replacement;found=True;break
            need(found,'no original QTest response')
        else:
            found=False
            for row in mutated:
                if row.get('channel')=='observer' and row.get('direction')=='recv':
                    msg=json.loads(row['raw'])
                    if msg.get('event')=='RESET':
                        msg['data']['reason']=replacement;row['raw']=json.dumps(msg);found=True;break
            need(found,'no original reset event')
        try: evidence(data,mutated,gdb,source_sha)
        except Refusal: negatives+=1
        else: raise Refusal('raw negative admitted: '+name)
    summary['negative_refusals']=negatives
    summary['artifact_sha256']={name:hashlib.sha256(blob).hexdigest() for name,blob in blobs.items()}
    return summary


if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True)
    p.add_argument('--pi2',type=Path,required=True);p.add_argument('--pi3',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True);args=p.parse_args()
    digest=hashlib.sha256(args.source.read_bytes()).hexdigest()
    receipts=[audit(x,digest) for x in (args.pi2,args.pi3)]
    need([x['board'] for x in receipts]==['raspi2b','raspi3b'],'cross-board routing')
    args.out.mkdir(parents=True,exist_ok=True)
    report=dict(schema='cre-pi-vp1-consumer/v1',verdict='EXECUTED_PASSED',receipts=receipts,
                total_tamper_refusals=sum(x['negative_refusals'] for x in receipts))
    (args.out/'consumer.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({x['board']:x['negative_refusals'] for x in receipts},sort_keys=True))
