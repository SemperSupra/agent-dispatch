import hashlib,json,pathlib,re,sys,types,zipfile

def require(ok,reason):
    if not ok: raise ValueError(reason)

def sha(b): return hashlib.sha256(b).hexdigest()

def verify(path,n,digest):
    require(n in (1,6),'unsupported CPU stratum')
    require(sha(path.read_bytes())==digest,'archive SHA mismatch')
    with zipfile.ZipFile(path) as z:
        require(z.testzip() is None,'ZIP CRC failure')
        def read(name): return z.read(name).decode('utf-8',errors='strict')
        src=read('verify.py')
        require(sha(src.encode())=='58029e5955499f3b7055f4f06d5656bbefd21141a513d75c7a151e42be6e3c32','verifier identity')
        edits=[('len(p) >= 10','len(p) >= len(CPU) + 4'),('p[:6]','p[:len(CPU)]'),('p[6]','p[len(CPU)]'),('p[7]','p[len(CPU)+1]'),('p[8]','p[len(CPU)+2]'),('p[9:]','p[len(CPU)+3:]')]
        for a,b in edits:
            require(a in src,'missing parser anchor '+a); src=src.replace(a,b)
        mod=types.ModuleType('verifier');exec(compile(src,'verify-cpu.py','exec'),mod.__dict__)
        require(mod.self_test()['passed']==22,'original self-test failed')
        mod.CPU=[f'CPU{i}' for i in range(n)]
        # Verify exact original parser and sole DT semantic delta before using the logs.
        original=read('vendor-probe-original.py'); ns={}
        exec(original.split('base=parse(')[0],ns)
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            base=pathlib.Path(td)/'base.dtb'; candidate=pathlib.Path(td)/'candidate.dtb'
            base.write_bytes(z.read('console-only.dtb'));candidate.write_bytes(z.read('mmio-only.dtb'))
            require(sha(base.read_bytes())=='cbc27f438427727cc98b6c569bba50444880cbe298aa780a7f6f95fe410857dd','base DTB identity')
            a,b=ns['parse'](base),ns['parse'](candidate)
            require(a.keys()==b.keys(),'DT node delta')
            require({(p,k) for p in a for k in a[p].keys()|b[p].keys() if a[p].get(k)!=b[p].get(k)}=={('/soc/timer','status')},'DT property delta')
            require(b['/soc/timer']['status']==b'disabled\0','DT status')
            require(ns['cells'](b['/soc/timer@17420000/frame@17421000']['interrupts'])==[0,8,4,0,6,4],'timer route')
        cases=json.loads(read('vendor-probe-results.json'))['cases']
        require([c['name'] for c in cases]==['virtual-control','virtual-mmio','virtual-mmio-repeat'],'case order')
        rows=[];negative=0
        for c in cases:
            name=c['name'];candidate=name!='virtual-control'
            require(c['boot_pass'] and c['ready'] and c['direct_pl011'] and c['guest_shutdown'] and c['observation_complete'] and not c['panic'] and c['exit']==0,'boot witness '+name)
            log=read(name+'.pl011');early=read(name+'.geni');combined=log+'\n'+early
            require('RDTE_R12_INIT_READY' in log,'missing direct READY')
            ev=json.loads(read(name+'.qmp.json'))
            req=[e['message']['id'] for e in ev if e['direction']=='send'];res=[e['message']['id'] for e in ev if e['direction']=='recv' and 'id' in e['message'] and 'return' in e['message']]
            require(req==res and len(req)==len(set(req)) and req,'QMP pairing')
            require(any(e['message'].get('event')=='SHUTDOWN' and e['message'].get('data',{}).get('reason')=='guest-shutdown' for e in ev),'guest shutdown event')
            require(re.search(r'\bmaxcpus='+str(n)+r'\b',combined) is not None,'CPU factor missing')
            def qualify(log):
                r=mod.classify(log,38);names={x['action'] for x in r['before'].values()};clocks=r['clocks']
                require(clocks[mod.PATHS[0]]=={'available':True,'value':'dummy_timer' if candidate else 'arch_sys_timer'},'local event')
                require(clocks[mod.PATHS[1]]=={'available':True,'value':'arch_mem_timer'},'broadcast event')
                require(clocks[mod.PATHS[2]]=={'available':True,'value':'arch_sys_counter'},'clocksource')
                require(names==({'arch_mem_timer'} if candidate else {'arch_timer','arch_mem_timer'}),'IRQ membership')
                return r
            r=qualify(log)
            banner='mmio timer(s) running at 19.20MHz (virt)' if candidate else 'cp15 and mmio timer(s) running at 19.20MHz (phys/virt)'
            require(re.search(r'(?<!and )\b'+re.escape(banner),combined) is not None if candidate else banner in combined,'timer banner')
            # Keep zero-service evidence distinct, require positive counts for acceptance of this service gate.
            require((r['count_delta']>0)==candidate,'unexpected observed service classification')
            bad=[log.replace('GICv3','GICfake'),log.replace('success=24','success=23'),log.replace('RDTE_R28_OBSERVE_DONE','RDTE_R28_OBSERVE_MISSING'),log.replace('value=arch_mem_timer','value=unavailable'),log.replace('value=dummy_timer' if candidate else 'value=arch_sys_timer','value=wrong_timer'),log.replace(' 38 Level',' 40 Level')]
            for broken in bad:
                require(broken!=log,'negative mutation did not change input')
                try: qualify(broken)
                except ValueError: negative+=1
                else: raise ValueError('negative accepted '+name)
            rows.append({'case':name,'online_cpus':n,'count_delta':r['count_delta'],'count_delta_by_cpu':r['count_delta_by_cpu'],'registered_hwirq':38,'linux_irq':r['linux_irq'],'classification':r['service_classification'],'sleep_elapsed_ns':r['sleep_elapsed_ns'],'qmp_pairs':len(req),'clocks':r['clocks']})
        return {'archive':digest,'online_cpus':n,'cases':rows,'negative_controls':negative,'scope':'existing native evidence replay; diagnostic broadcast service only'}

if __name__=='__main__':
    paths=[(pathlib.Path(sys.argv[1]),6,'c6062448f1b8571796db1f74e4a668d62bb7f8fb1ca8151ea6e0405900087302'),(pathlib.Path(sys.argv[2]),1,'c3f04cdbc362028917f19be92c3b0fde8b46020bdaa7ec814d2898e3e0e8ae87')]
    result=[verify(*p) for p in paths];print(json.dumps(result,indent=2))
