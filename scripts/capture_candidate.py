"""Replacement for exact R4 capture function; raw_dir created exclusively by browser_run."""
import hashlib
import itertools
import re
import stat
import verify_browserparity_archive as archive
import verify_browserparity_stream as stream

def sha(data): return hashlib.sha256(data).hexdigest()

def capture(page,raw_dir,scope,stage):
    if stage not in ('before','after') or any(not re.fullmatch(r'[0-9a-f]{32}',scope[k]) for k in ('run','trial')):
        raise ValueError('invalid capture occurrence')
    raw={'dom':page.locator('body').evaluate('(e)=>e.outerHTML').encode(),
         'ax':page.locator('main').aria_snapshot().encode(),
         'pixels':page.screenshot(animations='disabled')}
    marker=page.evaluate("Object.hasOwn(window,'__ownedFixturePerturbation')")
    pending=[]
    for kind,ext in [('dom','html'),('ax','txt'),('pixels','png')]:
        data=raw[kind]
        if type(data) is not bytes or not 0<len(data)<=stream.MAX_RAW:
            raise ValueError('capture bounds')
        path=raw_dir/f"{scope['run']}-{scope['trial']}-{stage}-{kind}.{ext}"
        pending.append((kind,path,data))
    # Single fixture writer in its exclusive directory. Reserve the entire
    # bounded stdout/stderr allowance before writing any new raw member.
    if not stat.S_ISDIR(raw_dir.lstat().st_mode):
        raise ValueError('unsafe raw directory')
    existing=list(itertools.islice(raw_dir.iterdir(),97))
    if any(path in existing for _,path,_ in pending):
        raise FileExistsError('capture occurrence already exists')
    if len(existing)+len(pending)>96:
        raise ValueError('capture member count')
    total=0
    for path in existing:
        info=path.lstat()
        if (not archive.RAW.fullmatch('raw/'+path.name) or
                not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or
                not 0<info.st_size<=stream.MAX_RAW):
            raise ValueError('unsafe existing raw member')
        total+=info.st_size
    budget=archive.MAX_TOTAL-stream.MAX_STREAM-archive.MAX_STDERR
    if total+sum(len(data) for _,_,data in pending)>budget:
        raise ValueError('capture aggregate bounds')
    result={}
    for kind,path,data in pending:
        with path.open('xb') as f: f.write(data)
        result[kind]=sha(data)
    result['runtime_marker']=marker
    return result
