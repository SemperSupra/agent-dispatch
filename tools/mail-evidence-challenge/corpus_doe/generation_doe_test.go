// Original synthetic search generation qualification. No private source or data.
package corpusdoe

import (
 "context"
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "testing"
 "time"
)

const generationProbe = `
# Original synthetic index-generation DOE; no mailbox records or product code.
import hashlib,itertools,json,os,random,sqlite3,subprocess,sys,tempfile
from pathlib import Path

def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()

def create(root,generation,body,drift=False):
    p=root/(generation+'.db')
    with sqlite3.connect(p) as c:
        c.executescript('CREATE TABLE source(id INTEGER PRIMARY KEY, body TEXT NOT NULL); CREATE VIRTUAL TABLE idx USING fts5(body);')
        c.execute('INSERT INTO source VALUES(1,?)',(body,))
        c.execute('INSERT INTO idx(rowid,body) VALUES(1,?)',('fictional false signal' if drift else body,))
    return p

def read_rows(path,sql,args=()):
    c=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)
    try:
        return c.execute(sql,args).fetchall()
    finally:
        c.close()

def audited(path):
    return read_rows(path,'SELECT id,body FROM source ORDER BY id')==read_rows(path,'SELECT rowid,body FROM idx ORDER BY rowid')

def current(root):
    return (root/'CURRENT').read_text(encoding='ascii')

def publish(root,generation,stop=None):
    staged=root/'NEXT'
    with staged.open('x',encoding='ascii') as f:
        f.write(generation);f.flush();os.fsync(f.fileno())
    if stop=='before': os._exit(73)
    os.replace(staged,root/'CURRENT')
    if stop=='after': os._exit(73)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def match(path,q):
    return read_rows(path,'SELECT rowid FROM idx WHERE idx MATCH ?', (q,))

def resolve(root,generation,anchor):
    # Generation and body digest both bind the exact observation. Never substitute.
    if generation!=anchor[0]: return False
    rows=read_rows(root/(generation+'.db'),'SELECT body FROM source WHERE id=?',(anchor[1],))
    return len(rows)==1 and digest(rows[0][0])==anchor[2]

def cell(gate,pin,drift,seed):
    with tempfile.TemporaryDirectory(prefix='public-gen-') as name:
        root=Path(name);old='fictional initial observation '+str(seed);new='fictional revised observation '+str(seed)
        a=create(root,'g0',old);b=create(root,'g1',new,bool(drift));publish(root,'g0')
        assert audited(a) and match(a,'initial')==[(1,)]
        anchor=('g0',1,digest(old))
        admitted=not gate or audited(b)
        if admitted: publish(root,'g1')
        live=current(root);selected=anchor[0] if pin else live
        valid=resolve(root,selected,anchor)
        wrong=bool(match(root/(live+'.db'),'false'))
        expected_admitted=not(gate and drift)
        assert admitted==expected_admitted and live==('g1' if admitted else 'g0')
        assert valid==bool(pin or not admitted)
        assert wrong==bool(drift and admitted)
        assert audited(a) and resolve(root,'g0',anchor) and not resolve(root,'g1',anchor)
        return dict(gate=gate,pin=pin,drift=drift,seed=seed,published=int(admitted),anchor_resolved=int(valid),false_candidate=int(wrong))

def interrupted(stage):
    with tempfile.TemporaryDirectory(prefix='public-gen-crash-') as name:
        root=Path(name);a=create(root,'g0','fictional old');b=create(root,'g1','fictional new');assert audited(a) and audited(b);publish(root,'g0')
        p=subprocess.run([sys.executable,'-I',__file__,'--child',name,stage],capture_output=True,timeout=10)
        assert p.returncode==73
        expected='g0' if stage=='before' else 'g1'
        assert current(root)==expected and audited(a) and audited(b)
        assert (root/'NEXT').exists()==(stage=='before')
        return dict(stage=stage,current=expected,old_retained=True,new_retained=True)

if __name__=='__main__':
    if len(sys.argv)>1:
        assert sys.argv[1]=='--child';publish(Path(sys.argv[2]),'g1',sys.argv[3]);raise AssertionError('missing stop')
    rows=[]
    for seed in (17,53,91):
        plan=list(itertools.product((0,1),repeat=3));random.Random(seed).shuffle(plan)
        rows.extend(cell(*f,seed) for f in plan)
    crashes=[interrupted(stage) for _ in range(3) for stage in ('before','after')]
    print(json.dumps(dict(scope='public fictional index generation DOE',sqlite=sqlite3.sqlite_version,trials=len(rows),rows=rows,crashes=crashes),sort_keys=True))
`

func TestImmutableIndexGenerationDOE(t *testing.T) {
 t.Parallel()
 script:=generationProbe[1:]
 if got:=fmt.Sprintf("%x",sha256.Sum256([]byte(script)));got!="0a643a17b6580f842862fa3334df774d645c4f29ff244638755e14849b5330fd" {t.Fatalf("probe digest: %s",got)}
 path:=filepath.Join(t.TempDir(),"probe.py")
 if err:=os.WriteFile(path,[]byte(script),0600);err!=nil {t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,"python3","-I",path)
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C.UTF-8"}
 out,err:=cmd.CombinedOutput();if err!=nil {t.Fatalf("native probe: %v: %s",err,out)}
 var r struct {
  Scope string `json:"scope"`
  SQLite string `json:"sqlite"`
  Trials int `json:"trials"`
  Rows []struct {
   Gate int `json:"gate"`
   Pin int `json:"pin"`
   Drift int `json:"drift"`
   Seed int `json:"seed"`
   Published int `json:"published"`
   Resolved int `json:"anchor_resolved"`
   FalseCandidate int `json:"false_candidate"`
  } `json:"rows"`
  Crashes []struct {
   Stage string `json:"stage"`
   Current string `json:"current"`
   Old bool `json:"old_retained"`
   New bool `json:"new_retained"`
  } `json:"crashes"`
 }
 if err=json.Unmarshal(out,&r);err!=nil {t.Fatal(err)}
 if r.Scope!="public fictional index generation DOE"||r.SQLite==""||r.Trials!=24||len(r.Rows)!=24||len(r.Crashes)!=6 {t.Fatalf("unexpected receipt: %s",out)}
 seen:=map[string]bool{}
 for _,x:=range r.Rows {
  if x.Gate<0||x.Gate>1||x.Pin<0||x.Pin>1||x.Drift<0||x.Drift>1||!(x.Seed==17||x.Seed==53||x.Seed==91) {t.Fatalf("invalid treatment: %+v",x)}
  k:=fmt.Sprintf("%d/%d/%d/%d",x.Gate,x.Pin,x.Drift,x.Seed)
  if seen[k] {t.Fatalf("duplicate treatment: %s",k)};seen[k]=true
  published:=1-x.Gate*x.Drift
  resolved:=0;if x.Pin==1||published==0 {resolved=1}
  if x.Published!=published||x.Resolved!=resolved||x.FalseCandidate!=x.Drift*published {t.Fatalf("unexpected treatment: %+v",x)}
 }
 crashes:=map[string]int{}
 for _,x:=range r.Crashes {
  if !(x.Stage=="before"&&x.Current=="g0"||x.Stage=="after"&&x.Current=="g1")||!x.Old||!x.New {t.Fatalf("invalid process-exit receipt: %+v",x)}
  crashes[x.Stage]++
 }
 if crashes["before"]!=3||crashes["after"]!=3 {t.Fatalf("missing crash controls: %+v",crashes)}
 t.Logf("generation DOE: %s",out)
}
