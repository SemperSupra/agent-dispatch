// Public-original TRIZ-derived full factorial experiments; no private data/source.
// Both scripts were executed on a local x86_64 Python 3.13.5 / SQLite 3.46.1.
// Their exact Git blob IDs are independently checked in the native runner.
package corpusdoe

import (
 "context"
 "crypto/sha1"
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "reflect"
 "testing"
 "time"
)

const trizRetrieval = `# Original fictional development fixture. No external corpus or production data.
import hashlib,itertools,json,random,sqlite3,unicodedata
DOCS=[
 ('e1','en','AI readiness review approved'),('e2','en','ＡＩ readiness assessment accepted'),('e3','en','Airmail invoice ready'),('e4','en','The review is pending'),
 ('d1','de','Die Übergabe wurde bestätigt'),('d2','de','Die Projektu\u0308bergabe ist abgeschlossen'),('d3','de','Übergabefrei steht im Glossar'),('d4','de','Die Abnahme wurde erteilt'),
 ('t1','th','อนุมัติงบแล้ว'),('t2','th','รออนุมัติงบ'),('t3','th','คำว่างบเป็นตัวอย่าง'),('t4','th','รับรองเอกสารแล้ว'),
 ('j1','ja','引継ぎ資料を承認した'),('j2','ja','引き継ぎ完了'),('j3','ja','引継ぎという語の例'),('j4','ja','決裁を確認した'),
 ('z1','zh','交接文件已批准'),('z2','zh','移交工作已完成'),('z3','zh','交接一词的示例'),('z4','zh','审批决定已记录'),
]
TASKS=[
 ('en','AI',{'e1','e2'}),('en','approved',{'e1','e2'}),
 ('de','Übergabe',{'d1','d2'}),('de','bestätigt',{'d1','d4'}),
 ('th','งบ',{'t1','t2'}),('th','อนุมัติ',{'t1','t2','t4'}),
 ('ja','引継ぎ',{'j1','j2'}),('ja','承認',{'j1','j4'}),
 ('zh','交接',{'z1','z2'}),('zh','批准',{'z1','z4'}),
]
# Candidate lexical map, intentionally imperfect. Fixed before scoring.
ALIASES={'approved':['accepted'],'bestätigt':['Abnahme'],'อนุมัติ':['รับรอง'],
         '引継ぎ':['引き継ぎ'],'承認':['決裁'],'交接':['移交'],'批准':['审批']}
FACTORS=list(itertools.product((0,1),repeat=3))
SEEDS=(17,53,91)
LANGS=('en','de','th','ja','zh')

def normalize(x,n):
    return unicodedata.normalize('NFKC',x).casefold() if n else x

def run_cell(a,b,c,seed):
    d=sqlite3.connect(':memory:')
    d.execute("CREATE VIRTUAL TABLE words USING fts5(id UNINDEXED,lang UNINDEXED,body,tokenize='unicode61 remove_diacritics 0')")
    d.execute("CREATE VIRTUAL TABLE grams USING fts5(id UNINDEXED,lang UNINDEXED,body,tokenize='trigram')")
    shuffled=DOCS.copy(); random.Random(seed).shuffle(shuffled)
    rows=[(i,l,normalize(t,b)) for i,l,t in shuffled]
    for table in ('words','grams'):
        d.executemany('INSERT INTO '+table+' VALUES (?,?,?)',rows)
    scores={l:[0,0,0] for l in LANGS}; hits={}
    tasks=TASKS.copy(); random.Random(seed+1).shuffle(tasks)
    for lang,q,gold in tasks:
        found=set()
        for term in [q]+(ALIASES.get(q,[]) if c else []):
            v=normalize(term,b)
            found.update(r[0] for r in d.execute('SELECT id FROM words WHERE words MATCH ? AND lang=?',('"'+v+'"',lang)))
            if a:
                if len(v)>=3:
                    found.update(r[0] for r in d.execute('SELECT id FROM grams WHERE grams MATCH ? AND lang=?',('"'+v+'"',lang)))
                else:
                    found.update(r[0] for r in d.execute('SELECT id FROM words WHERE lang=? AND instr(body,?)>0',(lang,v)))
        obs=[len(found&gold),len(found-gold),len(gold-found)]
        scores[lang]=[x+y for x,y in zip(scores[lang],obs)]
        hits[lang+':'+q]=sorted(found)
    d.close()
    total=[sum(scores[l][i] for l in LANGS) for i in range(3)]
    return {'tp_fp_fn':total,'by_language':scores,'hits':hits}

def f1(v):
    tp,fp,fn=v
    return 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0

def run():
    cells={}; reps=0
    for seed in SEEDS:
        order=FACTORS.copy(); random.Random(seed+9).shuffle(order)
        for a,b,c in order:
            key=f'{a}{b}{c}'; r=run_cell(a,b,c,seed); reps+=1
            if key in cells:
                assert cells[key]==r,('order instability',key)
            else: cells[key]=r
    assert len(cells)==8 and reps==24
    assert all(sum(x['tp_fp_fn'][::2])==21 for x in cells.values())
    # Full factorial contrasts (high-minus-low F1); descriptive, no p-values.
    effects={}
    for n,axes in [('A',[0]),('B',[1]),('C',[2]),('AB',[0,1]),('AC',[0,2]),('BC',[1,2]),('ABC',[0,1,2])]:
        effects[n]=round(sum(f1(cells[k]['tp_fp_fn'])*__import__('math').prod(1 if k[i]=='1' else -1 for i in axes) for k in cells)/4,6)
    raw='ＡＩ cafe\u0301 ส่งมอบ'; changed=normalize(raw,1); q='ส่งมอบ'.encode()
    before=raw.encode().index(q); after=changed.encode().index(q)
    assert before!=after and raw.encode()[after:after+len(q)]!=q
    return {'scope':'authored development factorial','documents':len(DOCS),'tasks':len(TASKS),'pairs':21,
            'runs':reps,'seed_count':len(SEEDS),'cells':{k:v['tp_fp_fn'] for k,v in sorted(cells.items())},
            'language_cells':{k:v['by_language'] for k,v in sorted(cells.items())},'effects_f1':effects,
            'original_offset':before,'normalized_offset':after,'sqlite':sqlite3.sqlite_version,
            'fixture_sha256':hashlib.sha256(json.dumps([DOCS,[(l,q,sorted(g)) for l,q,g in TASKS],ALIASES],ensure_ascii=False,sort_keys=True).encode()).hexdigest()}
if __name__=='__main__': print(json.dumps(run(),sort_keys=True,ensure_ascii=False))
`
const trizRecovery = `# Original fictional recovery experiment. Process exit, not host power failure.
import hashlib,itertools,json,os,random,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
MODES=('delete','wal'); CONTENTS=('internal','external'); BATCHES=(1,8)
SEEDS=(13,47)

def value(i): return 'witness item %03d Übertragung ส่งมอบ '%i+'abcde'*(i%9+1)
def digest(v): return hashlib.sha256(v.encode()).hexdigest()
def dbopen(path,mode):
    d=sqlite3.connect(path,timeout=5)
    assert d.execute('PRAGMA journal_mode='+mode).fetchone()[0]==mode
    d.execute('PRAGMA synchronous=FULL'); d.execute('PRAGMA foreign_keys=ON')
    return d

def init(d,content):
    d.execute('CREATE TABLE observations(id INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL)')
    if content=='external':
        d.execute("CREATE VIRTUAL TABLE fts USING fts5(body,content='observations',content_rowid='id')")
        d.execute('CREATE TRIGGER ins AFTER INSERT ON observations BEGIN INSERT INTO fts(rowid,body) VALUES(new.id,new.body); END')
    else: d.execute('CREATE VIRTUAL TABLE fts USING fts5(body)')
    d.commit()

def insert(d,content,i):
    v=value(i)
    d.execute('INSERT INTO observations VALUES(?,?,?)',(i,v,digest(v)))
    if content=='internal': d.execute('INSERT INTO fts(rowid,body) VALUES(?,?)',(i,v))

def child(path,mode,content,batch,ids,phase):
    d=dbopen(path,mode)
    for start in range(0,len(ids),batch):
        d.execute('BEGIN IMMEDIATE')
        for i in ids[start:start+batch]: insert(d,content,i)
        last=start+batch>=len(ids)
        if last and phase=='precommit': os._exit(47)
        d.commit()
        if last and phase=='postcommit': os._exit(47)
    raise AssertionError('no interruption')

def verify(d,expected):
    got=d.execute('SELECT id,body,digest FROM observations ORDER BY id').fetchall()
    assert got==[(i,value(i),digest(value(i))) for i in sorted(expected)]
    assert d.execute("SELECT rowid FROM fts WHERE fts MATCH 'witness' ORDER BY rowid").fetchall()==[(i,) for i in sorted(expected)]
    assert d.execute('PRAGMA integrity_check').fetchone()==('ok',)
    assert d.execute('PRAGMA foreign_key_check').fetchall()==[]
    d.execute("INSERT INTO fts(fts,rank) VALUES('integrity-check',1)"); d.commit()

def run():
    cells={}; trials=0
    for seed in SEEDS:
        treatments=list(itertools.product(MODES,CONTENTS,BATCHES,('precommit','postcommit')))
        random.Random(seed).shuffle(treatments)
        for mode,content,batch,phase in treatments:
            ids=list(range(1,33)); random.Random(seed+1).shuffle(ids)
            with tempfile.TemporaryDirectory(prefix='mail-recovery-doe-') as name:
                path=Path(name)/'index.db'; start=time.perf_counter_ns()
                d=dbopen(path,mode); init(d,content)
                for n in range(0,24,batch):
                    with d:
                        for i in ids[n:n+batch]: insert(d,content,i)
                d.close()
                # Spawn exact same program; no real source or credentials.
                cmd=[sys.executable,'-I',__file__,'child',str(path),mode,content,str(batch),json.dumps(ids[24:]),phase]
                p=subprocess.run(cmd,timeout=10,capture_output=True,check=False)
                assert p.returncode==47,(p.returncode,p.stderr)
                d=dbopen(path,mode)
                expected=ids if phase=='postcommit' else ids[:-batch]
                verify(d,expected)
                missing=ids[len(expected):]
                for n in range(0,len(missing),batch):
                    with d:
                        for i in missing[n:n+batch]: insert(d,content,i)
                verify(d,ids); d.close()
                sizes=sum(f.stat().st_size for f in Path(name).iterdir() if f.is_file())
                k=f'{mode}/{content}/{batch}/{phase}'
                cells.setdefault(k,[]).append({'recovered':len(expected),'replayed':len(missing),'final':32,'bytes_after_close':sizes,'wall_ns':time.perf_counter_ns()-start})
                trials+=1
    assert trials==32 and len(cells)==16
    assert all(len(v)==2 for v in cells.values())
    # Negative control: SQLite external FTS integrity-check compares the external source only with rank=1.
    d=sqlite3.connect(':memory:'); init(d,'external')
    with d: insert(d,'external',1)
    d.execute('DROP TRIGGER ins'); d.execute('INSERT INTO observations VALUES(?,?,?)',(2,value(2),digest(value(2)))); d.commit()
    assert d.execute("SELECT count(*) FROM fts WHERE fts MATCH 'witness'").fetchone()==(1,)
    detected=False
    try: d.execute("INSERT INTO fts(fts,rank) VALUES('integrity-check',1)")
    except sqlite3.DatabaseError: detected=True; d.rollback()
    assert detected
    d.execute("INSERT INTO fts(fts) VALUES('rebuild')"); d.commit(); verify(d,[1,2]); d.close()
    return {'scope':'fictional process interruption factorial','sqlite':sqlite3.sqlite_version,
            'factorial_cells':8,'fault_cases':2,'replicates':2,'trials':trials,'pass':True,
            'external_drift_detected':detected,'external_rebuild_pass':True,'cells':cells}

if __name__=='__main__':
    if len(sys.argv)>1:
        _,_,path,mode,content,batch,ids,phase=sys.argv
        child(path,mode,content,int(batch),json.loads(ids),phase)
    else: print(json.dumps(run(),sort_keys=True))
`

func runTRIZProbe(t *testing.T, name, script, expectedBlob string) []byte {
 t.Helper()
 digest:=sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s",len(script),script)))
 if fmt.Sprintf("%x",digest)!=expectedBlob {t.Fatalf("local replay source mismatch: %x",digest)}
 dir:=t.TempDir()
 path:=filepath.Join(dir,name+".py")
 if err:=os.WriteFile(path,[]byte(script),0600);err!=nil {t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second)
 defer cancel()
 cmd:=exec.CommandContext(ctx,"python3","-I",path)
 cmd.Dir=dir
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C.UTF-8"}
 out,err:=cmd.CombinedOutput()
 if err!=nil {t.Fatalf("%s probe: %v: %s",name,err,out)}
 return out
}

func TestTRIZRetrievalFactorial(t *testing.T) {
 t.Parallel()
 out:=runTRIZProbe(t,"retrieval",trizRetrieval,"26be8c23165387f606bb1c18fc4e5f3a4f2dda23")
 var r struct{
  Cells map[string][]int `json:"cells"`
  Runs int `json:"runs"`
  Pairs int `json:"pairs"`
  Fixture string `json:"fixture_sha256"`
  Scope string `json:"scope"`
  Original int `json:"original_offset"`
  Normalized int `json:"normalized_offset"`
 }
 if err:=json.Unmarshal(out,&r);err!=nil {t.Fatal(err)}
 expected:=map[string][]int{"000":{6,0,15},"001":{8,0,13},"010":{7,0,14},"011":{9,0,12},
 "100":{12,4,9},"101":{19,4,2},"110":{14,5,7},"111":{21,5,0}}
 if !reflect.DeepEqual(expected,r.Cells)||r.Runs!=24||r.Pairs!=21||r.Original!=14||r.Normalized!=9||
 r.Fixture!="e1b01f5f3d4b498ec72949613c5d6df6d598913e274685fcdc8f798508d4700d"||r.Scope!="authored development factorial" {
  t.Fatalf("factorial oracle differs: %s",out)
 }
 t.Logf("factorial receipt: %s",out)
}

func TestTRIZRecoveryFactorial(t *testing.T) {
 t.Parallel()
 out:=runTRIZProbe(t,"recovery",trizRecovery,"0421500fcd5e45ddb112baa29e7e3de136410fcb")
 var r struct{
  Cells map[string][]struct{
   Recovered int `json:"recovered"`
   Replayed int `json:"replayed"`
   Final int `json:"final"`
   Bytes int `json:"bytes_after_close"`
   Wall int64 `json:"wall_ns"`
  } `json:"cells"`
  Trials int `json:"trials"`
  Factorial int `json:"factorial_cells"`
  Drift bool `json:"external_drift_detected"`
  Rebuild bool `json:"external_rebuild_pass"`
  Pass bool `json:"pass"`
 }
 if err:=json.Unmarshal(out,&r);err!=nil {t.Fatal(err)}
 if r.Trials!=32||r.Factorial!=8||len(r.Cells)!=16||!r.Drift||!r.Rebuild||!r.Pass {t.Fatalf("recovery receipt: %s",out)}
 for _,mode:=range []string{"delete","wal"} {
  for _,content:=range []string{"internal","external"} {
   for _,batch:=range []int{1,8} {
    for _,phase:=range []string{"precommit","postcommit"} {
     k:=fmt.Sprintf("%s/%s/%d/%s",mode,content,batch,phase)
     cases:=r.Cells[k]
     if len(cases)!=2 {t.Fatalf("missing paired cases: %s",k)}
     wantReplay:=0
     if phase=="precommit" {wantReplay=batch}
     for _,v:=range cases {
      if v.Recovered!=32-wantReplay||v.Replayed!=wantReplay||v.Final!=32||v.Bytes<=0||v.Wall<=0 {t.Fatalf("%s: %+v",k,v)}
     }
    }
   }
  }
 }
 t.Logf("recovery receipt: %s",out)
}
