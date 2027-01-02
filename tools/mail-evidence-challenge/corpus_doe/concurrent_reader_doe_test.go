// Original public fictional DOE: consistent reader snapshot vs writer progress.
// Exact locally executed script is pinned; independent runner replay checks
// every treatment and deliberately induced SQLITE_BUSY refusal.
package corpusdoe
import (
 "context"
 "crypto/sha1"
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "testing"
 "time"
)
const concurrentReaderProbe = `# Original fictional workload; no mailbox data or product code.
import hashlib,itertools,json,random,sqlite3,tempfile,time
from pathlib import Path
MODES=('delete','wal'); BATCHES=(8,64); READERS=(0,1)
SIZES=(128,1024); SEEDS=(19,71)

def value(i):
    return 'fictional handover %05d Übertragung ส่งมอบ '%i+'x'*(16+i%64)

def digest(s): return hashlib.sha256(s.encode()).hexdigest()

def connect(path,mode):
    d=sqlite3.connect(path,timeout=0)
    assert d.execute('PRAGMA journal_mode='+mode).fetchone()[0]==mode
    d.execute('PRAGMA synchronous=FULL');d.execute('PRAGMA busy_timeout=0')
    return d

def insert(d,ids):
    d.executemany('INSERT INTO observations VALUES(?,?,?)',((i,value(i),digest(value(i))) for i in ids))

def verify(d,ids):
    assert d.execute('SELECT id,body,digest FROM observations ORDER BY id').fetchall()==[(i,value(i),digest(value(i))) for i in sorted(ids)]
    assert d.execute("SELECT rowid FROM fts WHERE fts MATCH 'handover' ORDER BY rowid").fetchall()==[(i,) for i in sorted(ids)]
    assert d.execute('PRAGMA integrity_check').fetchone()==('ok',)
    d.execute("INSERT INTO fts(fts,rank) VALUES('integrity-check',1)");d.commit()

def run_cell(mode,batch,held,size,seed):
    ids=list(range(1,size+1));random.Random(seed).shuffle(ids)
    initial=ids[:-batch]; pending=ids[-batch:]
    with tempfile.TemporaryDirectory(prefix='public-mail-concurrency-') as name:
        path=Path(name)/'index.db';w=connect(path,mode)
        w.executescript("""CREATE TABLE observations(id INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
        CREATE VIRTUAL TABLE fts USING fts5(body,content='observations',content_rowid='id');
        CREATE TRIGGER ins AFTER INSERT ON observations BEGIN INSERT INTO fts(rowid,body) VALUES(new.id,new.body); END;""")
        start=time.perf_counter_ns()
        for n in range(0,len(initial),batch):
            with w: insert(w,initial[n:n+batch])
        build_ns=time.perf_counter_ns()-start
        r=connect(path,mode)
        if held: r.execute('BEGIN')
        before=r.execute("SELECT count(*) FROM fts WHERE fts MATCH 'handover'").fetchone()[0]
        assert before==len(initial)
        w.execute('BEGIN IMMEDIATE');insert(w,pending)
        busy=False;start=time.perf_counter_ns()
        try: w.commit()
        except sqlite3.OperationalError as exc:
            assert exc.sqlite_errorcode==sqlite3.SQLITE_BUSY,(mode,batch,held,exc)
            busy=True;w.rollback()
        attempt_ns=time.perf_counter_ns()-start
        assert busy==(mode=='delete' and bool(held))
        during=r.execute("SELECT count(*) FROM fts WHERE fts MATCH 'handover'").fetchone()[0]
        assert during==(len(initial) if held else size)
        if held: r.rollback()
        after_snapshot=r.execute("SELECT count(*) FROM fts WHERE fts MATCH 'handover'").fetchone()[0]
        assert after_snapshot==(len(initial) if busy else size)
        if busy:
            with w: insert(w,pending)
        assert r.execute("SELECT count(*) FROM fts WHERE fts MATCH 'handover'").fetchone()==(size,)
        r.close(); verify(w,ids)
        times=[]
        for _ in range(15):
            start=time.perf_counter_ns();assert w.execute("SELECT count(*) FROM fts WHERE fts MATCH 'handover'").fetchone()==(size,)
            times.append(time.perf_counter_ns()-start)
        open_bytes=sum(f.stat().st_size for f in Path(name).iterdir() if f.is_file())
        w.close(); closed_bytes=path.stat().st_size
        return {'size':size,'batch':batch,'held_reader':held,'busy_refused':int(busy),'snapshot_before':before,'snapshot_during':during,
                'replayed':batch if busy else 0,'final':size,'build_ns':build_ns,'commit_attempt_ns':attempt_ns,
                'query_sample_max_ns':max(times),'open_bytes':open_bytes,'closed_bytes':closed_bytes}

def run():
    rows=[]
    for size,seed in itertools.product(SIZES,SEEDS):
        treatments=list(itertools.product(MODES,BATCHES,READERS));random.Random(seed+size).shuffle(treatments)
        for mode,batch,held in treatments:
            rows.append(dict(run_cell(mode,batch,held,size,seed),mode=mode,seed=seed))
    assert len(rows)==32 and sum(r['busy_refused'] for r in rows)==8
    assert all(r['final']==r['size'] for r in rows)
    return {'scope':'fictional concurrent-reader factorial','sqlite':sqlite3.sqlite_version,
            'factorial_cells':8,'size_blocks':list(SIZES),'repeats':2,'trials':len(rows),
            'busy_refusals':sum(r['busy_refused'] for r in rows),'all_final_correct':True,'rows':rows}
if __name__=='__main__': print(json.dumps(run(),sort_keys=True))
`
func TestConcurrentReaderFactorial(t *testing.T) {
 t.Parallel()
 blob:=sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s",len(concurrentReaderProbe),concurrentReaderProbe)))
 if fmt.Sprintf("%x",blob)!="9cb1a328d20f7eb05e3e2394f556ef318e545f28" {t.Fatalf("source mismatch %x",blob)}
 dir:=t.TempDir(); path:=filepath.Join(dir,"concurrent.py")
 if err:=os.WriteFile(path,[]byte(concurrentReaderProbe),0600);err!=nil {t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,"python3","-I",path)
 cmd.Dir=dir;cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C.UTF-8"}
 out,err:=cmd.CombinedOutput();if err!=nil {t.Fatalf("native probe %v: %s",err,out)}
 var r struct{
  Scope string `json:"scope"`
  Trials int `json:"trials"`
  Factorial int `json:"factorial_cells"`
  Busy int `json:"busy_refusals"`
  Correct bool `json:"all_final_correct"`
  Rows []struct {
   Mode string `json:"mode"`
   Seed int `json:"seed"`
   Size int `json:"size"`
   Batch int `json:"batch"`
   Held int `json:"held_reader"`
   Busy int `json:"busy_refused"`
   Before int `json:"snapshot_before"`
   During int `json:"snapshot_during"`
   Replay int `json:"replayed"`
   Final int `json:"final"`
   Build int64 `json:"build_ns"`
   Attempt int64 `json:"commit_attempt_ns"`
   Query int64 `json:"query_sample_max_ns"`
   Open int `json:"open_bytes"`
   Closed int `json:"closed_bytes"`
  } `json:"rows"`
 }
 if err=json.Unmarshal(out,&r);err!=nil {t.Fatal(err)}
 if r.Scope!="fictional concurrent-reader factorial"||r.Trials!=32||r.Factorial!=8||r.Busy!=8||!r.Correct||len(r.Rows)!=32 {t.Fatalf("receipt: %s",out)}
 keys:=map[string]bool{}
 for _,v:=range r.Rows {
  if !(v.Mode=="delete"||v.Mode=="wal")||!(v.Seed==19||v.Seed==71)||!(v.Size==128||v.Size==1024)||!(v.Batch==8||v.Batch==64)||!(v.Held==0||v.Held==1){t.Fatalf("bad treatment: %+v",v)}
  key:=fmt.Sprintf("%s/%d/%d/%d/%d",v.Mode,v.Seed,v.Size,v.Batch,v.Held)
  if keys[key]{t.Fatalf("duplicate treatment %s",key)};keys[key]=true
  busy:=0;if v.Mode=="delete"&&v.Held==1{busy=1}
  during:=v.Size;if v.Held==1{during-=v.Batch}
  if v.Busy!=busy||v.Before!=v.Size-v.Batch||v.During!=during||v.Replay!=busy*v.Batch||v.Final!=v.Size||v.Build<=0||v.Attempt<=0||v.Query<=0||v.Open<=0||v.Closed<=0{t.Fatalf("unexpected result %+v",v)}
 }
 t.Logf("concurrency factorial: %s",out)
}
