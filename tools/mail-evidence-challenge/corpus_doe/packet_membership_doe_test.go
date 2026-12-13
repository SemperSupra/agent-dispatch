// Public-original fictional independent workcells; no product source or actual mail.
package corpusdoe

import (
 "context"
 "encoding/json"
 "os/exec"
 "reflect"
 "testing"
 "time"
)

const membershipProbe = `# Public-original fictional membership oracle. Not a product packet parser.
import hashlib
import json
import sqlite3
import tempfile
from pathlib import Path

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def packet_id(archive, scope, rows):
    return sha(json.dumps([archive,scope,sorted(rows)],ensure_ascii=False,
                          separators=(',',':')).encode('utf-8'))

def open_db(path):
    d=sqlite3.connect(path)
    d.execute('PRAGMA foreign_keys=ON')
    d.execute('PRAGMA synchronous=FULL')
    d.executescript('''
    CREATE TABLE IF NOT EXISTS packets(id TEXT PRIMARY KEY, source TEXT NOT NULL, scope TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS occurrences(source TEXT NOT NULL, locator TEXT NOT NULL, occurrence TEXT NOT NULL,
        PRIMARY KEY(source,locator), UNIQUE(source,occurrence));
    CREATE TABLE IF NOT EXISTS payloads(digest TEXT PRIMARY KEY, data BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS members(packet TEXT NOT NULL REFERENCES packets(id), local_id TEXT NOT NULL,
        source TEXT NOT NULL, locator TEXT NOT NULL, digest TEXT REFERENCES payloads(digest),
        PRIMARY KEY(packet,local_id), FOREIGN KEY(source,locator) REFERENCES occurrences(source,locator));
    ''')
    return d

def add(d, archive, scope, rows):
    pid=packet_id(archive,scope,rows)
    with d:
        if d.execute('SELECT 1 FROM packets WHERE id=?',(pid,)).fetchone():
            return pid,False
        d.execute('INSERT INTO packets VALUES (?,?,?)',(pid,archive,scope))
        for rid,locator,occurrence,value in rows:
            current=d.execute('SELECT occurrence FROM occurrences WHERE source=? AND locator=?',
                              (archive,locator)).fetchone()
            reverse=d.execute('SELECT locator FROM occurrences WHERE source=? AND occurrence=?',
                              (archive,occurrence)).fetchone()
            if current is not None and current!=(occurrence,):
                raise ValueError('LOCATOR_CONFLICT')
            if reverse is not None and reverse!=(locator,):
                raise ValueError('OCCURRENCE_CONFLICT')
            if current is None:
                d.execute('INSERT INTO occurrences VALUES (?,?,?)',(archive,locator,occurrence))
            h=None
            if value is not None:
                raw=value.encode('utf-8')
                h=sha(raw)
                d.execute('INSERT OR IGNORE INTO payloads VALUES (?,?)',(h,raw))
                if d.execute('SELECT data FROM payloads WHERE digest=?',(h,)).fetchone()!=(raw,):
                    raise ValueError('PAYLOAD_CONFLICT')
            d.execute('INSERT INTO members VALUES (?,?,?,?,?)',(pid,rid,archive,locator,h))
    return pid,True

def counts(d):
    return [d.execute('SELECT count(*) FROM '+x).fetchone()[0]
            for x in ('packets','occurrences','members','payloads')]

def cite(d,pid,rid,digest,begin,end,quote):
    row=d.execute('SELECT p.data FROM members m JOIN payloads p ON p.digest=m.digest '
                  'WHERE m.packet=? AND m.local_id=? AND m.digest=?',(pid,rid,digest)).fetchone()
    if row is None:
        return False
    raw=row[0]
    return (sha(raw)==digest and type(begin) is int and type(end) is int
            and 0<=begin<end<=len(raw) and raw[begin:end]==quote)

def run(root):
    d=open_db(root/'members.db')
    original='Übergabe ส่งมอบ'
    changed='Different observed text'
    same='duplicate attachment bytes'
    a=[('r1','m','o-m',original),('r2','a1','o-a1',same),('r3','u','o-u',None)]
    b=[('r9','m','o-m',changed),('r2','a2','o-a2',same)]
    c=[('r1','m','o-m',original),('r2','a1','o-a1',same)]
    p1,yes=add(d,'source-A','partial',a); assert yes
    p2,yes=add(d,'source-A','unknown',b); assert yes and p2!=p1
    p3,yes=add(d,'source-B','partial',c); assert yes and p3 not in (p1,p2)
    assert counts(d)==[3,6,7,3]
    assert add(d,'source-A','partial',list(reversed(a)))==(p1,False)
    assert counts(d)==[3,6,7,3]
    # Both packet-local observations of the same locator survive, with their own scopes.
    assert d.execute('SELECT count(*),count(DISTINCT digest) FROM members WHERE source=? AND locator=?',
                     ('source-A','m')).fetchone()==(2,2)
    assert d.execute('SELECT count(*) FROM members WHERE digest=?',(sha(same.encode()),)).fetchone()==(3,)
    assert d.execute('SELECT scope FROM packets WHERE id=?',(p2,)).fetchone()==('unknown',)
    assert d.execute('SELECT digest FROM members WHERE packet=? AND local_id=?',(p1,'r3')).fetchone()==(None,)
    # Two distinct identity conflict paths, each after a new insert, both atomic.
    for row,expected in [(('bad','m','wrong','bad'),'LOCATOR_CONFLICT'),
                         (('bad','wrong','o-m','bad'),'OCCURRENCE_CONFLICT')]:
        try:
            add(d,'source-A','partial',[('new','new','new','new data'),row])
        except ValueError as exc:
            assert str(exc)==expected
        else:
            raise AssertionError('identity conflict accepted')
        assert counts(d)==[3,6,7,3]
    raw=original.encode(); quote='ส่งมอบ'.encode(); h=sha(raw)
    start=raw.index(quote); end=start+len(quote)
    assert cite(d,p1,'r1',h,start,end,quote)
    assert cite(d,p3,'r1',h,start,end,quote)
    assert not cite(d,p2,'r9',h,start,end,quote)
    assert not cite(d,p1,'r2',h,start,end,quote)
    assert not cite(d,p1,'r1',h,original.index('ส่งมอบ'),end,quote)
    assert not cite(d,p1,'r1',h,True,end,quote)
    assert not cite(d,p1,'r1',h,start,end,b'wrong')
    assert d.execute('PRAGMA integrity_check').fetchone()==('ok',)
    assert d.execute('PRAGMA foreign_key_check').fetchall()==[]
    d.close()
    d=open_db(root/'members.db')
    assert counts(d)==[3,6,7,3]
    assert cite(d,p1,'r1',h,start,end,quote)
    d.close()
    return {'sqlite':sqlite3.sqlite_version,'packets':3,'occurrences':6,'members':7,
            'payloads':3,'conflicting_observations_retained':True,'identity_conflicts_refused':2,
            'idempotent':True,'valid_citations':2,'negative_citations':5,'reopen':True,
            'scope':'FICTIONAL_DEVELOPMENT_ONLY'}

if __name__=='__main__':
    with tempfile.TemporaryDirectory(prefix='mail-membership-') as name:
        print(json.dumps(run(Path(name)),sort_keys=True))
`
const shortQueryProbe = `# Disjoint authored short-query fixture; not a blinded semantic holdout.
import json
import sqlite3
import unicodedata

DOCS=[
 ('e1','en','AI review approved.'),('e2','en','The AI-enabled service is ready.'),
 ('e3','en','Email routing changed.'),
 ('d1','de','IT Freigabe erteilt.'),('d2','de','IT-System ist bereit.'),
 ('d3','de','Bitte mit dem Team abstimmen.'),
 ('t1','th','อนุมัติงบแล้ว'),('t2','th','รออนุมัติงบ'),('t3','th','คำว่างบเป็นตัวอย่าง'),
]
TASKS=[('en','AI',{'e1','e2'}),('de','IT',{'d1','d2'}),('th','งบ',{'t1','t2'})]

def run():
    d=sqlite3.connect(':memory:')
    d.execute("CREATE VIRTUAL TABLE words USING fts5(id UNINDEXED,lang UNINDEXED,body,tokenize='unicode61')")
    d.execute("CREATE VIRTUAL TABLE grams USING fts5(id UNINDEXED,lang UNINDEXED,body,tokenize='trigram')")
    for t in ('words','grams'):
        d.executemany('INSERT INTO '+t+' VALUES (?,?,?)',DOCS)
    totals={arm:[0,0,0] for arm in ('word','trigram','literal','route')}
    rows=[]
    for lang,q,gold in TASKS:
        assert len(q)==2
        w={r[0] for r in d.execute('SELECT id FROM words WHERE words MATCH ? AND lang=?',('"'+q+'"',lang))}
        g={r[0] for r in d.execute('SELECT id FROM grams WHERE grams MATCH ? AND lang=?',('"'+q+'"',lang))}
        # Bounded scan in this tiny single-domain fixture; no production scale claim.
        s={r[0] for r in d.execute('SELECT id FROM words WHERE lang=? AND instr(lower(body),lower(?))>0',(lang,q))}
        route=w if lang in ('en','de') else s
        assert not g and len(s)==3 and gold<=s
        if lang in ('en','de'):
            assert w==gold
        for arm,found in [('word',w),('trigram',g),('literal',s),('route',route)]:
            v=[len(found&gold),len(found-gold),len(gold-found)]
            totals[arm]=[a+b for a,b in zip(totals[arm],v)]
        rows.append({'lang':lang,'word':sorted(w),'trigram':sorted(g),'literal':sorted(s),'route':sorted(route)})
    assert totals['trigram']==[0,0,6]
    assert totals['literal']==[6,3,0]
    assert totals['route']==[6,1,0]
    # Normalized retrieval representation has a different byte mapping.
    original='U\u0308bergabe ส่งมอบ'
    normalized=unicodedata.normalize('NFC',original)
    quote='ส่งมอบ'.encode()
    original_offset=original.encode().index(quote)
    normalized_offset=normalized.encode().index(quote)
    assert original_offset!=normalized_offset
    assert original.encode()[normalized_offset:normalized_offset+len(quote)]!=quote
    assert original.encode()[original_offset:original_offset+len(quote)]==quote
    d.close()
    return {'sqlite':sqlite3.sqlite_version,'docs':9,'tasks':3,'totals_tp_fp_fn':totals,
            'rows':rows,'source_offset':original_offset,'normalized_offset':normalized_offset,
            'scope':'AUTHORED_DEVELOPMENT_ONLY'}

if __name__=='__main__':
    print(json.dumps(run(),ensure_ascii=False,sort_keys=True))
`

func runMembershipDOE(t *testing.T, script string) []byte {
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second)
 defer cancel()
 cmd:=exec.CommandContext(ctx,"python3","-I","-c",script)
 cmd.Dir=t.TempDir()
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C.UTF-8"}
 out,err:=cmd.CombinedOutput()
 if err!=nil {t.Fatalf("native probe: %v: %s",err,out)}
 return out
}

func TestMultiPacketMembershipDOE(t *testing.T) {
 t.Parallel()
 out:=runMembershipDOE(t,membershipProbe)
 var got map[string]any
 if err:=json.Unmarshal(out,&got);err!=nil {t.Fatalf("receipt: %v: %s",err,out)}
 for k,v:=range map[string]float64{"packets":3,"occurrences":6,"members":7,"payloads":3,"identity_conflicts_refused":2,"valid_citations":2,"negative_citations":5} {
  if got[k]!=v {t.Fatalf("%s: %v",k,got)}
 }
 for _,k:=range []string{"conflicting_observations_retained","idempotent","reopen"} {
  if got[k]!=true {t.Fatalf("%s: %v",k,got)}
 }
 if got["scope"]!="FICTIONAL_DEVELOPMENT_ONLY" {t.Fatal("scope")}
 t.Logf("membership: %s",out)
}

func TestDisjointShortQueryDOE(t *testing.T) {
 t.Parallel()
 out:=runMembershipDOE(t,shortQueryProbe)
 var got struct{
  Docs int `json:"docs"`
  Tasks int `json:"tasks"`
  Scope string `json:"scope"`
  SourceOffset int `json:"source_offset"`
  NormalizedOffset int `json:"normalized_offset"`
  Totals map[string][]int `json:"totals_tp_fp_fn"`
 }
 if err:=json.Unmarshal(out,&got);err!=nil {t.Fatalf("receipt: %v: %s",err,out)}
 if got.Docs!=9||got.Tasks!=3||got.Scope!="AUTHORED_DEVELOPMENT_ONLY"||got.SourceOffset==got.NormalizedOffset {
  t.Fatalf("scope/offset: %+v",got)
 }
 for k,v:=range map[string][]int{"trigram":{0,0,6},"literal":{6,3,0},"route":{6,1,0}} {
  if !reflect.DeepEqual(got.Totals[k],v){t.Fatalf("%s: %+v",k,got)}
 }
 t.Logf("short query: %s",out)
}
