// Public-original fictional development witnesses, not production implementation.
// Run within the existing offline public mail Go qualification. No private inputs.
package corpusdoe

import (
    "context"
    "crypto/sha1"
    "encoding/json"
    "fmt"
    "os/exec"
    "strings"
    "testing"
    "time"
)

// Exact source of the locally executed native SQLite witness.
const localIndexProbe = `# Original fictional-only SQLite experiment; no product source or mailbox data.
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def connect(path):
    db = sqlite3.connect(path)
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA synchronous=FULL')
    db.executescript('''
    CREATE TABLE IF NOT EXISTS blob(hash TEXT PRIMARY KEY, raw BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS occurrence(id INTEGER PRIMARY KEY, archive TEXT NOT NULL,
        locator TEXT NOT NULL, message_id TEXT NOT NULL, hash TEXT NOT NULL REFERENCES blob(hash),
        UNIQUE(archive, locator));
    CREATE VIRTUAL TABLE IF NOT EXISTS text_index USING fts5(body);
    ''')
    return db


def ingest(db, rows):
    with db:
        for archive, locator, message_id, text in rows:
            raw = text.encode('utf-8')
            h = digest(raw)
            previous = db.execute('SELECT message_id, hash FROM occurrence WHERE archive=? AND locator=?',
                                  (archive, locator)).fetchone()
            if previous is not None:
                if previous != (message_id, h):
                    raise ValueError('OCCURRENCE_CONFLICT')
                continue
            db.execute('INSERT OR IGNORE INTO blob VALUES (?,?)', (h, raw))
            if db.execute('SELECT raw FROM blob WHERE hash=?', (h,)).fetchone()[0] != raw:
                raise ValueError('BLOB_CONFLICT')
            rowid = db.execute('INSERT INTO occurrence(archive,locator,message_id,hash) VALUES (?,?,?,?)',
                               (archive, locator, message_id, h)).lastrowid
            db.execute('INSERT INTO text_index(rowid,body) VALUES (?,?)', (rowid, text))


def search(db, word):
    # Fixed literal phrase; never interpolate into SQL or trust a search snippet as evidence.
    if not word or len(word) > 80 or '"' in word:
        raise ValueError('QUERY_BOUND')
    return db.execute('''SELECT o.archive,o.locator,o.hash,bm25(text_index)
        FROM text_index JOIN occurrence o ON o.id=text_index.rowid
        WHERE text_index MATCH ? ORDER BY 4,1,2 LIMIT 20''', ('"' + word + '"',)).fetchall()


def cite(db, key, expected_hash, start, end, quote):
    row = db.execute('SELECT b.hash,b.raw FROM occurrence o JOIN blob b ON b.hash=o.hash '
                     'WHERE archive=? AND locator=?', key).fetchone()
    if row is None:
        return False
    h, raw = row
    return (h == expected_hash == digest(raw) and 0 <= start < end <= len(raw)
            and raw[start:end] == quote)


def counts(db):
    return tuple(db.execute('SELECT count(*) FROM ' + t).fetchone()[0]
                 for t in ('occurrence', 'blob', 'text_index'))


def run(root):
    # Two domains in distinct DB files: never share corpus statistics or paths with callers.
    a, b = connect(root / 'a.db'), connect(root / 'b.db')
    phrase = 'Übergabe handover ส่งมอบ'
    rows = [('A', '1', 'id1', phrase), ('B', '9', 'id1', phrase),
            ('B', '10', 'id1', 'handover delayed'), ('A', '2', 'id2', 'unrelated')]
    ingest(a, rows)
    assert counts(a) == (4, 3, 4)
    before = search(a, 'handover')
    assert {(x[0],x[1]) for x in before} == {('A','1'),('B','9'),('B','10')}
    ingest(a, list(reversed(rows)))
    assert counts(a) == (4,3,4) and search(a,'handover') == before
    try:
        ingest(a, [('C','1','id3','new handover'), ('A','1','id1','changed')])
    except ValueError as exc:
        assert str(exc) == 'OCCURRENCE_CONFLICT'
    else:
        raise AssertionError('conflict accepted')
    assert counts(a) == (4,3,4) and search(a,'handover') == before
    # Abrupt process exit after a partial transaction, before COMMIT.
    a.close()
    child = '''import os,sqlite3,sys
x=sqlite3.connect(sys.argv[1]); x.execute('PRAGMA synchronous=FULL'); x.execute('BEGIN IMMEDIATE')
x.execute("INSERT INTO blob VALUES ('pending',X'00')")
x.execute("INSERT INTO occurrence(archive,locator,message_id,hash) VALUES ('C','2','id4','pending')")
x.execute("INSERT INTO text_index(rowid,body) VALUES (last_insert_rowid(),'handover pending')")
os._exit(47)
'''
    p = subprocess.run([sys.executable,'-I','-c',child,str(root/'a.db')], timeout=10, check=False)
    assert p.returncode == 47
    a = connect(root/'a.db')
    assert counts(a) == (4,3,4) and search(a,'handover') == before
    assert a.execute('PRAGMA integrity_check').fetchone() == ('ok',)
    assert a.execute('PRAGMA foreign_key_check').fetchall() == []
    # Physical domain isolation vs filtered global index. Domain B has colliding locators.
    hidden = [('A',str(i),'hidden'+str(i),'handover ' + 'other '*i) for i in range(1,21)]
    ingest(b, hidden)
    assert search(a,'handover') == before and not search(a,'other')
    # Negative comparator: a shared global FTS index leaks corpus statistics despite filtering.
    g = connect(root/'global.db')
    ingest(g, rows)
    baseline = search(g,'handover')
    ingest(g, [('H',x[1],x[2],x[3]) for x in hidden])
    filtered = [x for x in g.execute('''SELECT o.archive,o.locator,o.hash,bm25(text_index)
        FROM text_index JOIN occurrence o ON o.id=text_index.rowid
        WHERE text_index MATCH 'handover' AND o.archive!='H' ORDER BY 4,1,2''')]
    assert {(x[0],x[1],x[2]) for x in baseline} == {(x[0],x[1],x[2]) for x in filtered}
    assert {x[:3]:x[3] for x in baseline} != {x[:3]:x[3] for x in filtered}
    # Exact UTF-8 byte citation: character index is deliberately wrong after umlaut.
    raw = phrase.encode('utf-8'); quote = 'ส่งมอบ'.encode('utf-8'); start = raw.index(quote)
    end = start + len(quote); h = digest(raw)
    assert cite(a, ('A','1'),h,start,end,quote)
    assert cite(a, ('B','9'),h,start,end,quote)
    assert not cite(a, ('B','10'),h,start,end,quote)
    assert not cite(a, ('A','1'),h,phrase.index('ส่งมอบ'),phrase.index('ส่งมอบ')+len(quote),quote)
    assert not cite(a, ('A','1'),h,start,end,b'fake')
    # FTS is a rebuildable projection, not evidence. Reject corrupt original bytes.
    with a:
        a.execute('UPDATE blob SET raw=? WHERE hash=?', (raw+b'!',h))
    assert not cite(a, ('A','1'),h,start,end,quote)
    for db in (a,b,g): db.close()
    return {'sqlite':sqlite3.sqlite_version,'occurrences':4,'unique_blobs':3,'fts_rows':4,
            'reimport_idempotent':True,'conflict_atomic':True,'abrupt_exit_rollback':True,
            'integrity_ok':True,'isolated_rank_stable':True,'global_rank_leak':True,
            'valid_citations':2,'refused_citations':4,'scope':'FICTIONAL_DEVELOPMENT_ONLY'}


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='mail-index-doe-') as name:
        print(json.dumps(run(Path(name)),sort_keys=True))
`

func TestLocalVerticalSliceSQLite(t *testing.T) {
    t.Parallel()
    blob := sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s",len(localIndexProbe),localIndexProbe)))
    if fmt.Sprintf("%x",blob)!="c56177d7e3f83bbb6ba0d2bec53a48bd5d87f4bd" {
        t.Fatalf("locally executed Python source mismatch: %x",blob)
    }
    ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second)
    defer cancel()
    cmd:=exec.CommandContext(ctx,"python3","-I","-c",localIndexProbe)
    cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C.UTF-8"}
    cmd.Dir=t.TempDir()
    out,err:=cmd.CombinedOutput()
    if err!=nil { t.Fatalf("native SQLite probe: %v: %s",err,out) }
    var got map[string]any
    if err=json.Unmarshal(out,&got);err!=nil {t.Fatalf("invalid receipt: %v: %s",err,out)}
    for _,k:=range []string{"reimport_idempotent","conflict_atomic","abrupt_exit_rollback","integrity_ok","isolated_rank_stable","global_rank_leak"} {
        if got[k]!=true {t.Fatalf("failed %s: %v",k,got)}
    }
    for k,v:=range map[string]float64{"occurrences":4,"unique_blobs":3,"fts_rows":4,"valid_citations":2,"refused_citations":4} {
        if got[k]!=v {t.Fatalf("count %s: %v",k,got)}
    }
    if got["scope"]!="FICTIONAL_DEVELOPMENT_ONLY" { t.Fatal("scope mismatch") }
    t.Logf("native SQLite receipt: %s",out)
}

// This second workcell tests an adjudicated-claim gate, not a classifier.
// The annotations are manually authored fictional fixture truth, not model outputs.
func TestLocalVerticalSliceClaimOracle(t *testing.T) {
    t.Parallel()
    type Case struct {
        label,body,quote,observedActor,observedEvent,claimActor,claimEvent string
        authored,want bool
    }
    cases:=[]Case{
        {"delivery","Übergabe: delivered the signed memo.","delivered the signed memo","actor-a","delivery","actor-a","delivery",true,true},
        {"delegation","Assigned review to the deputy.","Assigned review","actor-a","delegation","actor-a","delegation",true,true},
        {"acceptance","Approved the submitted draft.","Approved the submitted draft","actor-b","approval","actor-b","approval",true,true},
        {"pending","Approval is still pending.","Approval is still pending","actor-b","pending","actor-b","pending",true,true},
        {"quoted","Forwarded: delivered the signed memo.","delivered the signed memo","actor-a","delivery","actor-a","delivery",false,false},
        {"intent","Will deliver the signed memo.","deliver the signed memo","actor-a","intent","actor-a","delivery",true,false},
        {"other_actor","Delivered the signed memo.","Delivered the signed memo","actor-b","delivery","actor-a","delivery",true,false},
        {"fyi","FYI: review information only.","review information only","actor-a","fyi","actor-a","request",true,false},
        {"not_approved","Approval is still pending.","Approval is still pending","actor-b","pending","actor-b","approval",true,false},
        {"rejected","Rejected the submitted draft.","Rejected the submitted draft","actor-b","rejection","actor-b","approval",true,false},
        {"unsupported_impact","Adopted the new process.","Adopted the new process","actor-a","adoption","actor-a","quantified_impact",true,false},
        {"altered","ส่งมอบ delivered the memo.","delivered the signed memo","actor-a","delivery","actor-a","delivery",true,false},
    }
    baselineTP,baselineFP,typedTP,typedFP:=0,0,0,0
    for _,c:=range cases {
        start:=strings.Index(c.body,c.quote)
        end:=start+len(c.quote)
        exact:=start>=0&&end<=len(c.body)&&c.body[start:end]==c.quote
        verified:=exact&&c.authored&&c.observedActor==c.claimActor&&c.observedEvent==c.claimEvent
        if exact&&c.want {baselineTP++}
        if exact&&!c.want {baselineFP++}
        if verified&&c.want {typedTP++}
        if verified&&!c.want {typedFP++}
        if verified!=c.want {t.Errorf("%s: claim=%v want=%v",c.label,verified,c.want)}
    }
    if baselineTP!=4||baselineFP!=7||typedTP!=4||typedFP!=0 {
        t.Fatalf("unexpected paired counts baseline %d/%d typed %d/%d",baselineTP,baselineFP,typedTP,typedFP)
    }
    t.Logf("12 authored cases: citation-only TP=%d FP=%d; typed gate TP=%d FP=%d",baselineTP,baselineFP,typedTP,typedFP)
}
