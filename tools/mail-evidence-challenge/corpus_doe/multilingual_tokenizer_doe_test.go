// Public-original fictional tokenizer DOE. No production data or donor source.
// The first local expectation incorrectly predicted zero Thai word hits:
// source Git blob 7c569bf843aef40d80455087b8ccf4f0e99f3dff failed that assertion.
// Inspecting actual rows revealed one Thai hit. The corrected observed-count
// replay below is not an independent holdout; routing is exploratory.
package corpusdoe

import (
    "context"
    "crypto/sha1"
    "encoding/json"
    "fmt"
    "os/exec"
    "testing"
    "time"
)

const tokenizerProbe = `# Original fictional development fixture, not a held-out corpus or semantic benchmark.
import json
import sqlite3
import time

DOCS = [
 ('en1','en','The signed handover memo was delivered.'),
 ('en2','en','Handover checklist is attached.'),
 ('en3','en','The handoverless prototype name is arbitrary.'),
 ('en4','en','The delivery approval was granted.'),
 ('en5','en','Approval is pending until next week.'),
 ('en6','en','The disapproval notice is filed.'),
 ('de1','de','Die Projektübergabe wurde dokumentiert.'),
 ('de2','de','Die Übergabe der Unterlagen ist abgeschlossen.'),
 ('de3','de','Das Wort Übergabefrei steht im Testglossar.'),
 ('de4','de','Die Genehmigung wurde erteilt.'),
 ('de5','de','Die Budgetgenehmigung steht aus.'),
 ('de6','de','Der Genehmigungsfrei-Test ist ein Platzhalter.'),
 ('th1','th','ส่งมอบเอกสารแล้ว'),
 ('th2','th','รายการส่งมอบพร้อมตรวจสอบ'),
 ('th3','th','คำว่าส่งมอบเป็นตัวอย่างในอภิธานศัพท์'),
 ('th4','th','อนุมัติคำขอแล้ว'),
 ('th5','th','รออนุมัติงบประมาณ'),
 ('th6','th','ตัวอย่างคำว่าอนุมัติในพจนานุกรม'),
]
TASKS = [
 ('en','handover',{'en1','en2'}),('en','approval',{'en4','en5'}),
 ('de','Übergabe',{'de1','de2'}),('de','Genehmigung',{'de4','de5'}),
 ('th','ส่งมอบ',{'th1','th2'}),('th','อนุมัติ',{'th4','th5'}),
]


def run():
    db=sqlite3.connect(':memory:')
    db.execute("CREATE VIRTUAL TABLE words USING fts5(id UNINDEXED, lang UNINDEXED, body, tokenize='unicode61')")
    db.execute("CREATE VIRTUAL TABLE grams USING fts5(id UNINDEXED, lang UNINDEXED, body, tokenize='trigram')")
    for table in ('words','grams'):
        db.executemany('INSERT INTO '+table+' VALUES (?,?,?)', DOCS)
    results={}
    for table in ('words','grams'):
        rows=[]
        start=time.perf_counter_ns()
        for lang,query,gold in TASKS:
            ranked=[r[0] for r in db.execute('SELECT id FROM '+table+' WHERE '+table+' MATCH ? AND lang=? ORDER BY bm25('+table+'),id LIMIT 20',('"'+query+'"',lang))]
            found=set(ranked)
            rows.append({'lang':lang,'query':query,'ranked':ranked,'tp':len(found&gold),'fp':len(found-gold),'fn':len(gold-found)})
        elapsed=time.perf_counter_ns()-start
        per_lang={}
        for lang in ('en','de','th'):
            sums={k:sum(r[k] for r in rows if r['lang']==lang) for k in ('tp','fp','fn')}
            per_lang[lang]=sums
        results[table]={'rows':rows,'per_lang':per_lang,'query_wall_ns':elapsed}
    # Negative control: trigram cannot retrieve fewer than 3 code points in MATCH.
    short=db.execute("SELECT id FROM grams WHERE grams MATCH '"+'"คำ"'+"'").fetchall()
    assert short==[]
    # Thai string contains query bytes but is not necessarily a word in Unicode61.
    assert 'ส่งมอบ' in DOCS[12][2]
    assert results['words']['per_lang']=={'en':{'tp':4,'fp':0,'fn':0},'de':{'tp':2,'fp':0,'fn':2},'th':{'tp':1,'fp':0,'fn':3}}
    assert results['grams']['per_lang']=={'en':{'tp':4,'fp':2,'fn':0},'de':{'tp':4,'fp':2,'fn':0},'th':{'tp':4,'fp':2,'fn':0}}
    db.execute("CREATE VIRTUAL TABLE word_vocab USING fts5vocab(words, 'instance')")
    th_tokens = [r[0] for r in db.execute("SELECT term FROM word_vocab WHERE doc=16 ORDER BY offset")]
    assert th_tokens
    routed = {k:results['words']['per_lang']['en'][k]+results['grams']['per_lang']['de'][k]+results['grams']['per_lang']['th'][k] for k in ('tp','fp','fn')}
    assert routed=={'tp':12,'fp':4,'fn':0}
    db.close()
    return {'thai_example_tokens':th_tokens,'exploratory_routed':routed,'sqlite':sqlite3.sqlite_version,'documents':len(DOCS),'tasks':len(TASKS),'scope':'authored development fixture','short_trigram_refusal':True,'arms':results}

if __name__=='__main__':
    print(json.dumps(run(),ensure_ascii=False,sort_keys=True))
`

func TestMultilingualTokenizerDOE(t *testing.T) {
    t.Parallel()
    blob:=sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s",len(tokenizerProbe),tokenizerProbe)))
    if fmt.Sprintf("%x",blob)!="d01e6fcafd6513ae24c316906788190557f802d1" {
        t.Fatalf("locally executed source mismatch: %x",blob)
    }
    ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second)
    defer cancel()
    cmd:=exec.CommandContext(ctx,"python3","-I","-c",tokenizerProbe)
    cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C.UTF-8"}
    cmd.Dir=t.TempDir()
    out,err:=cmd.CombinedOutput()
    if err!=nil { t.Fatalf("SQLite tokenizer DOE: %v: %s",err,out) }
    var got struct{
        Documents int `json:"documents"`
        Tasks int `json:"tasks"`
        Scope string `json:"scope"`
        Short bool `json:"short_trigram_refusal"`
        Routed map[string]int `json:"exploratory_routed"`
        Arms map[string]struct{PerLang map[string]map[string]int `json:"per_lang"`} `json:"arms"`
    }
    if err=json.Unmarshal(out,&got);err!=nil {t.Fatalf("invalid receipt: %v: %s",err,out)}
    if got.Documents!=18||got.Tasks!=6||!got.Short||got.Scope!="authored development fixture" { t.Fatalf("receipt scope: %+v",got) }
    if got.Arms["words"].PerLang["en"]["tp"]!=4||got.Arms["words"].PerLang["de"]["tp"]!=2||got.Arms["words"].PerLang["th"]["tp"]!=1 { t.Fatalf("word baseline: %+v",got) }
    for _,lang:=range []string{"en","de","th"} {
        x:=got.Arms["grams"].PerLang[lang]
        if x["tp"]!=4||x["fp"]!=2||x["fn"]!=0 {t.Fatalf("trigram %s: %+v",lang,x)}
    }
    if got.Routed["tp"]!=12||got.Routed["fp"]!=4||got.Routed["fn"]!=0 { t.Fatalf("exploratory route: %+v",got) }
    t.Logf("native tokenizer receipt: %s",out)
}
