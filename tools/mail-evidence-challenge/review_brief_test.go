package evidence

import (
    "encoding/json"
    "strings"
    "testing"
)

func TestFixtureBriefActualOutput(t *testing.T) {
    report, err := BuildFixtureBrief()
    if err != nil { t.Fatal(err) }
    if report.Schema != "public-mail-review-brief/v1" || report.Scope != "FICTIONAL_TYPED_ONLY" || len(report.Rows) != 6 { t.Fatal(report) }
    want := []string{"120","150","denied","approved","","2"}
    for i, row := range report.Rows {
        if row.Value != want[i] { t.Fatalf("row %d: %+v",i,row) }
        if i < 4 && (row.Status != "SUPPORTED" || len(row.Citations) != 1) { t.Fatal(row) }
    }
    if report.Rows[4].Status != "ABSTAIN" || len(report.Rows[4].Citations) != 0 || len(report.Rows[4].Attachments) != 0 { t.Fatal("invented approval") }
    a := report.Rows[5].Attachments
    if len(a) != 2 || a[0].AttachmentID == a[1].AttachmentID || a[0].SHA256 == a[1].SHA256 { t.Fatal("attachment loss",a) }
    if report.Rows[3].Citations[0].Quote != "อนุมัติแล้ว" { t.Fatal("lost Thai anchor") }
    raw, err := json.Marshal(report)
    if err != nil { t.Fatal(err) }
    if strings.Contains(string(raw),"beta-1") || strings.Contains(string(raw),"beta-only") { t.Fatal("tenant leakage") }
    again, err := BuildFixtureBrief()
    if err != nil { t.Fatal(err) }
    other, err := json.Marshal(again)
    if err != nil || string(raw) != string(other) { t.Fatal("unstable report",err) }
}
