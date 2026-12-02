package evidence

import "fmt"

// ReviewBrief presents actual typed answers over the public fictional fixture.
// It is not a natural-language parser, a model result, or native PST coverage.
type ReviewBrief struct {
    Schema string `json:"schema"`
    Scope string `json:"scope"`
    Rows []BriefRow `json:"rows"`
}

type BriefRow struct {
    ID string `json:"id"`
    Language string `json:"language"`
    Question string `json:"question"`
    AsOf string `json:"as_of"`
    Status string `json:"status"`
    Value string `json:"value"`
    Citations []Citation `json:"citations"`
    Attachments []AttachmentRef `json:"attachments"`
}

// BuildFixtureBrief uses fixed typed intents; it never consults gold labels.
func BuildFixtureBrief() (ReviewBrief, error) {
    l := Fixture()
    questions := []Question{
        {ID:"budget-before", Language:"en", Question:"Budget before revision?", Tenant:"alpha", Mode:"fact-asof", Group:"coast", Key:"budget", AsOf:"2026-05-02T23:59:59Z"},
        {ID:"budget-after", Language:"en", Question:"Budget after revision?", Tenant:"alpha", Mode:"fact-asof", Group:"coast", Key:"budget", AsOf:"2026-05-03T12:00:00Z"},
        {ID:"approval-de", Language:"de", Question:"Genehmigungsstatus am 3. Mai?", Tenant:"alpha", Mode:"fact-asof", Group:"coast", Key:"approval", AsOf:"2026-05-03T17:00:00Z"},
        {ID:"approval-th", Language:"th", Question:"สถานะอนุมัติวันที่ 5 พฤษภาคม?", Tenant:"alpha", Mode:"fact-asof", Group:"coast", Key:"approval", AsOf:"2026-05-05T09:00:00Z"},
        {ID:"unknown", Language:"en", Question:"Approval before any approval evidence?", Tenant:"alpha", Mode:"fact-asof", Group:"coast", Key:"approval", AsOf:"2026-05-01T18:00:00Z"},
        {ID:"attachments", Language:"en", Question:"Distinct report.txt attachments in a-1?", Tenant:"alpha", Mode:"attachment-by-filename", OccurrenceID:"a-1", Filename:"report.txt"},
    }
    out := ReviewBrief{Schema:"public-mail-review-brief/v1", Scope:"FICTIONAL_TYPED_ONLY"}
    for _, q := range questions {
        a, err := l.Answer(q)
        if err != nil { return ReviewBrief{}, fmt.Errorf("brief %s: %w", q.ID, err) }
        if err := validateProvenance(l, q, a); err != nil { return ReviewBrief{}, err }
        row := BriefRow{ID:q.ID, Language:q.Language, Question:q.Question, AsOf:q.AsOf,
            Status:a.Classification, Value:a.Value, Citations:append([]Citation{}, a.Citations...),
            Attachments:append([]AttachmentRef{}, a.AttachmentRefs...)}
        out.Rows = append(out.Rows,row)
    }
    return out,nil
}
