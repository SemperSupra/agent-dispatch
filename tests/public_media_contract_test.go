// Public-synthetic Go runtime and media-boundary contract fixture.
// Not a copy of, or validation of, a private application's source.
package publiccontract

import (
    "bytes"
    "crypto/sha256"
    "time"
    "path/filepath"
    "os"
    "encoding/json"
    "context"
    "encoding/hex"
    "errors"
    "image"
    "image/color"
    "image/png"
    "net/url"
    "strconv"
    "strings"
    "testing"
)

// Example host and content are fictional; no network access is performed.
func normalizeSyntheticPost(raw string) (string, error) {
    u, err := url.Parse(raw)
    if err != nil || u == nil || u.Scheme != "https" || u.Host != "media.example.invalid" ||
        u.User != nil || u.Fragment != "" || u.RawPath != "" || u.Opaque != "" {
        return "", errors.New("UNTRUSTED_URL")
    }
    parts := strings.Split(strings.Trim(u.Path, "/"), "/")
    if len(parts) != 2 || parts[0] != "p" || len(parts[1]) < 4 || len(parts[1]) > 16 {
        return "", errors.New("UNTRUSTED_PATH")
    }
    for _, c := range parts[1] {
        if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            return "", errors.New("UNTRUSTED_ID")
        }
    }
    if u.RawQuery != "" {
        p, err := url.ParseQuery(u.RawQuery)
        if err != nil || len(p) != 1 || len(p["ref"]) != 1 || p["ref"][0] != "public-fixture" {
            return "", errors.New("UNTRUSTED_QUERY")
        }
    }
    return "https://media.example.invalid/p/" + parts[1] + "/", nil
}

func validateSelection(raw []string, max int) ([]int, error) {
    if len(raw) == 0 || len(raw) > max || max > 20 { return nil, errors.New("BOUNDED_SELECTION_REQUIRED") }
    seen := map[int]bool{}
    out := make([]int, 0, len(raw))
    for _, x := range raw {
        n, err := strconv.Atoi(x)
        if err != nil || n < 1 || n > max || seen[n] { return nil, errors.New("INVALID_SELECTION") }
        seen[n] = true
        out = append(out, n)
    }
    return out, nil
}

func TestSyntheticURLBoundary(t *testing.T) {
    input := "https://media.example.invalid/p/Test_123/?ref=public-fixture"
    canonical, err := normalizeSyntheticPost(input)
    if err != nil || canonical != "https://media.example.invalid/p/Test_123/" { t.Fatalf("canonical %q %v", canonical, err) }
    rejected := []string{
        "http://media.example.invalid/p/Test_123/",
        "https://media.example.invalid.evil.invalid/p/Test_123/",
        "https://person@media.example.invalid/p/Test_123/",
        "https://media.example.invalid:443/p/Test_123/",
        "https://media.example.invalid/p/Test_123/?token=private",
        "https://media.example.invalid/p/Test_123/?ref=public-fixture&extra=yes",
        "https://media.example.invalid/p/Test_123/#secret",
        "https://media.example.invalid/p/../../admin/",
        "https://media.example.invalid/p/Bad%2fId/",
        "file:///etc/passwd",
    }
    for _, bad := range rejected { if got, err := normalizeSyntheticPost(bad); err == nil { t.Errorf("admitted unsafe %q as %q", bad, got) } }
}

func TestSyntheticSlideSelectionBoundaries(t *testing.T) {
    got, err := validateSelection([]string{"2", "1"}, 3)
    if err != nil || len(got) != 2 || got[0] != 2 || got[1] != 1 { t.Fatalf("selection %v %v", got, err) }
    for _, in := range [][]string{{}, {"0"}, {"4"}, {"1", "1"}, {"1garbage"}, {"1", ""}, {"-1"}} {
        if _, err := validateSelection(in, 3); err == nil { t.Errorf("admitted %q", in) }
    }
    if _, err := validateSelection([]string{"1"}, 21); err == nil { t.Fatal("unbounded inventory accepted") }
}

func TestSyntheticImageMustDecodeAndHash(t *testing.T) {
    img := image.NewRGBA(image.Rect(0, 0, 2, 2))
    img.Set(0, 0, color.RGBA{R: 7, G: 8, B: 9, A: 255})
    var buf bytes.Buffer
    if err := png.Encode(&buf, img); err != nil { t.Fatal(err) }
    cfg, format, err := image.DecodeConfig(bytes.NewReader(buf.Bytes()))
    if err != nil || format != "png" || cfg.Width != 2 || cfg.Height != 2 { t.Fatalf("metadata: %+v %s %v", cfg, format, err) }
    if _, _, err := image.Decode(bytes.NewReader(buf.Bytes())); err != nil { t.Fatal(err) }
    hash := sha256.Sum256(buf.Bytes())
    if len(hex.EncodeToString(hash[:])) != 64 { t.Fatal("digest length") }
    truncated := buf.Bytes()[:16]
    if _, _, err := image.Decode(bytes.NewReader(truncated)); err == nil { t.Fatal("truncated bytes falsely decoded") }
}


// R75 public-only behavioral oracle for the missing R53 private acceptance.
// Neither function models nor imports Winnow's private Service.Acquire.
type publicR75Job struct {
    ID string `json:"id"`
    Phase string `json:"phase"`
    Receipt bool `json:"receipt"`
}

func publicR75Save(root string,j publicR75Job) error {
    bytes,err:=json.Marshal(j);if err!=nil{return err}
    f,err:=os.CreateTemp(root,".public-r75-");if err!=nil{return err}
    defer os.Remove(f.Name())
    if _,err=f.Write(bytes);err!=nil {f.Close();return err}
    if err=f.Sync();err!=nil {f.Close();return err}
    if err=f.Close();err!=nil{return err}
    return os.Rename(f.Name(),filepath.Join(root,j.ID+".json"))
}
func publicR75Recover(ctx context.Context,root string,onSave func(string))([]string,error) {
    entries,err:=os.ReadDir(root);if err!=nil{return nil,err}
    var marked []string
    for _,entry:=range entries{
        select{case <-ctx.Done():return marked,ctx.Err();default:}
        if entry.IsDir()||filepath.Ext(entry.Name())!=".json" {continue}
        bytes,err:=os.ReadFile(filepath.Join(root,entry.Name()));if err!=nil{return marked,err}
        var j publicR75Job
        if err=json.Unmarshal(bytes,&j);err!=nil{return marked,err}
        if j.Phase!="ADMITTED"{continue}
        j.Phase="RECOVERY_REQUIRED"
        if err=publicR75Save(root,j);err!=nil{return marked,err}
        marked=append(marked,j.ID)
        if onSave!=nil {onSave(j.ID)}
    }
    return marked,nil
}

func TestR75PublicSyntheticCancellationWaitAndNoPhantomPublication(t *testing.T) {
    for rep:=0;rep<3;rep++ {
        root:=t.TempDir()
        ctx,cancel:=context.WithCancel(context.Background())
        entered:=make(chan struct{})
        finished:=make(chan error,1)
        go func(){
            stage:=filepath.Join(root,"staging.tmp")
            if err:=os.WriteFile(stage,[]byte("unverified bytes"),0600);err!=nil{finished<-err;return}
            close(entered)
            <-ctx.Done()
            err:=os.Remove(stage)
            if err!=nil{finished<-err;return}
            finished<-ctx.Err()
        }()
        select{case <-entered:case <-time.After(2*time.Second):cancel();t.Fatal("synthetic downloader did not enter")}
        cancel()
        select{
        case err:=<-finished:if err!=context.Canceled{t.Fatalf("rep %d: unexpected cancellation result: %v",rep,err)}
        case <-time.After(2*time.Second):t.Fatalf("rep %d: downloader did not stop",rep)
        }
        files,err:=os.ReadDir(root)
        if err!=nil||len(files)!=0{t.Fatalf("rep %d: phantom stage/object/receipt: %v %v",rep,files,err)}
    }
}

func TestR75PublicSyntheticDurablePartialRecoveryAndReplay(t *testing.T) {
    for rep:=0;rep<3;rep++{
        root:=t.TempDir()
        ids:=[]string{"fixture-z","fixture-b","fixture-k"}
        for _,id:=range ids{
            if err:=publicR75Save(root,publicR75Job{ID:id,Phase:"ADMITTED"});err!=nil{t.Fatal(err)}
        }
        ctx,cancel:=context.WithCancel(context.Background())
        marked,err:=publicR75Recover(ctx,root,func(string){cancel()})
        if err!=context.Canceled||len(marked)!=1{t.Fatalf("rep %d: missing truthful partial save: %v %v",rep,marked,err)}
        // Use the *actual* returned ID, never rely on directory order.
        savedID:=marked[0]
        if savedID==""{t.Fatal("saved ID missing")}
        firstBytes,e:=os.ReadFile(filepath.Join(root,savedID+".json"));if e!=nil{t.Fatal(e)}
        var first publicR75Job
        if json.Unmarshal(firstBytes,&first)!=nil||first.Phase!="RECOVERY_REQUIRED"||first.Receipt {
            t.Fatalf("rep %d: false receipt or missing durable mark: %+v",rep,first)
        }
        rest,err:=publicR75Recover(context.Background(),root,nil)
        if err!=nil||len(rest)!=2{t.Fatalf("rep %d: missing remaining job recovery: %v %v",rep,rest,err)}
        for _,id:=range rest{if id==savedID{t.Fatal("first saved ID replayed again")}}
        third,err:=publicR75Recover(context.Background(),root,nil)
        if err!=nil||len(third)!=0{t.Fatalf("rep %d: repeated recovery not idempotent: %v %v",rep,third,err)}
        for _,id:=range ids{
            bytes,err:=os.ReadFile(filepath.Join(root,id+".json"));if err!=nil{t.Fatal(err)}
            var j publicR75Job
            if json.Unmarshal(bytes,&j)!=nil||j.Phase!="RECOVERY_REQUIRED"||j.Receipt {
                t.Fatalf("rep %d: incomplete/false publication for %s: %+v",rep,id,j)
            }
        }
    }
}
