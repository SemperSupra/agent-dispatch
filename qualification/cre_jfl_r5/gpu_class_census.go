// Command gpu-class-census turns published NVIDIA GPU class macros into
// a source-pinned catalog. It is NOT a GPU command executor or hardware emulator.
// No third-party libraries and no private target inputs.
package main

import (
    "bufio"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "flag"
    "fmt"
    "os"
    "path/filepath"
    "regexp"
    "sort"
    "strconv"
    "strings"
)

const upstream = "9fdf5c4062007929d9f4e6cbad9c9771fe61b880"
type family struct {
    SoC string `json:"soc"`
    GPU string `json:"gpu_class"`
    Prefix string `json:"macro_prefix"`
    Header string `json:"header"`
}
var families = []family{
    {"tegra210", "MAXWELL_B", "NVB197", "clb197.h"},
    {"tegra186", "PASCAL_A", "NVC097", "clc097.h"},
    {"tegra194", "VOLTA_A", "NVC397", "clc397.h"},
    {"tegra234", "AMPERE_B", "NVC797", "clc797.h"},
}
type item struct {
    Name string `json:"name"`
    Value string `json:"value"`
}
type parsed struct {
    family
    SHA256 string `json:"sha256"`
    NumericDefines int `json:"numeric_defines"`
    Values []item `json:"values"`
}
type report struct {
    Schema string `json:"schema"`
    Source string `json:"source"`
    Commit string `json:"commit"`
    Fidelity string `json:"fidelity"`
    DocumentsOnly bool `json:"documents_only"`
    ShaderExecution bool `json:"shader_execution"`
    SiliconParity bool `json:"silicon_parity"`
    CommonNumericDefineCount int `json:"common_numeric_define_count"`
    CommonSameValueCount int `json:"common_same_value_count"`
    CommonDifferentValueCount int `json:"common_different_value_count"`
    ExamplesWithDifferentValues []string `json:"examples_with_different_values"`
    Headers []parsed `json:"headers"`
    Controls map[string]bool `json:"controls"`
}
var nameRE = regexp.MustCompile(`^[A-Z0-9_]+$`)
func parseContent(src []byte, prefix string) (map[string]uint64, error) {
    values := map[string]uint64{}
    scanner := bufio.NewScanner(strings.NewReader(string(src)))
    scanner.Buffer(make([]byte, 4096), 2*1024*1024)
    for scanner.Scan() {
        fields := strings.Fields(scanner.Text())
        if len(fields) < 3 || fields[0] != "#define" ||
            !strings.HasPrefix(fields[1], prefix+"_") || !strings.HasPrefix(fields[2], "0x") {
            continue
        }
        key := strings.TrimPrefix(fields[1], prefix+"_")
        if !nameRE.MatchString(key) {
            continue
        }
        value, err := strconv.ParseUint(fields[2], 0, 32)
        if err != nil {
            // Exclude expressions; this is a literal-only source catalog.
            continue
        }
        if old, exists := values[key]; exists && old != value {
            return nil, fmt.Errorf("ambiguous duplicate macro %s_%s: %#x vs %#x", prefix, key, old, value)
        }
        values[key] = value
    }
    if err := scanner.Err(); err != nil { return nil, err }
    return values, nil
}
func selfTest() error {
    good := []byte("#define NVB197_SET_OBJECT 0x0000\n#define NVB197_SET_NOTIFY_A 0x0104\n#define NVB197_BAD 15:0\n")
        vals, err := parseContent(good, "NVB197")
    if err != nil || len(vals) != 2 || vals["SET_NOTIFY_A"] != 0x104 {
        return fmt.Errorf("positive parser check failed: %v / %v", vals, err)
    }
    if _, ok := vals["BAD"]; ok { return errors.New("bitfield parsed as numeric macro") }
    if _, ok := vals["DOES_NOT_EXIST"]; ok { return errors.New("missing method must be unknown") }
    _, err = parseContent([]byte("#define NVB197_X 0x4\n#define NVB197_X 0x5\n"), "NVB197")
        if err == nil { return errors.New("conflicting duplicate macro was accepted") }
    return nil
}
func main() {
    root := flag.String("root", "", "directory containing pinned classes/3d headers")
    out := flag.String("out", "out", "output directory")
    flag.Parse()
    if *root == "" { panic("-root is required") }
    if err := selfTest(); err != nil { panic(err) }
    if err := os.MkdirAll(*out, 0755); err != nil { panic(err) }
    catalog := report{
        Schema:"cre.jfl.gpu-class-source/1",
        Source:"NVIDIA/open-gpu-doc", Commit:upstream,
        Fidelity:"F0_OFFICIAL_NUMERIC_MACRO_CATALOG",
        DocumentsOnly:true, ShaderExecution:false, SiliconParity:false,
        Controls:map[string]bool{"positive_numeric_macro":true,"bitfield_excluded":true,
            "absent_macro":true,"conflicting_define_rejected":true},
    }
    parsedMaps := make([]map[string]uint64, 0, len(families))
    for _, f := range families {
        path := filepath.Join(*root, f.Header)
        data, err := os.ReadFile(path)
        if err != nil { panic(err) }
        sums := sha256.Sum256(data)
        vals, err := parseContent(data, f.Prefix)
        if err != nil { panic(err) }
        if len(vals) < 200 { panic(fmt.Sprintf("too few numeric macros for %s: %d", f.Header, len(vals))) }
        for _, check := range []struct{key string; value uint64}{
            {"SET_OBJECT",0}, {"SET_NOTIFY_A",0x104}, {"SET_NOTIFY_B",0x108},
        } {
            if val, ok := vals[check.key]; !ok || val != check.value {
                panic(fmt.Sprintf("source-defined method anchor %s_%s expected %#x got %#x exists=%t",f.Prefix,check.key,check.value,val,ok))
            }
        }
        keys := make([]string,0,len(vals))
        for k := range vals { keys=append(keys,k) }
        sort.Strings(keys)
        p := parsed{family:f,SHA256:hex.EncodeToString(sums[:]),NumericDefines:len(vals)}
        for _,k := range keys { p.Values=append(p.Values,item{k,fmt.Sprintf("0x%08x",vals[k])}) }
        catalog.Headers=append(catalog.Headers,p)
        parsedMaps=append(parsedMaps,vals)
    }
    keys := make([]string,0,len(parsedMaps[0]))
    for k := range parsedMaps[0] { keys=append(keys,k) }
    sort.Strings(keys)
    for _,k := range keys {
        found := true
        equal := true
        for _,v := range parsedMaps[1:] {
            val,ok := v[k]
            if !ok {found=false;break}
            if val!=parsedMaps[0][k] {equal=false}
        }
        if !found {continue}
        catalog.CommonNumericDefineCount++
        if equal {catalog.CommonSameValueCount++} else {
            catalog.CommonDifferentValueCount++
            if len(catalog.ExamplesWithDifferentValues)<32 {
                catalog.ExamplesWithDifferentValues=append(catalog.ExamplesWithDifferentValues,k)
            }
        }
    }
    output,err:=json.MarshalIndent(catalog,"","  ")
    if err!=nil {panic(err)}
    if err:=os.WriteFile(filepath.Join(*out,"gpu-class-source.json"),append(output,'\n'),0644);err!=nil {panic(err)}
    rows:=[]string{
        "# NVIDIA GPU class macro inventory (F0)",
        "",
        "Pinned NVIDIA/open-gpu-doc commit: "+upstream,
        "",
        "This is a literal numeric source-macro inventory, **not** an instruction decoder or verified hardware method map. Shader ISA, DMA, firmware, rendering and real device fidelity remain unqualified.",
        "",
        "| SoC | GPU 3D class | Header | Numeric macros | SHA-256 |",
        "| --- | --- | --- | ---: | --- |",
    }
    for _,p:=range catalog.Headers {
        rows=append(rows,fmt.Sprintf("| %s | %s | %s | %d | %s |",p.SoC,p.GPU,p.Header,p.NumericDefines,p.SHA256))
    }
    rows=append(rows,"",fmt.Sprintf("Common macro names in all four headers: **%d**; same numeric values: **%d**; differing: **%d**.",catalog.CommonNumericDefineCount,catalog.CommonSameValueCount,catalog.CommonDifferentValueCount),"")
    rows=append(rows,"Positive anchor tests: SET_OBJECT=0x0, SET_NOTIFY_A=0x104 and SET_NOTIFY_B=0x108; conflicting duplicate, missing method, and bitfield parsing are rejected.","")
    if err:=os.WriteFile(filepath.Join(*out,"gpu-class-source.md"),[]byte(strings.Join(rows,"\n")),0644);err!=nil {panic(err)}
    fmt.Printf("GPU_CLASS_CENSUS_PASS %s common=%d equal=%d diff=%d\n",upstream,catalog.CommonNumericDefineCount,catalog.CommonSameValueCount,catalog.CommonDifferentValueCount)
}
