// CPU-only numerical and raster reference for CRE GPU R01.
// This is an oracle, not a Maxwell GPU, Vulkan implementation or physical HIL.
package main

import (
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "flag"
    "fmt"
    "os"
    "path/filepath"
)

const width = 128
const height = 96
const samples = 64

type Result struct {
    Schema string `json:"schema"`
    Fidelity string `json:"fidelity"`
    VectorCount int `json:"vector_count"`
    TriangleWidth int `json:"triangle_width"`
    TriangleHeight int `json:"triangle_height"`
    TriangleSHA256 string `json:"triangle_sha256"`
    VectorSHA256 string `json:"vector_sha256"`
    MatrixSHA256 string `json:"matrix_sha256"`
    PhysicalGPUExecuted bool `json:"physical_gpu_executed"`
    MaxwellISAExecuted bool `json:"maxwell_isa_executed"`
    TegraDeviceExecuted bool `json:"tegra_device_executed"`
    GPUPerformanceClaim bool `json:"gpu_performance_claim"`
}

type Vec struct { A []int64 `json:"a"`; B []int64 `json:"b"`; Out []int64 `json:"out"` }
type Mat struct { A [4][4]int64 `json:"a"`; B [4][4]int64 `json:"b"`; Out [4][4]int64 `json:"out"` }
type point struct { x, y int }

func makeVector() Vec {
    v := Vec{A:make([]int64,samples), B:make([]int64,samples), Out:make([]int64,samples)}
    for i:=0;i<samples;i++ {
        k:=int64(i)
        v.A[i]=3*k-7; v.B[i]=k*k-2*k+5
        v.Out[i]=v.A[i]+v.B[i]
    }
    return v
}

func makeMatrix() Mat {
    var m Mat
    for r:=0;r<4;r++ { for c:=0;c<4;c++ {
        m.A[r][c]=int64(r+c+1)
        if r==c { m.B[r][c]=2 }
    }}
    for r:=0;r<4;r++ { for c:=0;c<4;c++ { for k:=0;k<4;k++ {
        m.Out[r][c]+=m.A[r][k]*m.B[k][c]
    }}}
    return m
}

func orient(a,b,c point) int { return (b.x-a.x)*(c.y-a.y)-(b.y-a.y)*(c.x-a.x) }

func renderTriangle() []byte {
    header:=[]byte(fmt.Sprintf("P6\n%d %d\n255\n",width,height))
    out:=make([]byte,len(header)+width*height*3)
    copy(out,header)
    a,b,c:=point{36,164},point{128,24},point{224,160} // doubled vertex coordinates
    for y:=0;y<height;y++ { for x:=0;x<width;x++ {
        p:=point{2*x+1,2*y+1}
        inside:=orient(a,b,p)>=0 && orient(b,c,p)>=0 && orient(c,a,p)>=0
        off:=len(header)+3*(y*width+x)
        if inside { out[off]=216;out[off+1]=80;out[off+2]=55
        } else { out[off]=16;out[off+1]=24;out[off+2]=32 }
    }}
    return out
}

func sha(data []byte) string { h:=sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func writeJSON(path string, v any) (string,error) {
    data,err:=json.MarshalIndent(v,"","  ")
    if err!=nil {return "",err}
    data=append(data,'\n')
    if err:=os.WriteFile(path,data,0644);err!=nil{return "",err}
    return sha(data),nil
}
func produce(out string) error {
    if err:=os.MkdirAll(out,0755);err!=nil{return err}
    v,m,img:=makeVector(),makeMatrix(),renderTriangle()
    vhash,err:=writeJSON(filepath.Join(out,"vector.json"),v);if err!=nil{return err}
    mhash,err:=writeJSON(filepath.Join(out,"matrix.json"),m);if err!=nil{return err}
    if err:=os.WriteFile(filepath.Join(out,"triangle.ppm"),img,0644);err!=nil{return err}
    receipt:=Result{Schema:"cre.gpu.reference/1",Fidelity:"CPU_SOFTWARE_ORACLE_ONLY",VectorCount:samples,
        TriangleWidth:width,TriangleHeight:height,TriangleSHA256:sha(img),VectorSHA256:vhash,
        MatrixSHA256:mhash,PhysicalGPUExecuted:false,MaxwellISAExecuted:false,
        TegraDeviceExecuted:false,GPUPerformanceClaim:false}
    if _,err:=writeJSON(filepath.Join(out,"producer-receipt.json"),receipt);err!=nil{return err}
    fmt.Printf("CPU_REFERENCE_ONLY pixels=%dx%d triangle_sha256=%s\n",width,height,receipt.TriangleSHA256)
    return nil
}
func main(){ out:=flag.String("out","out","bounded artifact output directory");flag.Parse(); if err:=produce(*out);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)} }
