// SPDX-License-Identifier: MIT
package main
import (
 "strings"
 "testing"
)
func TestParserSeparatesIoctlFromFlags(t *testing.T){
 raw:=[]byte("#define NVGPU_GPU_IOCTL_MAGIC 'G'\n#define NVGPU_GPU_IOCTL_GET_CHARACTERISTICS \\\n  _IOWR(NVGPU_GPU_IOCTL_MAGIC, 5, struct nvgpu_gpu_get_characteristics)\n#define NVGPU_IOCTL_CHANNEL_ALLOC_GPFIFO \\\n  _IOWR(NVGPU_IOCTL_CHANNEL_MAGIC, 0x07, struct args)\n#define NVGPU_GPU_FLAGS_HAS_SYNCPOINTS (1UL << 0)\n")
 d,err:=scanDefinitions(raw);if err!=nil{t.Fatal(err)}
 if len(d)!=2{t.Fatalf("expected 2 true ioctl expressions, got %d: %+v",len(d),d)}
 if d[0].Name!="NVGPU_GPU_IOCTL_GET_CHARACTERISTICS"||d[1].Family!="CHANNEL"{t.Fatalf("incorrect classes %+v",d)}
}
func TestUnknownAndChangedSourceRefused(t *testing.T){
 d,err:=scanDefinitions([]byte("#define NVGPU_GPU_IOCTL_UNKNOWN _IO(NVGPU_GPU_IOCTL_MAGIC, 255)\n"))
 if err!=nil||len(d)!=1{t.Fatalf("unexpected parser failure: %v",err)}
 if d[0].SourceStatus!="DECLARED_NOT_IMPLEMENTED"{t.Fatal("unobserved ioctl made executable")}
 if _,err:=verify([]byte(strings.Repeat("x",100)));err==nil{t.Fatal("unverified source admitted")}
}
func TestGitBlobAlgorithm(t *testing.T){
 if got:=blobSHA1([]byte("hello\n"));got!="ce013625030ba8dba906f756967f9e9ca394464a"{t.Fatalf("wrong blob hash %s",got)}
}
