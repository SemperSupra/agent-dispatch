package main
import("bytes";"testing")
func TestVectorExpected(t *testing.T){
    v:=makeVector();if len(v.Out)!=samples{t.Fatal("wrong vector length")}
    for i,x:=range v.Out { k:=int64(i);want:=k*k+k-2;if x!=want{t.Fatalf("vector[%d] got %d expected %d",i,x,want)} }
    v.Out[2]++;if v.Out[2]==int64(2*2+2-2){t.Fatal("tamper not detected")}
}
func TestMatrixDiagonalOracle(t *testing.T){
    m:=makeMatrix();for r:=0;r<4;r++{for c:=0;c<4;c++{if m.Out[r][c]!=int64(2*(r+c+1)){t.Fatalf("matrix[%d,%d]=%d",r,c,m.Out[r][c])}}}
    m.Out[0][0]++;if m.Out[0][0]==2{t.Fatal("tamper not detected")}
}
func TestPixelTriangle(t *testing.T){
    img:=renderTriangle();prefix:=[]byte("P6\n128 96\n255\n");if !bytes.HasPrefix(img,prefix){t.Fatal("invalid PPM header")}
    pixel:=func(x,y int)[]byte{off:=len(prefix)+3*(y*width+x);return img[off:off+3]}
    if !bytes.Equal(pixel(0,0),[]byte{16,24,32}){t.Fatal("outside color wrong")}
    if !bytes.Equal(pixel(64,40),[]byte{216,80,55}){t.Fatal("inside color wrong")}
    if len(img)!=len(prefix)+width*height*3{t.Fatal("image size wrong")}
}
func TestReferenceDeterminism(t *testing.T){if !bytes.Equal(renderTriangle(),renderTriangle()){t.Fatal("nondeterministic output")}}
