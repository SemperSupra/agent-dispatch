// SPDX-License-Identifier: Apache-2.0
// Independent offline Linux ARM diagnostic fixture. No device or network access.
package main

import (
    "bytes"
    "encoding/binary"
    "fmt"
    "io"
    "os"
    "strconv"
)

const frameSize = 256
const commandSize = 137
const totalSize = 4 + commandSize
const version = "RDTE-EXPERIMENTAL-0.1"

func request(seq uint16) []byte {
    b := make([]byte, frameSize)
    binary.LittleEndian.PutUint16(b[0:2], totalSize)
    binary.LittleEndian.PutUint16(b[2:4], 1)
    binary.LittleEndian.PutUint16(b[4:6], 0x97)
    binary.LittleEndian.PutUint16(b[6:8], commandSize)
    binary.LittleEndian.PutUint16(b[8:10], seq)
    return b
}

func verify(b []byte, seq uint16) bool {
    if len(b) != frameSize { return false }
    if binary.LittleEndian.Uint16(b[0:2]) != totalSize ||
        binary.LittleEndian.Uint16(b[2:4]) != 1 ||
        binary.LittleEndian.Uint16(b[4:6]) != 0x8097 ||
        binary.LittleEndian.Uint16(b[6:8]) != commandSize ||
        binary.LittleEndian.Uint16(b[8:10]) != seq ||
        binary.LittleEndian.Uint16(b[10:12]) != 0 ||
        b[12] != 0 { return false }
    expected := make([]byte, 128)
    copy(expected, version)
    return bytes.Equal(b[13:141], expected) &&
        bytes.Equal(b[141:], make([]byte, frameSize-totalSize))
}

func main() {
    if len(os.Args) != 3 { os.Exit(2) }
    seq, err := strconv.ParseUint(os.Args[2], 10, 16)
    if err != nil { os.Exit(2) }
    switch os.Args[1] {
    case "request":
        b := request(uint16(seq))
        n, err := os.Stdout.Write(b)
        if err != nil || n != len(b) { os.Exit(2) }
    case "verify":
        b, err := io.ReadAll(io.LimitReader(os.Stdin, frameSize+1))
        if err != nil || !verify(b, uint16(seq)) { os.Exit(2) }
        fmt.Println("OK")
    default:
        os.Exit(2)
    }
}
