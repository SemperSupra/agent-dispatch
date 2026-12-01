//go:build !linux || (!amd64 && !arm64)

package sealed

import (
	"errors"
	"os"
)

var unsupported = errors.New("sealed input requires Linux amd64 or arm64 memfd support")

func newFile() (*os.File, error)     { return nil, unsupported }
func addSeals(*os.File, int) error   { return unsupported }
func getSeals(*os.File) (int, error) { return 0, unsupported }
