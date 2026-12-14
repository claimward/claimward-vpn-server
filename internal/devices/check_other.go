//go:build !unix

package devices

import (
	"errors"
	"os"
)

var errUnsupported = errors.New("device list files need a Unix system (no O_NOFOLLOW/owner check here)")

func openNoFollow(path string) (*os.File, error) {
	return nil, &os.PathError{Op: "open", Path: path, Err: errUnsupported}
}

func checkFile(*os.File, bool) error { return errUnsupported }
