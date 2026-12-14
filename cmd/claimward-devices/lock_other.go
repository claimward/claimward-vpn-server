//go:build !unix

package main

import "errors"

// lockList: device list files need a Unix system (see internal/devices).
func lockList(string) (func(), error) {
	return nil, errors.New("editing a device list needs a Unix system (no flock here)")
}
