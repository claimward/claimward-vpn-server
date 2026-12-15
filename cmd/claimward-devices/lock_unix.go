//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockList takes an exclusive advisory lock (flock) on a lock file next to the
// list, for the whole read-modify-rename of an edit, so that two concurrent
// edits can never both start from the same version and write the same one.
// It does not wait: a second editor is refused at once.
func lockList(list string) (release func(), err error) {
	path := filepath.Join(filepath.Dir(list), ".devices.lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s is locked: another claimward-devices is editing the list (%v)", path, err)
	}
	return func() { f.Close() }, nil // closing the descriptor drops the lock
}
