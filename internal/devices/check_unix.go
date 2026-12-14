//go:build unix

package devices

import (
	"fmt"
	"os"
	"syscall"
)

// openNoFollow opens path read-only; a symbolic link as the last element is
// refused (ELOOP). O_NONBLOCK keeps a FIFO from blocking the open: it is
// refused by checkFile as not regular.
func openNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// getuid is the process's uid; a variable so a test can play another owner.
var getuid = os.Getuid

// rootUID is the only owner the keys file may have (6.3: owned by root, not
// writable by the server's user); a variable so a test can play root.
var rootUID uint32

// judge decides on a file's mode and owner. A private file (a signing key) must
// be the process's own with no group or other access. A public file (the keys
// file, the root of trust) must be owned by root and not writable by group or
// other, so the server's user cannot add a key. It returns the reason for a
// refusal.
func judge(mode, uid uint32, private bool) string {
	perm := mode & 0o777
	if private {
		if perm&0o077 != 0 {
			return fmt.Sprintf("has mode %04o: accessible by group or other", perm)
		}
		if int(uid) != getuid() {
			return fmt.Sprintf("is owned by uid %d, not by this process (uid %d)", uid, getuid())
		}
		return ""
	}
	if perm&0o022 != 0 {
		return fmt.Sprintf("has mode %04o: writable by group or other", perm)
	}
	if uid != rootUID {
		return fmt.Sprintf("is owned by uid %d, not by root: the server's user must not be able to write it", uid)
	}
	return ""
}

// checkFile judges the open descriptor: a regular file accepted by judge.
func checkFile(f *os.File, private bool) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fmt.Errorf("is not a regular file, refused")
	}
	if why := judge(uint32(st.Mode), st.Uid, private); why != "" {
		return fmt.Errorf("%s, refused", why)
	}
	return nil
}
