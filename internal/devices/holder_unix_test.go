//go:build unix

package devices

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The real readers, on real files: the keys file must be root's (or the test's
// stand-in for root) and the list is read through O_NOFOLLOW.
func TestHolderOnRealFiles(t *testing.T) {
	dir := t.TempDir()
	pub, priv := admin(t)
	keys := filepath.Join(dir, "keys")
	list := filepath.Join(dir, "list")
	if err := os.WriteFile(keys, []byte(FormatPublicKey(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer func(old uint32) { rootUID = old }(rootUID)
	rootUID = uint32(os.Getuid())

	now := t0.Add(time.Hour)
	h, err := NewHolder(HolderConfig{ListPath: list, KeysPath: keys, Audience: aud, Refresh: time.Minute, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if acc, _ := h.Reload(); acc {
		t.Error("accepted with no list file")
	}
	write := func(v uint64) {
		t.Helper()
		b, err := Sign(payload(v, t0, 30), priv)
		if err != nil {
			t.Fatal(err)
		}
		tmp := list + ".new"
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, list); err != nil { // the deployment's atomic copy (6.6.1)
			t.Fatal(err)
		}
	}
	write(1)
	if acc, _ := h.Reload(); !acc {
		t.Fatal("version 1 not accepted")
	}
	write(2)
	if acc, _ := h.Reload(); !acc {
		t.Fatal("version 2, renamed over the list file, not accepted")
	}
	if l, _ := h.Snapshot(); l == nil || l.Version != 2 {
		t.Errorf("held list is not version 2")
	}
}
