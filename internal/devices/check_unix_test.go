//go:build unix

package devices

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenNoFollowRefusals(t *testing.T) {
	dir := t.TempDir()
	if f, err := openNoFollow(filepath.Join(dir, "missing")); err == nil || f != nil {
		t.Fatalf("missing file: f=%v err=%v, want an error and no file", f, err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if f, err := openNoFollow(link); err == nil || f != nil {
		t.Fatalf("symlink: f=%v err=%v, want an error and no file", f, err)
	}
	f, err := openNoFollow(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := checkFile(f, true); err != nil {
		t.Fatalf("own 0600 file: %v", err)
	}
}

func TestCheckFileRefusals(t *testing.T) {
	dir := t.TempDir()
	d, err := openNoFollow(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := checkFile(d, false); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("directory: %v, want 'not a regular file'", err)
	}
	closed, err := os.Open(filepath.Join(dir))
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	// The refusal must come from Fstat itself (bad descriptor), not from the
	// zeroed stat it would leave behind.
	if err := checkFile(closed, false); err == nil || strings.Contains(err.Error(), "regular file") {
		t.Fatalf("closed descriptor: %v, want the Fstat error", err)
	}
}
