//go:build unix

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A second editor is refused while one holds the lock, whichever command it
// runs, and the list is left as it was.
func TestEditsAreSerialised(t *testing.T) {
	s := seed(t)
	reqB, _ := machine(t, s.dir, "bob")
	before, err := os.ReadFile(s.list)
	if err != nil {
		t.Fatal(err)
	}
	release, err := lockList(s.list)
	if err != nil {
		t.Fatal(err)
	}
	cmds := map[string][]string{
		"approve": s.base("approve", "--request", reqB, "--any-user"),
		"revoke":  s.base("revoke", s.fp.Short(), "--reason", "x"),
		"sign":    s.base("sign"),
	}
	for name, args := range cmds {
		wantSub(t, name, fails(t, t0, args...), "another claimward-devices is editing the list")
	}
	after, err := os.ReadFile(s.list)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("a refused edit changed the list")
	}

	// Once released the same edits go through (the lock does not stick).
	release()
	for name, args := range cmds {
		if _, err := run(t, t0, args...); err != nil {
			t.Fatalf("%s after release: %v", name, err)
		}
	}
}

func TestLockRefusesASymlinkedLockFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, ".devices.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := lockList(filepath.Join(dir, "devices.jws")); err == nil {
		t.Fatal("a symbolic link was followed as the lock file")
	}
}

func TestLockNeedsTheDirectory(t *testing.T) {
	_, err := lockList(filepath.Join(t.TempDir(), "missing", "devices.jws"))
	if err == nil || !errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "is locked") {
		t.Fatalf("locked in a directory that does not exist: %v", err)
	}
}

// approve shows what it is about to sign before it signs.
func TestApprovePrintsWhatItApproves(t *testing.T) {
	e := newEnv(t)
	req, _ := machine(t, e.dir, "alice")
	out, err := run(t, t0, e.base("approve", "--new", "--request", req, "--subject", "https://i.example#bob", "--label", "desk")...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `approving "desk"`) || !strings.Contains(out, "https://i.example#bob") {
		t.Fatalf("approve did not print the label and subjects:\n%s", out)
	}
	req2, _ := machine(t, e.dir, "carol")
	out, err = run(t, t0, e.base("approve", "--request", req2, "--any-user")...)
	if err != nil || !strings.Contains(out, "for any user") {
		t.Fatalf("any-user: %v\n%s", err, out)
	}
}
