//go:build openbsd

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Design 6.5 asks whether a file replaced by rename(2) stays visible through a
// FILE-level unveil, which is how the device list is deployed (6.6.1: write a
// new file, rename it over the old). This runs the question on the real kernel:
// a child unveils the file, reads it, is told the file was replaced, and reads
// it again. If it sees the old content or an error, the server must unveil the
// containing directory instead.
const unveilHelperEnv = "CW_UNVEIL_RENAME_HELPER"

func TestMain(m *testing.M) {
	if path := os.Getenv(unveilHelperEnv); path != "" {
		os.Exit(unveilHelper(path))
	}
	os.Exit(m.Run())
}

func unveilHelper(path string) int {
	if err := unix.Unveil(path, "r"); err != nil {
		fmt.Println("unveil:", err)
		return 2
	}
	if err := unix.UnveilBlock(); err != nil {
		fmt.Println("unveilblock:", err)
		return 2
	}
	read := func() string {
		b, err := os.ReadFile(path)
		if err != nil {
			return "ERR " + err.Error()
		}
		return strings.TrimSpace(string(b))
	}
	// The witness that the unveil is in force, at file granularity: a sibling in
	// the same directory, which nobody unveiled, must stay out of reach.
	sibling := func() string {
		if f, err := os.Open(filepath.Join(filepath.Dir(path), "other")); err == nil {
			f.Close()
			return "readable"
		}
		return "refused"
	}
	fmt.Println("before", read(), "sibling", sibling())
	in := bufio.NewReader(os.Stdin)
	if _, err := in.ReadString('\n'); err != nil {
		return 3
	}
	fmt.Println("after", read(), "sibling", sibling())
	return 0
}

func TestUnveiledFileSurvivesRename(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "list")
	if err := os.WriteFile(list, []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other"), []byte("sibling\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), unveilHelperEnv+"="+list)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out := bufio.NewReader(stdout)
	line, err := out.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "before one sibling refused" {
		t.Fatalf("first read: %q %v, want %q", line, err, "before one sibling refused")
	}
	next := list + ".new"
	if err := os.WriteFile(next, []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, list); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(stdin)
	line, err = out.ReadString('\n')
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("helper: %v", err)
	}
	if got := strings.TrimSpace(line); got != "after two sibling refused" {
		t.Errorf("through a file-level unveil, after rename(2): %q, want %q; unveil the directory instead (design 6.5)", got, "after two sibling refused")
	}
}
