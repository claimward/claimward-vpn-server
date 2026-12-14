package main

import (
	"crypto/ed25519"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-server/internal/devices"
)

var errSeam = errors.New("seam failure")

// fails runs the tool and requires an error.
func fails(t *testing.T, now time.Time, args ...string) error {
	t.Helper()
	_, err := run(t, now, args...)
	if err == nil {
		t.Fatalf("%v: no error", args)
	}
	return err
}

func wantMsg(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("%s: error %v, want exactly %q", what, err, want)
	}
}

func wantSub(t *testing.T, what string, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("%s: error %v, want it to contain %q", what, err, sub)
	}
}

// seeded is an environment with one approved device (any user).
type seeded struct {
	env
	req string
	fp  devices.Fingerprint
}

func seed(t *testing.T) seeded {
	t.Helper()
	e := newEnv(t)
	req, fp := machine(t, e.dir, "alice")
	if _, err := run(t, t0, e.base("approve", "--new", "--request", req, "--any-user")...); err != nil {
		t.Fatal(err)
	}
	return seeded{e, req, fp}
}

func (s seeded) held(t *testing.T) *devices.List {
	t.Helper()
	priv, err := devices.LoadPrivateKey(s.key)
	if err != nil {
		t.Fatal(err)
	}
	data, err := devices.ReadList(s.list)
	if err != nil {
		t.Fatal(err)
	}
	l, err := devices.Verify(data, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)},
		devices.Options{Audience: aud, Now: t0, AllowExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// seam replaces *p for the test.
func seam[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestNeedFlags(t *testing.T) {
	s := seed(t)
	reqB, fpB := machine(t, s.dir, "bob")
	fpArg := fpB.Short()
	cmds := map[string][]string{
		"approve": {"approve", "--request", reqB, "--any-user"},
		"revoke":  {"revoke", fpArg, "--reason", "x"},
		"sign":    {"sign"},
		"show":    {"show"},
	}
	flags := map[string][]string{
		"--list":        {"--list", s.list},
		"--signing-key": {"--signing-key", s.key},
		"--audience":    {"--audience", aud},
	}
	for name, cmd := range cmds {
		for missing := range flags {
			if name == "show" && missing == "--signing-key" {
				continue // show needs no signing key
			}
			var args []string
			for f, v := range flags {
				if f != missing {
					args = append(args, v...)
				}
			}
			args = append(args, cmd...)
			wantMsg(t, name+" without "+missing, fails(t, t0, args...), missing+" is required")
		}
	}
}

func TestShowKeySources(t *testing.T) {
	s := seed(t)
	wantMsg(t, "no key", fails(t, t0, "--list", s.list, "--audience", aud, "show"),
		"--signing-key or --keys is required")

	missing := filepath.Join(s.dir, "absent.key")
	_, want := devices.LoadPrivateKey(missing)
	err := fails(t, t0, "--list", s.list, "--audience", aud, "--signing-key", missing, "show")
	wantMsg(t, "unreadable signing key", err, want.Error())

	absent := filepath.Join(s.dir, "absent.jws")
	err = fails(t, t0, "--list", absent, "--audience", aud, "--signing-key", s.key, "show")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing list: %v", err)
	}
}

func TestKeygenGuards(t *testing.T) {
	dir := t.TempDir()
	wantMsg(t, "no --out", fails(t, t0, "keygen"), "--out is required")
	out := filepath.Join(dir, "k")
	seam(t, &genKey, func(io.Reader) (ed25519.PublicKey, ed25519.PrivateKey, error) { return nil, nil, errSeam })
	if err := fails(t, t0, "keygen", "--out", out); !errors.Is(err, errSeam) {
		t.Fatalf("entropy failure: %v", err)
	}
	if _, err := os.Lstat(out); err == nil {
		t.Fatal("a key file was written after the failure")
	}
}

func TestReadSmall(t *testing.T) {
	dir := t.TempDir()
	if _, err := readSmall(filepath.Join(dir, "absent"), 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	_, err := readSmall(dir, 10)
	if err == nil || strings.Contains(err.Error(), "larger than") {
		t.Fatalf("directory: %v, want a read error", err)
	}
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readSmall(p, 10); err != nil || string(data) != "0123456789" {
		t.Fatalf("at the limit: %q %v", data, err)
	}
	_, err = readSmall(p, 9)
	wantSub(t, "over the limit", err, "larger than 9 bytes")
}

func TestOSUser(t *testing.T) {
	seam(t, &currentUser, func() (*user.User, error) { return nil, errSeam })
	if got := osUser(); got != "unknown" {
		t.Fatalf("error: %q", got)
	}
	seam(t, &currentUser, func() (*user.User, error) { return &user.User{}, nil })
	if got := osUser(); got != "unknown" {
		t.Fatalf("empty name: %q", got)
	}
	seam(t, &currentUser, func() (*user.User, error) { return &user.User{Username: "bob"}, nil })
	if got := osUser(); got != "bob" {
		t.Fatalf("named: %q", got)
	}
}

func TestApproveGuards(t *testing.T) {
	s := seed(t)
	reqB, _ := machine(t, s.dir, "bob")

	wantMsg(t, "subject", fails(t, t0, s.base("approve", "--request", reqB, "--subject", "no-hash")...),
		devices.CheckSubject("no-hash").Error())
	_, wantFP := devices.ParseFingerprint("zz")
	wantMsg(t, "fingerprint syntax", fails(t, t0, s.base("approve", "--request", reqB, "--any-user", "--fingerprint", "zz")...),
		wantFP.Error())
	wantSub(t, "--exp", fails(t, t0, s.base("approve", "--request", reqB, "--any-user", "--exp", "tomorrow")...), "--exp:")

	absent := filepath.Join(s.dir, "absent")
	if err := fails(t, t0, s.base("approve", "--request", absent, "--any-user")...); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing request: %v", err)
	}
	if err := fails(t, t0, s.base("approve", "--key", absent, "--any-user")...); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing key file: %v", err)
	}

	bad := filepath.Join(s.dir, "bad.req")
	if err := os.WriteFile(bad, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, wantReq := devices.ParseRequest([]byte(`{"v":1}`))
	wantMsg(t, "request", fails(t, t0, s.base("approve", "--request", bad, "--any-user")...), wantReq.Error())

	junk := filepath.Join(s.dir, "junk.jwk")
	if err := os.WriteFile(junk, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantSub(t, "key file syntax", fails(t, t0, s.base("approve", "--key", junk, "--any-user")...), "invalid character")
	empty := filepath.Join(s.dir, "empty.jwk")
	if err := os.WriteFile(empty, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := fails(t, t0, s.base("approve", "--key", empty, "--any-user")...)
	if !strings.HasPrefix(err.Error(), empty+": ") || strings.Contains(err.Error(), "invalid character") {
		t.Fatalf("key file validation: %v", err)
	}

	wantSub(t, "approved twice", fails(t, t0.Add(time.Hour), s.base("approve", "--request", s.req, "--any-user")...), "already approved")

	seam(t, &fingerprintOf, func(devices.JWK) (devices.Fingerprint, error) { return devices.Fingerprint{}, errSeam })
	if err := fails(t, t0, s.base("approve", "--request", reqB, "--any-user")...); !errors.Is(err, errSeam) {
		t.Fatalf("fingerprint failure: %v", err)
	}
}

func TestRevokeGuards(t *testing.T) {
	s := seed(t)
	_, fpB := machine(t, s.dir, "bob")

	wantMsg(t, "reason", fails(t, t0, s.base("revoke", s.fp.Short())...), "--reason is required")
	_, wantFP := devices.ParseFingerprint("zz")
	wantMsg(t, "fingerprint", fails(t, t0, s.base("revoke", "zz", "--reason", "x")...), wantFP.Error())

	absent := filepath.Join(s.dir, "absent.jws")
	err := fails(t, t0, "--list", absent, "--signing-key", s.key, "--audience", aud, "revoke", s.fp.Short(), "--reason", "x")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing list: %v", err)
	}

	ref, err := devices.ParseFingerprint(fpB.Short())
	if err != nil {
		t.Fatal(err)
	}
	_, wantRes := s.held(t).Resolve(ref)
	if wantRes == nil {
		t.Fatal("an unknown fingerprint resolved")
	}
	wantMsg(t, "unknown fingerprint", fails(t, t0, s.base("revoke", fpB.Short(), "--reason", "x")...), wantRes.Error())

	wantSub(t, "validity", fails(t, t0.Add(time.Hour), s.base("revoke", s.fp.Short(), "--reason", "x", "--validity", "0s")...), "validity must be")

	if _, err := run(t, t0.Add(time.Hour), s.base("revoke", s.fp.Short(), "--reason", "x")...); err != nil {
		t.Fatal(err)
	}
	wantSub(t, "revoked twice", fails(t, t0.Add(2*time.Hour), s.base("revoke", s.fp.Short(), "--reason", "x")...), "already revoked")
}

func TestSignAndShowGuards(t *testing.T) {
	s := seed(t)
	wantSub(t, "validity", fails(t, t0.Add(time.Hour), s.base("sign", "--validity", "0s")...), "validity must be")

	absent := filepath.Join(s.dir, "absent.jws")
	for _, c := range []string{"sign", "show"} {
		err := fails(t, t0, "--list", absent, "--signing-key", s.key, "--audience", aud, c)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s, missing list: %v", c, err)
		}
	}
	seam(t, &fingerprintOf, func(devices.JWK) (devices.Fingerprint, error) { return devices.Fingerprint{}, errSeam })
	if err := fails(t, t0, s.base("show")...); !errors.Is(err, errSeam) {
		t.Fatalf("show, fingerprint failure: %v", err)
	}
}

// TestSaveFailures drives every failure of save through the seams, from each
// command that saves, and checks the list file is left as it was.
func TestSaveFailures(t *testing.T) {
	s := seed(t)
	reqB, fpB := machine(t, s.dir, "bob")
	before, err := os.ReadFile(s.list)
	if err != nil {
		t.Fatal(err)
	}
	unchanged := func(what string) {
		t.Helper()
		after, err := os.ReadFile(s.list)
		if err != nil || string(after) != string(before) {
			t.Fatalf("%s: the list changed (%v)", what, err)
		}
		left, _ := filepath.Glob(filepath.Join(s.dir, ".devices-*"))
		if len(left) != 0 {
			t.Fatalf("%s: temp files left: %v", what, left)
		}
	}
	saves := map[string][]string{
		"approve": s.base("approve", "--request", reqB, "--any-user"),
		"revoke":  s.base("revoke", s.fp.Short(), "--reason", "x"),
		"sign":    s.base("sign"),
	}
	_ = fpB
	now := t0.Add(time.Hour)

	orig := signList
	for name, args := range saves {
		seam(t, &signList, func(devices.Payload, ed25519.PrivateKey) ([]byte, error) { return nil, errSeam })
		if err := fails(t, now, args...); !errors.Is(err, errSeam) {
			t.Fatalf("%s: signing failure: %v", name, err)
		}
		unchanged(name + " sign")
		signList = orig
	}

	// The signing key is read again to sign: a failure there is passed through.
	seam(t, &loadSigner, func(string) (ed25519.PrivateKey, error) { return nil, errSeam })
	if err := fails(t, now, s.base("sign")...); !errors.Is(err, errSeam) {
		t.Fatalf("signing key: %v", err)
	}
	unchanged("signing key")
	loadSigner = devices.LoadPrivateKey

	// The signed list is read back; a list that does not verify is refused.
	seam(t, &verifyList, func([]byte, []ed25519.PublicKey, devices.Options) (*devices.List, error) { return nil, errSeam })
	err = fails(t, now, s.base("sign")...)
	wantSub(t, "verify", err, "the new list does not verify")
	if !errors.Is(err, errSeam) {
		t.Fatalf("verify failure not wrapped: %v", err)
	}
	unchanged("verify")
	verifyList = devices.Verify

	// A list that is not newer than the held one is refused.
	held := s.held(t)
	seam(t, &signList, func(_ devices.Payload, k ed25519.PrivateKey) ([]byte, error) {
		p := held.Payload
		p.Iat--
		return orig(p, k)
	})
	wantSub(t, "not newer", fails(t, now, s.base("sign")...), "not newer than the held one")
	unchanged("newer")
	signList = orig

	// Disk failures.
	seam(t, &createTemp, func(string, string) (tempFile, error) { return nil, errSeam })
	if err := fails(t, now, s.base("sign")...); !errors.Is(err, errSeam) {
		t.Fatalf("create: %v", err)
	}
	unchanged("create")

	for _, step := range []string{"write", "chmod", "sync", "close"} {
		step := step
		createTemp = func(dir, pattern string) (tempFile, error) {
			f, err := os.CreateTemp(dir, pattern)
			return &failingTemp{File: f, step: step}, err
		}
		if err := fails(t, now, s.base("sign")...); !errors.Is(err, errSeam) {
			t.Fatalf("%s: %v", step, err)
		}
		unchanged(step)
	}

	createTemp = func(dir, pattern string) (tempFile, error) { return os.CreateTemp(dir, pattern) }
	seam(t, &rename, func(string, string) error { return errSeam })
	if err := fails(t, now, s.base("sign")...); !errors.Is(err, errSeam) {
		t.Fatalf("rename: %v", err)
	}
	unchanged("rename")
	rename = os.Rename

	// The renewed list must keep the entries: a signer that drops one is caught.
	// A renewal that is not a valid list is refused before anything is written.
	seam(t, &renewList, func(h *devices.List, n time.Time, v time.Duration) (devices.Payload, error) {
		p, err := devices.Renew(h, n, v)
		p.Version = devices.MaxVersion + 1
		return p, err
	})
	wantSub(t, "invalid", fails(t, now, s.base("sign")...), "version must be")
	unchanged("invalid")

	// It is refused before anything is written.
	seam(t, &renewList, func(h *devices.List, n time.Time, v time.Duration) (devices.Payload, error) {
		p, err := devices.Renew(h, n, v)
		p.Devices = nil
		return p, err
	})
	wantSub(t, "entries", fails(t, now, s.base("sign")...), "differs from the held one")
	unchanged("entries")
}

// failingTemp fails one step of the temp file's life.
type failingTemp struct {
	*os.File
	step string
}

func (f *failingTemp) Write(p []byte) (int, error) {
	if f.step == "write" {
		return 0, errSeam
	}
	return f.File.Write(p)
}

func (f *failingTemp) Chmod(m os.FileMode) error {
	if f.step == "chmod" {
		return errSeam
	}
	return f.File.Chmod(m)
}

func (f *failingTemp) Sync() error {
	if f.step == "sync" {
		return errSeam
	}
	return f.File.Sync()
}

func (f *failingTemp) Close() error {
	err := f.File.Close()
	if f.step == "close" {
		return errSeam
	}
	return err
}
