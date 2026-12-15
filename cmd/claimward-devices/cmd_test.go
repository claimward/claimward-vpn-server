package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-server/internal/devices"
)

const aud = "https://vpn.example.org"

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// run drives RootCmd the way main does and returns stdout, and the error.
func run(t *testing.T, now time.Time, args ...string) (string, error) {
	t.Helper()
	old := clock
	clock = func() time.Time { return now }
	defer func() { clock = old }()
	var out, errb bytes.Buffer
	root := RootCmd()
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&errb)
	err := root.Execute()
	return out.String(), err
}

type env struct {
	dir, list, key string
}

func newEnv(t *testing.T) env {
	t.Helper()
	dir := t.TempDir()
	e := env{dir: dir, list: filepath.Join(dir, "devices.jws"), key: filepath.Join(dir, "sign.key")}
	out, err := run(t, t0, "keygen", "--out", e.key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ed25519:") {
		t.Fatalf("keygen did not print the public line: %q", out)
	}
	return e
}

func (e env) base(args ...string) []string {
	return append([]string{"--list", e.list, "--signing-key", e.key, "--audience", aud}, args...)
}

// machine writes a request file for a fresh machine key and returns its path
// and fingerprint.
func machine(t *testing.T, dir, name string) (string, devices.Fingerprint) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := devices.JWKFromPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	r := &devices.Request{V: 1, Key: jwk, Prot: devices.TPM, Name: name, OS: "linux"}
	if err := devices.SignRequest(r, k); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name+".req")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	fp, err := jwk.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	return p, fp
}

func TestKeygenRefusesToOverwrite(t *testing.T) {
	e := newEnv(t)
	if _, err := run(t, t0, "keygen", "--out", e.key); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	if _, err := run(t, t0, "keygen"); err == nil {
		t.Fatal("keygen without --out")
	}
	st, err := os.Stat(e.key)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", st, err)
	}
}

func TestLifecycle(t *testing.T) {
	e := newEnv(t)
	reqA, fpA := machine(t, e.dir, "alice-laptop")
	reqB, fpB := machine(t, e.dir, "bob-desktop")

	// A missing list is an error without --new.
	if _, err := run(t, t0, e.base("approve", "--request", reqA, "--any-user")...); err == nil {
		t.Fatal("approve created a list without --new")
	}
	out, err := run(t, t0, e.base("approve", "--new", "--request", reqA, "--subject", "https://idp.example.org#alice", "--fingerprint", fpA.Short())...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, fpA.Short()) || !strings.Contains(out, fpA.Hex()) || !strings.Contains(out, "wrote version 1") {
		t.Fatalf("approve output: %s", out)
	}
	if strings.Contains(out, "DEVICE_LIST_MIN_VERSION") {
		t.Fatalf("an addition printed a floor: %s", out)
	}
	// --new refuses an existing file.
	if _, err := run(t, t0, e.base("approve", "--new", "--request", reqB, "--any-user")...); err == nil {
		t.Fatal("--new replaced a list")
	}
	// The wrong expected fingerprint refuses.
	if _, err := run(t, t0, e.base("approve", "--request", reqB, "--any-user", "--fingerprint", fpA.Short())...); err == nil {
		t.Fatal("approve accepted a mismatching --fingerprint")
	}
	// Neither or both of subject and any-user refuse.
	if _, err := run(t, t0, e.base("approve", "--request", reqB)...); err == nil {
		t.Fatal("approve without --subject or --any-user")
	}
	if _, err := run(t, t0, e.base("approve", "--request", reqB, "--any-user", "--subject", "https://idp.example.org#b")...); err == nil {
		t.Fatal("approve with both --subject and --any-user")
	}
	if _, err := run(t, t0, e.base("approve", "--request", reqB, "--subject", "no-hash")...); err == nil {
		t.Fatal("approve with a malformed subject")
	}
	if _, err := run(t, t0, e.base("approve", "--request", reqB, "--key", reqB, "--any-user")...); err == nil {
		t.Fatal("approve with --request and --key")
	}
	if _, err := run(t, t0.Add(time.Hour), e.base("approve", "--request", reqB, "--any-user", "--exp", "tomorrow")...); err == nil {
		t.Fatal("approve with a malformed --exp")
	}
	if _, err := run(t, t0.Add(time.Hour), e.base("approve", "--request", reqB, "--any-user", "--label", "bob", "--exp", "2027-01-01T00:00:00Z")...); err != nil {
		t.Fatal(err)
	}
	// Already approved: refused without --replace.
	if _, err := run(t, t0.Add(2*time.Hour), e.base("approve", "--request", reqB, "--any-user")...); err == nil {
		t.Fatal("approve replaced an entry without --replace")
	}

	out, err = run(t, t0.Add(2*time.Hour), e.base("show")...)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"version 2", "valid", "2 device(s), 0 revoked", fpA.Short(), fpB.Short(), "alice", "any user", "exp 2027-01-01T00:00:00Z"} {
		if !strings.Contains(out, want) {
			t.Fatalf("show lacks %q:\n%s", want, out)
		}
	}

	// Revoke prints the floor.
	if _, err := run(t, t0.Add(3*time.Hour), e.base("revoke", fpA.Short())...); err == nil {
		t.Fatal("revoke without --reason")
	}
	out, err = run(t, t0.Add(3*time.Hour), e.base("revoke", fpA.Short(), "--reason", "stolen")...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "DEVICE_LIST_MIN_VERSION=3") || !strings.Contains(out, "wrote version 3") {
		t.Fatalf("revoke output: %s", out)
	}
	out, err = run(t, t0.Add(4*time.Hour), e.base("show")...)
	if err != nil || !strings.Contains(out, "1 device(s), 1 revoked") || !strings.Contains(out, "stolen") {
		t.Fatalf("show after revoke: %v\n%s", err, out)
	}
	// A tombstoned key needs --reinstate.
	if _, err := run(t, t0.Add(5*time.Hour), e.base("approve", "--request", reqA, "--any-user")...); err == nil {
		t.Fatal("approve took back a revoked key without --reinstate")
	}
	if _, err := run(t, t0.Add(5*time.Hour), e.base("approve", "--request", reqA, "--any-user", "--reinstate")...); err != nil {
		t.Fatal(err)
	}

	// sign renews: same version, later iat and exp.
	before, err := os.ReadFile(e.list)
	if err != nil {
		t.Fatal(err)
	}
	out, err = run(t, t0.Add(24*time.Hour), e.base("sign", "--validity", "48h")...)
	if err != nil || !strings.Contains(out, "wrote version 4") || strings.Contains(out, "MIN_VERSION") {
		t.Fatalf("sign: %v\n%s", err, out)
	}
	after, err := os.ReadFile(e.list)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, after) {
		t.Fatal("sign did not change the file")
	}
	if st, err := os.Stat(e.list); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("list mode %v %v", st, err)
	}
	entries, err := os.ReadDir(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), ".devices-") {
			t.Fatalf("temp file left behind: %s", en.Name())
		}
	}
}

func TestExpiredListCanBeShownAndRenewedButNotEdited(t *testing.T) {
	e := newEnv(t)
	req, _ := machine(t, e.dir, "m")
	if _, err := run(t, t0, e.base("approve", "--new", "--request", req, "--any-user", "--validity", "24h")...); err != nil {
		t.Fatal(err)
	}
	late := t0.Add(10 * 24 * time.Hour)
	out, err := run(t, late, e.base("show")...)
	if err != nil || !strings.Contains(out, "EXPIRED") {
		t.Fatalf("show expired: %v\n%s", err, out)
	}
	if _, err := run(t, late, e.base("sign")...); err != nil {
		t.Fatal(err)
	}
	out, err = run(t, late, e.base("show")...)
	if err != nil || strings.Contains(out, "EXPIRED") {
		t.Fatalf("show renewed: %v\n%s", err, out)
	}
}

func TestShowWithKeysFileAndRefusals(t *testing.T) {
	e := newEnv(t)
	req, _ := machine(t, e.dir, "m")
	if _, err := run(t, t0, e.base("approve", "--new", "--request", req, "--any-user")...); err != nil {
		t.Fatal(err)
	}
	priv, err := devices.LoadPrivateKey(e.key)
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(e.dir, "keys")
	// The ownership rule (root only) is pinned in internal/devices; here the
	// test's own file stands in for the root-owned one.
	oldLoad := loadKeys
	t.Cleanup(func() { loadKeys = oldLoad })
	loadKeys = func(path string) ([]ed25519.PublicKey, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return devices.ParseKeys(data)
	}
	line := "# signing key\n" + devices.FormatPublicKey(priv.Public().(ed25519.PublicKey)) + "\n"
	if err := os.WriteFile(keys, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, t0, "show", "--list", e.list, "--keys", keys, "--audience", aud)
	if err != nil || !strings.Contains(out, "signature ok") {
		t.Fatalf("show --keys: %v\n%s", err, out)
	}
	// A keys file that does not hold the signing key refuses.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := os.WriteFile(keys, []byte(devices.FormatPublicKey(otherPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, t0, "show", "--list", e.list, "--keys", keys, "--audience", aud); err == nil {
		t.Fatal("show accepted a list the keys file does not verify")
	}
	// A list that is not a list refuses.
	if err := os.WriteFile(e.list, []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, t0, e.base("show")...); err == nil {
		t.Fatal("show accepted garbage")
	}
}

func TestMissingFlags(t *testing.T) {
	e := newEnv(t)
	for _, args := range [][]string{
		{"show"},
		{"show", "--list", e.list},
		{"sign", "--list", e.list, "--audience", aud},
		{"revoke", "--list", e.list, "--signing-key", e.key, "--audience", aud, "--reason", "x", "not-a-fingerprint"},
		{"approve", "--signing-key", e.key, "--audience", aud, "--any-user"},
		{"nonsense"},
	} {
		if _, err := run(t, t0, args...); err == nil {
			t.Fatalf("%v succeeded", args)
		}
	}
}

func TestWrongAudienceAndWrongKeyRefuse(t *testing.T) {
	e := newEnv(t)
	req, _ := machine(t, e.dir, "m")
	if _, err := run(t, t0, e.base("approve", "--new", "--request", req, "--any-user")...); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, t0, "show", "--list", e.list, "--signing-key", e.key, "--audience", "https://other.example.org"); err == nil {
		t.Fatal("show accepted another audience")
	}
	other := filepath.Join(e.dir, "other.key")
	if _, err := run(t, t0, "keygen", "--out", other); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, t0, "show", "--list", e.list, "--signing-key", other, "--audience", aud); err == nil {
		t.Fatal("show accepted a list signed by another key")
	}
}

func TestMainRunsAndExits(t *testing.T) {
	old, oldArgs := osExit, os.Args
	defer func() { osExit, os.Args = old, oldArgs }()
	code := -1
	osExit = func(c int) { code = c }
	os.Args = []string{"claimward-devices", "nonsense"}
	main()
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
}
