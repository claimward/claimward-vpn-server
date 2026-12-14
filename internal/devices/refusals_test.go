package devices

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Each refusal below is asserted by the message of the guard that must fire, so
// that removing the guard (which would let another check refuse later, with
// another message) is noticed.

func wantErr(t *testing.T, name string, err error, sub string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want an error containing %q", name, sub)
		return
	}
	if !strings.Contains(err.Error(), sub) {
		t.Errorf("%s: error %q does not contain %q", name, err, sub)
	}
}

func notErr(t *testing.T, name string, err error, sub string) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), sub) {
		t.Errorf("%s: unexpected error %q", name, err)
	}
}

func goodPayload(t *testing.T) Payload {
	t.Helper()
	_, j := machine(t)
	return Payload{Iss: Issuer, Aud: aud, Iat: 1000, Exp: 2000, Version: 1,
		Devices: []Device{{Key: j, Label: "l", Protection: TPM, Subjects: []string{"i#s"}, ApprovedAt: 1, ApprovedBy: "r"}},
		Revoked: []Tombstone{}}
}

func TestNewListGuards(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Payload)
		want string // "" means accepted
	}{
		{"aud empty", func(p *Payload) { p.Aud = "" }, "aud"},
		{"aud 254", func(p *Payload) { p.Aud = strings.Repeat("a", 254) }, "aud"},
		{"aud 253", func(p *Payload) { p.Aud = strings.Repeat("a", 253) }, ""},
		{"aud control", func(p *Payload) { p.Aud = "a\nb" }, "aud"},
		{"iat zero", func(p *Payload) { p.Iat = 0 }, "exp must be greater"},
		{"exp equals iat", func(p *Payload) { p.Exp = p.Iat }, "exp must be greater"},
		{"exp before iat", func(p *Payload) { p.Exp = p.Iat - 1 }, "exp must be greater"},
		{"validity max", func(p *Payload) { p.Exp = p.Iat + MaxValidityDay*86400 }, ""},
		{"validity over", func(p *Payload) { p.Exp = p.Iat + MaxValidityDay*86400 + 1 }, "validity exceeds"},
		{"version zero", func(p *Payload) { p.Version = 0 }, ""},
		{"version max", func(p *Payload) { p.Version = MaxVersion }, ""},
		{"version over", func(p *Payload) { p.Version = MaxVersion + 1 }, "version must be"},
		{"reason 256", func(p *Payload) {
			p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("0", 64), Reason: strings.Repeat("r", MaxReason)}}
		}, ""},
		{"reason 257", func(p *Payload) {
			p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("0", 64), Reason: strings.Repeat("r", MaxReason+1)}}
		}, "reason"},
		{"reason control", func(p *Payload) {
			p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("0", 64), Reason: "a\tb"}}
		}, "reason"},
		{"revoked_at negative", func(p *Payload) {
			p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("0", 64), Reason: "x", RevokedAt: -1}}
		}, "negative revoked_at"},
		{"tombstone not hex", func(p *Payload) {
			p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("G", 64), Reason: "x"}}
		}, "lower-case hex"},
		{"tombstone upper case", func(p *Payload) {
			p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("A", 64), Reason: "x"}}
		}, "lower-case hex"},
		{"tombstone short form", func(p *Payload) {
			p.Revoked = []Tombstone{{Fingerprint: "CW-AAAAA-AAAAA-AAAAA-AAAAA", Reason: "x"}}
		}, "lower-case hex"},
		{"label 128", func(p *Payload) { p.Devices[0].Label = strings.Repeat("l", MaxLabel) }, ""},
		{"label 129", func(p *Payload) { p.Devices[0].Label = strings.Repeat("l", MaxLabel+1) }, "label"},
		{"label control", func(p *Payload) { p.Devices[0].Label = "a\x7fb" }, "label"},
		{"approved_by 128", func(p *Payload) { p.Devices[0].ApprovedBy = strings.Repeat("l", MaxApprovedBy) }, ""},
		{"approved_by 129", func(p *Payload) { p.Devices[0].ApprovedBy = strings.Repeat("l", MaxApprovedBy+1) }, "approved_by"},
		{"approved_by control", func(p *Payload) { p.Devices[0].ApprovedBy = "a\x01" }, "approved_by"},
		{"protection", func(p *Payload) { p.Devices[0].Protection = "hsm" }, "protection"},
		{"approved_at negative", func(p *Payload) { p.Devices[0].ApprovedAt = -1 }, "negative time"},
		{"device exp negative", func(p *Payload) { p.Devices[0].Exp = -1 }, "negative time"},
		{"subjects 100", func(p *Payload) { p.Devices[0].Subjects = subjects(MaxSubjects) }, ""},
		{"subjects 101", func(p *Payload) { p.Devices[0].Subjects = subjects(MaxSubjects + 1) }, "more than"},
		{"subject duplicate", func(p *Payload) { p.Devices[0].Subjects = []string{"i#s", "i#s"} }, "duplicate subject"},
		{"subject 512", func(p *Payload) { p.Devices[0].Subjects = []string{"i#" + strings.Repeat("s", MaxSubjectLen-2)} }, ""},
		{"subject 513", func(p *Payload) { p.Devices[0].Subjects = []string{"i#" + strings.Repeat("s", MaxSubjectLen-1)} }, "too long"},
		{"subject control", func(p *Payload) { p.Devices[0].Subjects = []string{"i#a\nb"} }, "too long or not clean"},
		{"subject invalid utf-8", func(p *Payload) { p.Devices[0].Subjects = []string{"i#\xff"} }, "too long or not clean"},
		{"subject C1", func(p *Payload) { p.Devices[0].Subjects = []string{"i#\u0085"} }, "too long or not clean"},
		{"subject no issuer", func(p *Payload) { p.Devices[0].Subjects = []string{"#s"} }, "issuer#sub"},
		{"subject no sub", func(p *Payload) { p.Devices[0].Subjects = []string{"i#"} }, "issuer#sub"},
		{"key invalid", func(p *Payload) { p.Devices[0].Key.X = "AA" }, "device 0"},
	}
	for _, c := range cases {
		p := goodPayload(t)
		c.mod(&p)
		_, err := NewList(p)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: refused: %v", c.name, err)
			}
			continue
		}
		if !errors.Is(err, ErrInvalid) && !strings.Contains(c.name, "subject") {
			t.Errorf("%s: %v is not ErrInvalid", c.name, err)
		}
		wantErr(t, c.name, err, c.want)
	}
}

func subjects(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "i#" + strings.Repeat("s", i%7) + string(rune('A'+i%26)) + strings.Repeat("x", i/26)
	}
	return out
}

func TestAllowsSubject(t *testing.T) {
	d := &Device{}
	if !d.AllowsSubject("anything#x") {
		t.Error("an entry binding no subject must allow every identity")
	}
	d.Subjects = []string{"i#a"}
	if !d.AllowsSubject("i#a") || d.AllowsSubject("i#b") {
		t.Error("a bound entry must allow its subject and no other")
	}
}

func TestResolveFullIsReturnedAsGiven(t *testing.T) {
	l, err := NewList(goodPayload(t))
	if err != nil {
		t.Fatal(err)
	}
	var unlisted Fingerprint
	unlisted[0] = 9
	got, err := l.Resolve(FingerprintRef{Full: unlisted, IsFull: true})
	if err != nil || got != unlisted {
		t.Fatalf("full form: %v %v", got, err)
	}
	if _, err := l.Resolve(FingerprintRef{Short: unlisted.Short()}); err == nil {
		t.Error("a short form matching nothing was resolved")
	}
}

func TestSameEntriesDetectsEveryDifference(t *testing.T) {
	base := goodPayload(t)
	mk := func(mod func(*Payload)) *List {
		p := clone(&List{Payload: base})
		mod(&p)
		l, err := NewList(p)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	a := mk(func(*Payload) {})
	if !SameEntries(a, mk(func(*Payload) {})) {
		t.Fatal("identical lists differ")
	}
	_, other := machine(t)
	diffs := map[string]func(*Payload){
		"other key":   func(p *Payload) { p.Devices[0].Key = other },
		"label":       func(p *Payload) { p.Devices[0].Label = "z" },
		"protection":  func(p *Payload) { p.Devices[0].Protection = Software },
		"approved_at": func(p *Payload) { p.Devices[0].ApprovedAt = 5 },
		"approved_by": func(p *Payload) { p.Devices[0].ApprovedBy = "z" },
		"exp":         func(p *Payload) { p.Devices[0].Exp = 5 },
		"subject":     func(p *Payload) { p.Devices[0].Subjects = []string{"i#z"} },
		"subjects n":  func(p *Payload) { p.Devices[0].Subjects = []string{"i#s", "i#t"} },
		"device gone": func(p *Payload) { p.Devices = nil },
		"tombstone":   func(p *Payload) { p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("1", 64), Reason: "x"}} },
	}
	for name, mod := range diffs {
		b := mk(mod)
		if SameEntries(a, b) || SameEntries(b, a) {
			t.Errorf("%s: lists reported as the same", name)
		}
	}
	t1 := mk(func(p *Payload) { p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("1", 64), Reason: "x"}} })
	t2 := mk(func(p *Payload) { p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("1", 64), Reason: "y"}} })
	t3 := mk(func(p *Payload) { p.Revoked = []Tombstone{{Fingerprint: strings.Repeat("2", 64), Reason: "x"}} })
	if SameEntries(t1, t2) || SameEntries(t1, t3) {
		t.Error("tombstones that differ were reported as the same")
	}
}

func TestStrictJSONGuards(t *testing.T) {
	nest := func(n int) []byte {
		return []byte(strings.Repeat(`{"key":`, n) + "1" + strings.Repeat("}", n))
	}
	if err := strictJSON(nest(maxJSONDepth), payloadNames); err != nil {
		t.Errorf("depth %d refused: %v", maxJSONDepth, err)
	}
	wantErr(t, "too deep", strictJSON(nest(maxJSONDepth+1), payloadNames), "too deeply")
	wantErr(t, "empty", strictJSON(nil, payloadNames), "EOF")
	wantErr(t, "unterminated", strictJSON([]byte("{"), payloadNames), "unexpected end")
	wantErr(t, "trailing", strictJSON([]byte(`{} {}`), payloadNames), "trailing")
	wantErr(t, "unknown", strictJSON([]byte(`{"zzz":1}`), payloadNames), "unknown member")
	wantErr(t, "duplicate", strictJSON([]byte(`{"iss":1,"iss":2}`), payloadNames), "duplicate member")

	// A syntax error must be reported as itself, not as the unknown member or
	// the element count a decoder left in an error state would produce.
	for name, in := range map[string]string{
		"key token":       `{"iss":1 "aud":2}`,
		"array child":     `[1 2]`,
		"array in object": `{"devices":[1 2]}`,
		"closing":         `{"iss":1,}`,
	} {
		err := strictJSON([]byte(in), payloadNames)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, bad := range []string{"unknown member", "more than", "duplicate"} {
			notErr(t, name, err, bad)
		}
	}
}

func TestVerifySegmentRefusals(t *testing.T) {
	pub, priv := admin(t)
	keys := []ed25519.PublicKey{pub}
	opts := Options{Audience: aud, Now: time.Unix(1500, 0)}
	good, err := Sign(goodPayload(t), priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(good, keys, opts); err != nil {
		t.Fatalf("good list refused: %v", err)
	}
	parts := strings.Split(strings.TrimSuffix(string(good), "\n"), ".")
	join := func(a, b, c string) []byte { return []byte(a + "." + b + "." + c) }

	_, err = Verify(good, keys, Options{Now: opts.Now})
	wantErr(t, "no audience", err, "Audience is required")
	_, err = Verify(join("!", parts[1], parts[2]), keys, opts)
	wantErr(t, "header segment", err, "header segment")
	_, err = Verify(join(parts[0], "!", parts[2]), keys, opts)
	wantErr(t, "payload segment", err, "payload segment")
	_, err = Verify(join(parts[0], parts[1], "!"), keys, opts)
	wantErr(t, "signature chars", err, "signature segment")
	_, err = Verify(join(parts[0], parts[1], b64.EncodeToString(make([]byte, 63))), keys, opts)
	wantErr(t, "signature length", err, "signature segment")
	_, err = Verify(join(parts[0], parts[1], b64.EncodeToString(make([]byte, 65))), keys, opts)
	wantErr(t, "signature length 65", err, "signature segment")

	pay := `{"iss":"claimward-devices"}`
	_, err = Verify(signRaw(priv, `{"alg":"EdDSA","typ":"`+Typ+`","bogus":1}`, pay), keys, opts)
	wantErr(t, "header member", err, "unknown member")
	_, err = Verify(signRaw(priv, `{"alg":"EdDSA","typ":"`+Typ+`"} x`, pay), keys, opts)
	wantErr(t, "header trailing", err, "trailing")
	_, err = Verify(signRaw(priv, `{"alg":"EdDSA","typ":"`+Typ+`","alg":"EdDSA"}`, pay), keys, opts)
	wantErr(t, "header duplicate", err, "duplicate member")

	// Size: one byte over is refused by its own guard; the limit itself is not.
	_, err = Verify(make([]byte, MaxFileSize+1), keys, opts)
	wantErr(t, "file over", err, "file over")
	_, err = Verify(make([]byte, MaxFileSize), keys, opts)
	notErr(t, "file at the limit", err, "file over")
}

func TestParsePayloadSizeBound(t *testing.T) {
	_, err := ParsePayload(make([]byte, MaxFileSize+1))
	wantErr(t, "over", err, "payload over")
	_, err = ParsePayload(make([]byte, MaxFileSize))
	notErr(t, "at the limit", err, "payload over")
}

func TestSignGuards(t *testing.T) {
	_, priv := admin(t)
	_, err := Sign(goodPayload(t), priv[:31])
	wantErr(t, "short key", err, "not an Ed25519")
	p := goodPayload(t)
	p.Version = MaxVersion + 1
	_, err = Sign(p, priv)
	wantErr(t, "invalid payload", err, "version must be")

	// 30 devices of 100 subjects of 500 bytes: valid, and over MaxFileSize.
	p = goodPayload(t)
	p.Devices = nil
	for i := 0; i < 30; i++ {
		_, j := machine(t)
		var subs []string
		for s := 0; s < MaxSubjects; s++ {
			subs = append(subs, "i#"+strings.Repeat(string(rune('a'+s%26)), 400)+strings.Repeat("0", s/26)+string(rune('a'+s%26)))
		}
		p.Devices = append(p.Devices, Device{Key: j, Label: "l", Protection: TPM, Subjects: subs, ApprovedBy: "r"})
	}
	_, err = Sign(p, priv)
	wantErr(t, "output size", err, "would exceed")
}

func TestKeyGuards(t *testing.T) {
	_, j := machine(t)
	k := j
	k.X = b64.EncodeToString(make([]byte, 31))
	wantErr(t, "x short", k.Validate(), "key x")
	k = j
	k.X = "!" + j.X[1:]
	wantErr(t, "x chars", k.Validate(), "key x")
	k = j
	k.Y = b64.EncodeToString(make([]byte, 33))
	wantErr(t, "y long", k.Validate(), "key y")
	k = j
	k.Y = "!" + j.Y[1:]
	wantErr(t, "y chars", k.Validate(), "key y")

	bad := JWK{Kty: "EC", Crv: "P-256", X: "AA", Y: "AA"}
	if pub, err := bad.PublicKey(); err == nil || pub != nil {
		t.Error("PublicKey of an invalid JWK")
	}
	if _, err := bad.Fingerprint(); err == nil {
		t.Error("Fingerprint of an invalid JWK")
	}
	if _, err := JWKFromPublicKey(nil); err == nil {
		t.Error("nil key accepted")
	}
	k384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err == nil {
		if _, err := JWKFromPublicKey(&k384.PublicKey); err == nil {
			t.Error("P-384 key accepted")
		}
	}
	if _, err := JWKFromPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256()}); err == nil {
		t.Error("nil coordinates accepted")
	}
}

func TestFingerprintGuards(t *testing.T) {
	_, j := machine(t)
	fp, _ := j.Fingerprint()
	full, err := ParseFingerprint(fp.Hex())
	if err != nil || !full.Matches(fp) {
		t.Fatalf("a full reference must match its own key: %v", err)
	}
	var other Fingerprint
	if full.Matches(other) {
		t.Error("a full reference matched another key")
	}
	_, err = ParseFingerprint(strings.Repeat("A", 81))
	wantErr(t, "81", err, "too long")
	_, err = ParseFingerprint(strings.Repeat("A", 80))
	notErr(t, "80", err, "too long")
}

func TestVerifyRawGuards(t *testing.T) {
	priv, j := machine(t)
	req := &Request{V: 1, Key: j, Prot: TPM, Name: "n", OS: "o"}
	if err := SignRequest(req, priv); err != nil {
		t.Fatal(err)
	}
	sig, _ := b64.DecodeString(req.Sig)
	msg := req.canonical()
	if err := VerifyRaw(j, msg, sig); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "65 bytes", VerifyRaw(j, msg, append(append([]byte{}, sig...), 0)), "not 64 bytes")
	wantErr(t, "63 bytes", VerifyRaw(j, msg, sig[:63]), "not 64 bytes")
	wantErr(t, "bad key", VerifyRaw(JWK{Kty: "EC", Crv: "P-256", X: "AA", Y: "AA"}, msg, sig), "key")
	wantErr(t, "bad sig", VerifyRaw(j, []byte("other"), sig), "does not verify")
}

func TestKeysFileGuards(t *testing.T) {
	_, err := ParsePublicKey("rsa:AAAA")
	wantErr(t, "prefix", err, "does not start with")
	long := KeyPrefix + strings.Repeat("A", 100)
	_, err = ParsePublicKey(long)
	wantErr(t, "clipped", err, long[:60]+"...")
	if err != nil && strings.Contains(err.Error(), long) {
		t.Error("a long key is echoed unclipped")
	}
	exact := KeyPrefix + strings.Repeat("A", 52)
	_, err = ParsePublicKey(exact)
	wantErr(t, "60 bytes", err, exact)
	if err != nil && strings.Contains(err.Error(), "...") {
		t.Error("a key of exactly 60 bytes is clipped")
	}

	_, err = ParseKeys([]byte(strings.Repeat("#", MaxKeysFile+1)))
	wantErr(t, "keys over", err, "over")
	_, err = ParseKeys([]byte(strings.Repeat("#", MaxKeysFile)))
	wantErr(t, "keys at the limit", err, "holds no key")

	dir := t.TempDir()
	_, err = LoadKeys(filepath.Join(dir, "missing"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadKeys of a missing file: %v", err)
	}
	wantErr(t, "keys path", err, "keys file")
	_, err = ReadList(filepath.Join(dir, "missing"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadList of a missing file: %v", err)
	}
	_, err = LoadPrivateKey(filepath.Join(dir, "missing"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadPrivateKey of a missing file: %v", err)
	}
	_, err = readChecked(filepath.Join(dir, "missing"), 10, false)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("readChecked of a missing file: %v", err)
	}

	// readBounded: the limit passes, one byte over is refused, a read error is
	// reported.
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(path)
	defer f.Close()
	if b, err := readBounded(f, 10); err != nil || len(b) != 10 {
		t.Errorf("at the limit: %v", err)
	}
	f.Seek(0, 0)
	_, err = readBounded(f, 9)
	wantErr(t, "over the limit", err, "larger than")
	d, _ := os.Open(dir)
	defer d.Close()
	if _, err := readBounded(d, 10); err == nil {
		t.Error("a read error was not reported")
	}

	// LoadPrivateKey judges the content, too.
	own := func(content string) string {
		p := filepath.Join(dir, "k"+content[:3])
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	_, err = LoadPrivateKey(own("nonsense"))
	wantErr(t, "prefix", err, "not an")
	_, err = LoadPrivateKey(own(seedPrefix + "AAAA\n"))
	wantErr(t, "seed", err, "seed is not 32 bytes")
	_, err = LoadPrivateKey(own(seedPrefix + "!!!!\n"))
	wantErr(t, "seed chars", err, "seed is not 32 bytes")

	// WritePrivateKey refuses to overwrite.
	_, priv := admin(t)
	w := filepath.Join(dir, "w")
	if err := WritePrivateKey(w, priv); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateKey(w, priv); !errors.Is(err, fs.ErrExist) {
		t.Errorf("overwrite: %v", err)
	}
}

type failingWriter struct {
	werr, cerr error
	closed     bool
}

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.werr != nil {
		return 0, w.werr
	}
	return len(p), nil
}
func (w *failingWriter) Close() error { w.closed = true; return w.cerr }

func TestWritePrivateKeyFailures(t *testing.T) {
	_, priv := admin(t)
	defer func(f func(string) (io.WriteCloser, error)) { createExcl = f }(createExcl)
	werr, cerr := errors.New("write"), errors.New("close")
	removed := func(path string) bool { _, err := os.Stat(path); return errors.Is(err, fs.ErrNotExist) }
	for name, c := range map[string]struct {
		w    *failingWriter
		want error
	}{
		"write": {&failingWriter{werr: werr}, werr},
		"close": {&failingWriter{cerr: cerr}, cerr},
		"ok":    {&failingWriter{}, nil},
	} {
		path := filepath.Join(t.TempDir(), "k")
		createExcl = func(p string) (io.WriteCloser, error) {
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return c.w, nil
		}
		err := WritePrivateKey(path, priv)
		if err != c.want {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if !c.w.closed {
			t.Errorf("%s: the file was not closed", name)
		}
		if (c.want != nil) != removed(path) {
			t.Errorf("%s: partial file left behind or good file removed", name)
		}
	}
}

func TestSeamedFailuresArePassedOn(t *testing.T) {
	boom := errors.New("boom")
	priv, j := machine(t)
	_, apriv := admin(t)

	defer func(f func(io.Reader, *ecdsa.PrivateKey, []byte) (*big.Int, *big.Int, error)) { signECDSA = f }(signECDSA)
	signECDSA = func(io.Reader, *ecdsa.PrivateKey, []byte) (*big.Int, *big.Int, error) { return nil, nil, boom }
	if err := SignRequest(&Request{V: 1, Key: j}, priv); err != boom {
		t.Errorf("SignRequest: %v", err)
	}

	defer func(f func(any) ([]byte, error)) { marshalJSON = f }(marshalJSON)
	for call := 1; call <= 2; call++ {
		n := 0
		marshalJSON = func(v any) ([]byte, error) {
			if n++; n == call {
				return nil, boom
			}
			return json.Marshal(v)
		}
		if _, err := Sign(goodPayload(t), apriv); err != boom {
			t.Errorf("Sign, marshal #%d: %v", call, err)
		}
	}
}

func TestRenewedGuards(t *testing.T) {
	p := goodPayload(t)
	held, err := NewList(p)
	if err != nil {
		t.Fatal(err)
	}
	next := func(mod func(*Payload)) *List {
		q := clone(held)
		q.Iat++
		q.Exp++
		mod(&q)
		l, err := NewList(q)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if _, err := renewed(held, next(func(*Payload) {}), p); err != nil {
		t.Errorf("a plain renewal: %v", err)
	}
	for name, l := range map[string]*List{
		"entries": next(func(q *Payload) { q.Devices[0].Label = "z" }),
		"version": next(func(q *Payload) { q.Version++ }),
		"iat":     next(func(q *Payload) { q.Iat -= 2 }),
	} {
		_, err := renewed(held, l, p)
		wantErr(t, name, err, "renewal would change")
	}
}

func TestRequestGuards(t *testing.T) {
	priv, j := machine(t)
	build := func(mod func(*Request)) []byte {
		r := &Request{V: 1, Key: j, Prot: TPM, Name: "n", OS: "o"}
		mod(r)
		if err := SignRequest(r, priv); err != nil {
			t.Fatal(err)
		}
		return []byte(`{"v":` + string(rune('0'+r.V)) + `,"key":{"kty":"EC","crv":"P-256","x":"` + j.X + `","y":"` + j.Y +
			`"},"prot":"` + r.Prot + `","name":"` + r.Name + `","os":"` + r.OS + `","sig":"` + r.Sig + `"}`)
	}
	if _, err := ParseRequest(build(func(*Request) {})); err != nil {
		t.Fatalf("good request: %v", err)
	}
	long := strings.Repeat("n", MaxLabel+1)
	_, err := ParseRequest(build(func(r *Request) { r.V = 2 }))
	wantErr(t, "version", err, "unsupported version")
	_, err = ParseRequest(build(func(r *Request) { r.Name = long }))
	wantErr(t, "name", err, "name or os")
	_, err = ParseRequest(build(func(r *Request) { r.OS = strings.Repeat("o", MaxOS+1) }))
	wantErr(t, "os", err, "name or os")
	_, err = ParseRequest(build(func(r *Request) { r.OS = strings.Repeat("o", MaxOS) }))
	if err != nil {
		t.Errorf("os at the limit: %v", err)
	}
	_, err = ParseRequest(build(func(r *Request) { r.Name = strings.Repeat("n", MaxLabel) }))
	if err != nil {
		t.Errorf("name at the limit: %v", err)
	}
	_, err = ParseRequest(build(func(r *Request) { r.OS = "a\\u0001b" }))
	wantErr(t, "os control", err, "name or os")
	_, err = ParseRequest(build(func(r *Request) { r.Name = "a\\u0001b" }))
	wantErr(t, "name control", err, "name or os")

	good := string(build(func(*Request) {}))
	sigStart := strings.Index(good, `"sig":"`) + len(`"sig":"`)
	badSig := good[:sigStart] + "!!" + good[sigStart+2:]
	_, err = ParseRequest([]byte(badSig))
	wantErr(t, "sig chars", err, "sig is not")
	_, err = ParseRequest([]byte("{"))
	wantErr(t, "syntax", err, "request file: unexpected end")
	_, err = ParseRequest([]byte(good + strings.Repeat(" ", MaxRequestFile)))
	wantErr(t, "size", err, "over")
	_, err = ParseRequest([]byte(good + strings.Repeat(" ", MaxRequestFile-len(good))))
	notErr(t, "size at the limit", err, "over")

	// A key that cannot sign must not panic.
	for name, k := range map[string]*ecdsa.PrivateKey{
		"nil": nil, "empty": {}, "no D": {PublicKey: priv.PublicKey},
		"P-384": {PublicKey: ecdsa.PublicKey{Curve: elliptic.P384()}, D: priv.D},
	} {
		if err := SignRequest(&Request{}, k); err == nil {
			t.Errorf("%s private key signed", name)
		}
	}
}

// TestCanonicalIsJCS pins the signed form to RFC 8785: sorted names, no
// whitespace, only quote, backslash and controls escaped (lower-case hex),
// no HTML escaping, U+2028 literal.
func TestCanonicalIsJCS(t *testing.T) {
	r := Request{V: 1, Key: JWK{Kty: "EC", Crv: "P-256", X: "xx", Y: "yy"},
		Prot: "tpm", Name: "a\"b\\c<>& \n\x1f\x7f", OS: "o"}
	want := "{\"key\":{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"xx\",\"y\":\"yy\"}," +
		"\"name\":\"a\\\"b\\\\c<>& \\n\\u001f\x7f\",\"os\":\"o\",\"prot\":\"tpm\",\"v\":1}"
	if got := string(r.canonical()); got != want {
		t.Fatalf("canonical:\n got %s\nwant %s", got, want)
	}
	r.Name = "\b\f\r\t"
	if got := string(r.canonical()); !strings.Contains(got, `"name":"\b\f\r\t"`) {
		t.Fatalf("short escapes: %s", got)
	}
}

func TestRenewRefusesABadValidity(t *testing.T) {
	l, err := NewList(goodPayload(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Renew(l, t0, 0)
	wantErr(t, "validity", err, "validity must be")
}

func TestStrictJSONArrayElementError(t *testing.T) {
	err := strictJSON([]byte(`{"devices":[x]}`), payloadNames)
	wantErr(t, "malformed element", err, "invalid character")
}

// TestWalkBudget: the element budget is shared by every array of the
// document, so nested arrays cannot multiply the work.
func TestWalkBudget(t *testing.T) {
	budget := 3
	dec := json.NewDecoder(strings.NewReader(`[1,2,3]`))
	if err := walk(dec, 0, payloadNames, 0, &budget); err != nil {
		t.Fatalf("budget equal to the elements: %v", err)
	}
	budget = 2
	dec = json.NewDecoder(strings.NewReader(`[1,2,3]`))
	wantErr(t, "budget", walk(dec, 0, payloadNames, 0, &budget), "too many array elements")
}

func TestRenewRefusesAnInvalidHeldList(t *testing.T) {
	p := goodPayload(t)
	p.Version = MaxVersion + 1
	_, err := Renew(&List{Payload: p}, t0, DefaultValidity)
	wantErr(t, "version", err, "version must be")
}

// The limits are pinned by their literal values (design 6.6.11, 6.6.12), not by
// the constants, so that changing a constant cannot change its own test.
func TestLimitsAreTheDocumentedOnes(t *testing.T) {
	if MaxValidityDay != 31 || MaxVersion != 9007199254740991 {
		t.Fatalf("MaxValidityDay=%d MaxVersion=%d", MaxValidityDay, uint64(MaxVersion))
	}
	for _, c := range []struct {
		name string
		mod  func(*Payload)
		want string
	}{
		{"31 days", func(p *Payload) { p.Exp = p.Iat + 2678400 }, ""},
		{"31 days + 1s", func(p *Payload) { p.Exp = p.Iat + 2678401 }, "validity exceeds 31 days"},
		{"400 days", func(p *Payload) { p.Exp = p.Iat + 400*24*3600 }, "validity exceeds"},
		{"version 2^53-1", func(p *Payload) { p.Version = 9007199254740991 }, ""},
		{"version 2^53", func(p *Payload) { p.Version = 9007199254740992 }, "version must be"},
		{"version 2^64-1", func(p *Payload) { p.Version = 18446744073709551615 }, "version must be"},
	} {
		p := goodPayload(t)
		c.mod(&p)
		_, err := NewList(p)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: refused: %v", c.name, err)
			}
			continue
		}
		wantErr(t, c.name, err, c.want)
	}
}
