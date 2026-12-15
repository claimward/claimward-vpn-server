package devices

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const aud = "vpn.example.org"

var t0 = time.Unix(1797250000, 0)

func machine(t testing.TB) (*ecdsa.PrivateKey, JWK) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	j, err := JWKFromPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, j
}

func admin(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func approve(t testing.TB, held *List, j JWK, now time.Time) *List {
	t.Helper()
	p, _, err := Approve(held, aud, ApproveParams{Key: j, Label: "LAB-1", Protection: TPM,
		Subjects: []string{"https://idp.example.org#alice"}, ApprovedBy: "root", Now: now, Validity: DefaultValidity})
	if err != nil {
		t.Fatal(err)
	}
	return reparse(t, p)
}

func reparse(t testing.TB, p Payload) *List {
	t.Helper()
	pub, priv := admin(t)
	b, err := Sign(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Verify(b, []ed25519.PublicKey{pub}, Options{Audience: aud, Now: t0.Add(24 * time.Hour), AllowExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestFingerprintForms(t *testing.T) {
	_, j := machine(t)
	fp, err := j.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	short := fp.Short()
	if len(short) != 3+4*5+3 || !strings.HasPrefix(short, "CW-") {
		t.Fatalf("short form %q", short)
	}
	for _, s := range []string{short, strings.ToLower(short), strings.ReplaceAll(short, "-", ""),
		strings.ToLower(strings.ReplaceAll(short, "-", ""))} {
		r, err := ParseFingerprint(s)
		if err != nil || r.IsFull || !r.Matches(fp) {
			t.Errorf("%q: %v %+v", s, err, r)
		}
	}
	r, err := ParseFingerprint(strings.ToUpper(fp.Hex()))
	if err != nil || !r.IsFull || r.Full != fp {
		t.Fatalf("hex form: %v", err)
	}
	for _, bad := range []string{"", "CW", "CW-AAAAA", "XX-AAAAA-AAAAA-AAAAA-AAAAA", "CW-AAAA1-AAAAA-AAAAA-AAAAA",
		"CW-AAAAA-AAAAA-AAAAA-AAAAA-A", "CW-----AAAAAAAAAAAAAAAAAAAA", strings.Repeat("g", 64), strings.Repeat("A", 200)} {
		if _, err := ParseFingerprint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	var other Fingerprint
	if r.Matches(other) {
		t.Error("matched another key")
	}
}

func TestJWKRefusals(t *testing.T) {
	_, j := machine(t)
	cases := map[string]func(*JWK){
		"kty":     func(k *JWK) { k.Kty = "RSA" },
		"crv":     func(k *JWK) { k.Crv = "P-384" },
		"short x": func(k *JWK) { k.X = k.X[:10] },
		"padding": func(k *JWK) { k.Y += "=" },
		"off curve": func(k *JWK) {
			k.Y = k.X
		},
	}
	for name, mod := range cases {
		k := j
		mod(&k)
		if err := k.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRoundTripAndLookup(t *testing.T) {
	_, j := machine(t)
	l := approve(t, nil, j, t0)
	fp, _ := j.Fingerprint()
	st, d, tomb := l.Lookup(fp)
	if st != Approved || d == nil || tomb != nil || d.Label != "LAB-1" {
		t.Fatalf("lookup: %v %v %v", st, d, tomb)
	}
	var other Fingerprint
	if st, _, _ := l.Lookup(other); st != Unknown {
		t.Fatal("unknown key not unknown")
	}
	if !d.AllowsSubject("https://idp.example.org#alice") || d.AllowsSubject("https://idp.example.org#bob") {
		t.Fatal("subject binding")
	}
	if l.Expired(t0.Unix()+10) || !l.Expired(l.Exp) {
		t.Fatal("expiry")
	}
	if (&Device{Exp: 100}).Expired(99) || !(&Device{Exp: 100}).Expired(100) || (&Device{}).Expired(1<<40) {
		t.Fatal("entry expiry")
	}
	ref, _ := ParseFingerprint(fp.Short())
	if got, err := l.Resolve(ref); err != nil || got != fp {
		t.Fatalf("resolve short: %v", err)
	}
	ref, _ = ParseFingerprint("CW-AAAAA-AAAAA-AAAAA-AAAAA")
	if _, err := l.Resolve(ref); err == nil {
		t.Fatal("resolved a stranger")
	}
}

func TestVerifyChecks(t *testing.T) {
	pub, priv := admin(t)
	_, j := machine(t)
	p, _, err := Approve(nil, aud, ApproveParams{Key: j, Label: "x", Protection: Software, ApprovedBy: "r", Now: t0, Validity: DefaultValidity})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sign(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{pub}
	ok := Options{Audience: aud, Now: t0.Add(time.Hour)}
	if _, err := Verify(b, keys, ok); err != nil {
		t.Fatal(err)
	}
	other, _ := admin(t)
	// every key of the file is tried, kid is ignored: the right key last.
	if _, err := Verify(b, []ed25519.PublicKey{other, pub}, ok); err != nil {
		t.Fatalf("second key: %v", err)
	}
	if _, err := Verify(b, []ed25519.PublicKey{other}, ok); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	bad := ok
	bad.Audience = "other.example.org"
	if _, err := Verify(b, keys, bad); !errors.Is(err, ErrAudience) {
		t.Fatalf("audience: %v", err)
	}
	bad = ok
	bad.Now = t0.Add(31 * 24 * time.Hour)
	if _, err := Verify(b, keys, bad); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	bad.AllowExpired = true
	if _, err := Verify(b, keys, bad); err != nil {
		t.Fatalf("allow expired: %v", err)
	}
	bad = ok
	bad.MinVersion = 2
	if _, err := Verify(b, keys, bad); !errors.Is(err, ErrBelowMin) {
		t.Fatalf("floor: %v", err)
	}
	bad = ok
	bad.Now = t0.Add(-time.Hour)
	if _, err := Verify(b, keys, bad); err == nil {
		t.Fatal("iat in the future accepted")
	}
	if _, err := Verify(b, keys, Options{}); err == nil {
		t.Fatal("no audience accepted")
	}
}

// signRaw signs arbitrary header and payload JSON, to test the strict parser.
func signRaw(priv ed25519.PrivateKey, hdr, pay string) []byte {
	s := b64.EncodeToString([]byte(hdr)) + "." + b64.EncodeToString([]byte(pay))
	return []byte(s + "." + b64.EncodeToString(ed25519.Sign(priv, []byte(s))))
}

func TestStrictParser(t *testing.T) {
	pub, priv := admin(t)
	_, j := machine(t)
	jj, _ := json.Marshal(j)
	okHdr := `{"alg":"EdDSA","typ":"claimward-devices+jwt"}`
	dev := `{"key":` + string(jj) + `,"label":"a","protection":"tpm","subjects":[],"approved_at":1,"approved_by":"r","exp":0}`
	mk := func(extra, devs string) string {
		return `{"iss":"claimward-devices","aud":"` + aud + `","iat":1797250000,"exp":1799842000,"version":1,` + extra + `"devices":[` + devs + `],"revoked":[]}`
	}
	okPay := mk("", dev)
	opts := Options{Audience: aud, Now: t0.Add(time.Hour)}
	keys := []ed25519.PublicKey{pub}
	if _, err := Verify(signRaw(priv, okHdr, okPay), keys, opts); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	_, err := Verify(signRaw(priv, `{"alg":"EdDSA","typ":"claimward-devices+jwt","kid":"anything"}`, okPay), keys, opts)
	if err == nil || !strings.Contains(err.Error(), `unknown member "kid"`) {
		t.Fatalf("kid must be refused as an unknown member: %v", err)
	}
	hdrs := map[string]string{
		"alg none":      `{"alg":"none","typ":"claimward-devices+jwt"}`,
		"alg ES256":     `{"alg":"ES256","typ":"claimward-devices+jwt"}`,
		"typ JWT":       `{"alg":"EdDSA","typ":"JWT"}`,
		"no typ":        `{"alg":"EdDSA"}`,
		"crit":          `{"alg":"EdDSA","typ":"claimward-devices+jwt","crit":["x"],"x":1}`,
		"crit alone":    `{"alg":"EdDSA","typ":"claimward-devices+jwt","crit":["b64"]}`,
		"crit null":     `{"alg":"EdDSA","typ":"claimward-devices+jwt","crit":null}`,
		"unknown":       `{"alg":"EdDSA","typ":"claimward-devices+jwt","jku":"x"}`,
		"case":          `{"ALG":"EdDSA","typ":"claimward-devices+jwt"}`,
		"duplicate":     `{"alg":"none","alg":"EdDSA","typ":"claimward-devices+jwt"}`,
		"trailing":      okHdr + ` {}`,
		"not an object": `"EdDSA"`,
	}
	for name, h := range hdrs {
		if _, err := Verify(signRaw(priv, h, okPay), keys, opts); err == nil {
			t.Errorf("header %s accepted", name)
		}
	}
	pays := map[string]string{
		"unknown member": mk(`"extra":1,`, dev),
		"case member":    strings.Replace(okPay, `"version"`, `"Version"`, 1),
		"duplicate":      strings.Replace(okPay, `"version":1,`, `"version":1,"version":2,`, 1),
		"float version":  strings.Replace(okPay, `"version":1`, `"version":1.5`, 1),
		"negative":       strings.Replace(okPay, `"version":1`, `"version":-1`, 1),
		"wrong iss":      strings.Replace(okPay, `claimward-devices"`, `other"`, 1),
		"exp<=iat":       strings.Replace(okPay, `1799842000`, `1797250000`, 1),
		"validity cap":   strings.Replace(okPay, `1799842000`, `1900000000`, 1),
		"bad protection": strings.Replace(okPay, `"tpm"`, `"hsm"`, 1),
		"long label":     strings.Replace(okPay, `"label":"a"`, `"label":"`+strings.Repeat("a", 129)+`"`, 1),
		"control label":  strings.Replace(okPay, `"label":"a"`, `"label":"a\u0000"`, 1),
		"bad subject":    strings.Replace(okPay, `"subjects":[]`, `"subjects":["nohash"]`, 1),
		"subject no sub": strings.Replace(okPay, `"subjects":[]`, `"subjects":["https://i#"]`, 1),
		"duplicate key":  mk("", dev+","+dev),
		"member in jwk":  strings.Replace(okPay, `"kty":"EC"`, `"kty":"EC","d":"x"`, 1),
		"deep":           `{"iss":` + strings.Repeat("[", 50) + strings.Repeat("]", 50) + `}`,
		"trailing":       okPay + `{}`,
		"not json":       `nope`,
		"key and tomb":   strings.Replace(okPay, `"revoked":[]`, `"revoked":[{"fingerprint":"`+fpHex(j)+`","revoked_at":1,"reason":"x"}]`, 1),
		"upper tomb":     strings.Replace(okPay, `"revoked":[]`, `"revoked":[{"fingerprint":"`+strings.ToUpper(strings.Repeat("ab", 32))+`","revoked_at":1,"reason":"x"}]`, 1),
		"duplicate tomb": strings.Replace(okPay, `"revoked":[]`, `"revoked":[{"fingerprint":"`+strings.Repeat("ab", 32)+`","revoked_at":1,"reason":"x"},{"fingerprint":"`+strings.Repeat("ab", 32)+`","revoked_at":1,"reason":"x"}]`, 1),
	}
	for name, pl := range pays {
		if _, err := Verify(signRaw(priv, okHdr, pl), keys, opts); err == nil {
			t.Errorf("payload %s accepted", name)
		}
	}
	good := string(signRaw(priv, okHdr, okPay))
	parts := strings.Split(good, ".")
	segs := map[string]string{
		"two segments":   parts[0] + "." + parts[1],
		"four segments":  good + ".AA",
		"padded":         parts[0] + "=." + parts[1] + "." + parts[2],
		"empty sig":      parts[0] + "." + parts[1] + ".",
		"short sig":      parts[0] + "." + parts[1] + "." + parts[2][:20],
		"std alphabet":   strings.NewReplacer("-", "+", "_", "/").Replace(good) + "+",
		"leading space":  " " + good,
		"trailing space": good + " ",
		"two newlines":   good + "\n\n",
		"empty":          "",
	}
	for name, s := range segs {
		if _, err := Verify([]byte(s), keys, opts); err == nil {
			t.Errorf("framing %s accepted", name)
		}
	}
	if _, err := Verify([]byte(good+"\n"), keys, opts); err != nil {
		t.Errorf("one trailing newline refused: %v", err)
	}
	if _, err := Verify([]byte(good+"\r\n"), keys, opts); err != nil {
		t.Errorf("CRLF refused: %v", err)
	}
	// a flipped payload byte breaks the signature
	tam := parts[0] + "." + b64.EncodeToString([]byte(strings.Replace(okPay, `"version":1`, `"version":9`, 1))) + "." + parts[2]
	if _, err := Verify([]byte(tam), keys, opts); !errors.Is(err, ErrSignature) {
		t.Errorf("tampered payload: %v", err)
	}
}

func fpHex(j JWK) string { f, _ := j.Fingerprint(); return f.Hex() }

func TestCountBounds(t *testing.T) {
	_, j := machine(t)
	base := Payload{Iss: Issuer, Aud: aud, Iat: 1, Exp: 2, Version: 1}
	d := Device{Key: j, Protection: Software, Subjects: []string{}}
	base.Devices = make([]Device, MaxDevices+1)
	for i := range base.Devices {
		base.Devices[i] = d
	}
	if _, err := NewList(base); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("devices bound: %v", err)
	}
	base.Devices = nil
	base.Revoked = make([]Tombstone, MaxTombstones+1)
	if _, err := NewList(base); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("tombstone bound: %v", err)
	}
	if _, err := Verify(make([]byte, MaxFileSize+1), nil, Options{Audience: aud}); err == nil {
		t.Fatal("oversized file accepted")
	}
}

func TestNewerOrdering(t *testing.T) {
	_, a := machine(t)
	l1 := approve(t, nil, a, t0)
	same, err := Renew(l1, t0.Add(time.Hour), DefaultValidity)
	if err != nil {
		t.Fatal(err)
	}
	renewed := reparse(t, same)
	_, b := machine(t)
	l2 := approve(t, l1, b, t0.Add(-time.Hour*24)) // later version, earlier clock
	switch {
	case !Newer(nil, l1):
		t.Error("nil held")
	case !Newer(l1, l1):
		t.Error("equal pair is accepted (renewal of the same file)")
	case !Newer(l1, renewed):
		t.Error("same version, later iat")
	case Newer(renewed, l1):
		t.Error("same version, earlier iat accepted")
	case !Newer(renewed, l2):
		t.Error("higher version must win whatever iat")
	case Newer(l2, renewed):
		t.Error("lower version accepted")
	case Newer(l1, nil):
		t.Error("nil candidate")
	}
	if !SameEntries(l1, renewed) || SameEntries(l1, l2) {
		t.Error("SameEntries")
	}
}

func TestEditOperations(t *testing.T) {
	_, j := machine(t)
	l1 := approve(t, nil, j, t0)
	fp, _ := j.Fingerprint()
	if l1.Version != 1 {
		t.Fatal("first version")
	}
	// already approved
	if _, _, err := Approve(l1, aud, ApproveParams{Key: j, Label: "x", Protection: TPM, Now: t0, Validity: DefaultValidity}); err == nil {
		t.Error("double approval accepted")
	}
	// replace narrowing: subjects and protection
	p, res, err := Approve(l1, aud, ApproveParams{Key: j, Label: "x", Protection: Software, Replace: true,
		Subjects: []string{"https://idp.example.org#carol"}, Now: t0.Add(time.Hour), Validity: DefaultValidity})
	if err != nil || res.Floor != 2 || len(res.Reasons) < 2 || p.Version != 2 || len(p.Devices) != 1 {
		t.Fatalf("replace: %v %+v", err, res)
	}
	// widening to any user needs no floor
	_, res, err = Approve(l1, aud, ApproveParams{Key: j, Label: "x", Protection: TPM, Replace: true, Now: t0.Add(time.Hour), Validity: DefaultValidity})
	if err != nil || res.Floor != 0 {
		t.Fatalf("widen: %v %+v", err, res)
	}
	// revoke
	rp, res, err := Revoke(l1, fp, "lost", t0.Add(time.Hour), DefaultValidity)
	if err != nil || res.Floor != 2 {
		t.Fatalf("revoke: %v %+v", err, res)
	}
	l2 := reparse(t, rp)
	if st, _, tb := l2.Lookup(fp); st != Revoked || tb.Reason != "lost" {
		t.Fatal("not tombstoned")
	}
	if _, _, err := Revoke(l2, fp, "again", t0, DefaultValidity); err == nil {
		t.Error("double revoke")
	}
	if _, _, err := Revoke(l1, fp, "", t0, DefaultValidity); err == nil {
		t.Error("revoke without reason")
	}
	// tombstoned key needs --reinstate
	if _, _, err := Approve(l2, aud, ApproveParams{Key: j, Label: "x", Protection: TPM, Now: t0.Add(2 * time.Hour), Validity: DefaultValidity}); err == nil {
		t.Error("tombstoned key approved without reinstate")
	}
	rp, _, err = Approve(l2, aud, ApproveParams{Key: j, Label: "x", Protection: TPM, Reinstate: true, Now: t0.Add(2 * time.Hour), Validity: DefaultValidity})
	if err != nil {
		t.Fatal(err)
	}
	l3 := reparse(t, rp)
	if st, _, _ := l3.Lookup(fp); st != Approved || len(l3.Revoked) != 0 || l3.Version != 3 {
		t.Fatal("reinstate")
	}
	// the held list is untouched by every edit
	if len(l1.Devices) != 1 || l1.Version != 1 {
		t.Fatal("held list mutated")
	}
	// renewal keeps version, moves iat even with the same clock
	rn, err := Renew(l1, t0, DefaultValidity)
	if err != nil || rn.Version != 1 || rn.Iat <= l1.Iat {
		t.Fatalf("renew: %v %+v", err, rn)
	}
	if _, err := Renew(l1, t0, 500*24*time.Hour); err == nil {
		t.Error("validity over the cap")
	}
}

func TestRequestFile(t *testing.T) {
	k, j := machine(t)
	r := Request{V: 1, Key: j, Prot: TPM, Name: "laptop <&>", OS: "linux"}
	if err := SignRequest(&r, k); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	if got, err := ParseRequest(b); err != nil || got.Name != "laptop <&>" {
		t.Fatalf("round trip: %v", err)
	}
	r2 := r
	r2.Name = "other"
	b, _ = json.Marshal(r2)
	if _, err := ParseRequest(b); err == nil {
		t.Error("tampered request accepted")
	}
	_, j2 := machine(t)
	r3 := r
	r3.Key = j2
	b, _ = json.Marshal(r3)
	if _, err := ParseRequest(b); err == nil {
		t.Error("request signed by another key accepted")
	}
	b, _ = json.Marshal(r)
	if _, err := ParseRequest(append(b[:len(b)-1], []byte(`,"extra":1}`)...)); err == nil {
		t.Error("unknown member accepted")
	}
}
