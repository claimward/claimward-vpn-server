package devices

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"testing"
	"time"
)

// The fuzz targets cover everything that parses bytes an attacker can reach:
// the file a server reloads, the keys file, a fingerprint typed by an
// administrator and the approval request. Their seed corpora are committed in
// testdata/fuzz.

// fuzzKey is fixed so that the seed is the same on every run.
func fuzzKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	return priv.Public().(ed25519.PublicKey), priv
}

func fuzzSeedList(tb testing.TB) []byte {
	tb.Helper()
	_, priv := fuzzKey()
	// a fixed machine key too: the seed (and so the committed corpus) is the
	// same bytes on every run
	mk, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{9}, 32))
	if err != nil {
		tb.Fatal(err)
	}
	j, err := JWKFromPublicKey(&mk.PublicKey)
	if err != nil {
		tb.Fatal(err)
	}
	p, _, err := Approve(nil, aud, ApproveParams{Key: j, Label: "LAB-1", Protection: TPM,
		Subjects: []string{"https://idp.example.org#alice"}, ApprovedBy: "root", Now: t0, Validity: DefaultValidity})
	if err != nil {
		tb.Fatal(err)
	}
	b, err := Sign(p, priv)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func FuzzParsePayload(f *testing.F) {
	seed := fuzzSeedList(f)
	// the payload segment of the seed, decoded
	parts := bytes.Split(bytes.TrimSpace(seed), []byte("."))
	if raw, err := b64.DecodeString(string(parts[1])); err == nil {
		f.Add(raw)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"iss":"claimward-devices","devices":[],"revoked":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := ParsePayload(data)
		if err != nil {
			return
		}
		if len(l.Devices) > MaxDevices || len(l.Revoked) > MaxTombstones || len(data) > MaxFileSize {
			t.Fatalf("accepted past a bound: %d devices, %d tombstones, %d bytes", len(l.Devices), len(l.Revoked), len(data))
		}
		for i := range l.Devices {
			fp, err := l.Devices[i].Key.Fingerprint()
			if err != nil {
				t.Fatalf("accepted a device whose key has no fingerprint: %v", err)
			}
			if st, _, _ := l.Lookup(fp); st != Approved {
				t.Fatalf("accepted device %d is %v", i, st)
			}
		}
	})
}

func FuzzVerify(f *testing.F) {
	pub, _ := fuzzKey()
	seed := fuzzSeedList(f)
	f.Add(seed)
	f.Add(append(bytes.TrimSuffix(append([]byte(nil), seed...), []byte("\n")), '\r', '\n'))
	f.Add([]byte("a.b.c"))
	f.Add([]byte(".."))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := Verify(data, []ed25519.PublicKey{pub}, Options{Audience: aud, Now: t0.Add(time.Hour)})
		if err != nil {
			return
		}
		// The signature is the only way in: an accepted input is the signed
		// text itself (a trailing newline or CRLF apart), never a second
		// spelling of it.
		trim := func(b []byte) []byte { return bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("\r")) }
		if !bytes.Equal(trim(data), trim(seed)) {
			t.Fatalf("accepted a different spelling of a signed list (version %d)", l.Version)
		}
	})
}

func FuzzParseKeys(f *testing.F) {
	pub, _ := fuzzKey()
	line := FormatPublicKey(pub)
	f.Add([]byte(line + "\n"))
	f.Add([]byte("# comment\n" + line + "\n\n"))
	f.Add([]byte("ed25519:AAAA\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		keys, err := ParseKeys(data)
		if err != nil {
			return
		}
		if len(keys) == 0 || len(keys) > MaxKeys || len(data) > MaxKeysFile {
			t.Fatalf("accepted %d keys from %d bytes", len(keys), len(data))
		}
		var again []byte
		for _, k := range keys {
			again = append(again, FormatPublicKey(k)...)
			again = append(again, '\n')
		}
		keys2, err := ParseKeys(again)
		if err != nil || len(keys2) != len(keys) {
			t.Fatalf("a parsed keys file does not round-trip: %v", err)
		}
		for i := range keys {
			if !bytes.Equal(keys[i], keys2[i]) {
				t.Fatalf("key %d changed in the round trip", i)
			}
		}
	})
}

func FuzzParseFingerprint(f *testing.F) {
	_, j := machine(f)
	fp, err := j.Fingerprint()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(fp.Hex())
	f.Add(fp.Short())
	f.Add("cw-aaaaa-bbbbb-ccccc-ddddd")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		ref, err := ParseFingerprint(s)
		if err != nil {
			return
		}
		var again FingerprintRef
		if ref.IsFull {
			again, err = ParseFingerprint(ref.Full.Hex())
		} else {
			again, err = ParseFingerprint("CW" + ref.Short)
		}
		if err != nil || again != ref {
			t.Fatalf("%q parsed to %+v, which does not round-trip: %+v, %v", s, ref, again, err)
		}
	})
}

func FuzzParseRequest(f *testing.F) {
	k, j := machine(f)
	r := &Request{V: 1, Key: j, Prot: TPM, Name: "laptop", OS: "linux"}
	if err := SignRequest(r, k); err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`{"v":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseRequest(data)
		if err != nil {
			return
		}
		if len(data) > MaxRequestFile {
			t.Fatalf("accepted %d bytes", len(data))
		}
		if err := r.Key.Validate(); err != nil {
			t.Fatalf("accepted a request with an invalid key: %v", err)
		}
	})
}
