package devices

// TODO: the request file is built by the client (helper command line and the
// app's export); like key.go it moves to claimward-vpn-client pkg/deviceproof.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
)

// MaxRequestFile bounds an approval request file.
const MaxRequestFile = 16 << 10

// Request is the approval request of section 6.6.10.
type Request struct {
	V    int    `json:"v"`
	Key  JWK    `json:"key"`
	Prot string `json:"prot"`
	Name string `json:"name"`
	OS   string `json:"os"`
	Sig  string `json:"sig"`
}

var requestNames = map[string]bool{
	"v": true, "key": true, "prot": true, "name": true, "os": true, "sig": true,
	"kty": true, "crv": true, "x": true, "y": true,
}

// canonical is the signed form: the members other than sig as a JSON object
// with member names sorted, no whitespace, strings escaped as encoding/json
// does without HTML escaping (the design says "canonical form" and does not
// define it; this is the definition, and the client must produce the same).
func (r Request) canonical() []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{
		"v": r.V, "prot": r.Prot, "name": r.Name, "os": r.OS,
		"key": map[string]string{"kty": r.Key.Kty, "crv": r.Key.Crv, "x": r.Key.X, "y": r.Key.Y},
	})
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// signECDSA is a seam: with a P-256 key ecdsa.Sign has no failure a test can
// provoke (it ignores the random source), yet the error must be passed on.
var signECDSA = ecdsa.Sign

// SignRequest fills r.Sig with the machine key's ES256 signature (r||s).
func SignRequest(r *Request, priv *ecdsa.PrivateKey) error {
	if priv == nil || priv.Curve != elliptic.P256() || priv.D == nil {
		return errors.New("not a P-256 private key")
	}
	h := sha256.Sum256(r.canonical())
	rr, ss, err := signECDSA(rand.Reader, priv, h[:])
	if err != nil {
		return err
	}
	sig := append(rr.FillBytes(make([]byte, 32)), ss.FillBytes(make([]byte, 32))...)
	r.Sig = b64.EncodeToString(sig)
	return nil
}

// ParseRequest parses and verifies a request file: strict, bounded, the key on
// the curve, the signature valid under that key.
func ParseRequest(data []byte) (*Request, error) {
	if len(data) > MaxRequestFile {
		return nil, fmt.Errorf("request file over %d bytes", MaxRequestFile)
	}
	var r Request
	if err := decodeStrict(data, requestNames, &r); err != nil {
		return nil, fmt.Errorf("request file: %w", err)
	}
	if r.V != 1 {
		return nil, fmt.Errorf("request file: unsupported version %d", r.V)
	}
	switch r.Prot {
	case SecureEnclave, TPM, Software:
	default:
		return nil, fmt.Errorf("request file: prot %q is not secure-enclave, tpm or software", r.Prot)
	}
	if len(r.Name) > MaxLabel || !cleanText(r.Name) || len(r.OS) > MaxLabel || !cleanText(r.OS) {
		return nil, errors.New("request file: name or os is too long or not clean text")
	}
	sig, err := b64.DecodeString(r.Sig)
	if err != nil {
		return nil, errors.New("request file: sig is not unpadded base64url")
	}
	if err := VerifyRaw(r.Key, r.canonical(), sig); err != nil {
		return nil, fmt.Errorf("request file: %w", err)
	}
	return &r, nil
}
