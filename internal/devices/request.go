package devices

// TODO: the request file is built by the client (helper command line and the
// app's export); like key.go it moves to claimward-vpn-client pkg/deviceproof.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// MaxRequestFile bounds an approval request file.
const MaxRequestFile = 8 << 10

// MaxOS bounds the os member of a request file, in bytes.
const MaxOS = 64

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

// canonical is the signed form of section 6.6.10: the RFC 8785 (JCS) form of
// the object without sig (sorted names, no whitespace, integers as decimals).
func (r Request) canonical() []byte {
	var b bytes.Buffer
	// Members in UTF-16 code unit order of their names (all ASCII here).
	b.WriteString(`{"key":{"crv":`)
	jcsString(&b, r.Key.Crv)
	b.WriteString(`,"kty":`)
	jcsString(&b, r.Key.Kty)
	b.WriteString(`,"x":`)
	jcsString(&b, r.Key.X)
	b.WriteString(`,"y":`)
	jcsString(&b, r.Key.Y)
	b.WriteString(`},"name":`)
	jcsString(&b, r.Name)
	b.WriteString(`,"os":`)
	jcsString(&b, r.OS)
	b.WriteString(`,"prot":`)
	jcsString(&b, r.Prot)
	fmt.Fprintf(&b, `,"v":%d}`, r.V)
	return b.Bytes()
}

// jcsString writes s as an RFC 8785 string: only the quote, the backslash and
// the control characters are escaped (\b \f \n \r \t short, others \u00xx in
// lower case); everything else, U+2028 and U+2029 included, is literal UTF-8.
func jcsString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, c := range []byte(s) {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20:
			fmt.Fprintf(b, `\u%04x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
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
	if len(r.Name) > MaxLabel || !cleanText(r.Name) || len(r.OS) > MaxOS || !cleanText(r.OS) {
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
