package devices

// TODO: this file (the machine public key as a JWK, its fingerprint and the
// request-file signature check) is shared with the client, which builds the
// same values. Its future home is claimward-vpn-client pkg/deviceproof
// (plan C2 of docs/design/device-approval.md); the server will import it from
// there and this copy will be deleted. Keep it free of anything else.

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// JWK is a P-256 public key as RFC 7517 / RFC 7518 section 6.2.1 write it:
// kty, crv, x and y only.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// strictEnc is unpadded base64url (RFC 4648 section 5, RFC 7515 section 2)
// that refuses what encoding/base64 silently skips: a decoder ignores \r and
// \n, so "AA\nAA" would decode, and two different texts would name one value.
type strictEnc struct{}

var rawURL = base64.RawURLEncoding.Strict()

func (strictEnc) EncodeToString(b []byte) string { return rawURL.EncodeToString(b) }

func (strictEnc) DecodeString(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, errors.New("not unpadded base64url")
		}
	}
	return rawURL.DecodeString(s)
}

var b64 strictEnc

// point validates k and returns the 65-byte uncompressed point 0x04||X||Y.
// The point must be on the curve (crypto/ecdh checks it).
func (k JWK) point() ([]byte, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, errors.New("key is not an EC P-256 JWK")
	}
	x, err := b64.DecodeString(k.X)
	if err != nil || len(x) != 32 {
		return nil, errors.New("key x is not 32 bytes of unpadded base64url")
	}
	y, err := b64.DecodeString(k.Y)
	if err != nil || len(y) != 32 {
		return nil, errors.New("key y is not 32 bytes of unpadded base64url")
	}
	p := make([]byte, 0, 65)
	p = append(p, 4)
	p = append(p, x...)
	p = append(p, y...)
	if _, err := ecdh.P256().NewPublicKey(p); err != nil {
		return nil, errors.New("key point is not on the P-256 curve")
	}
	return p, nil
}

// Validate refuses a key that is not a well-formed point of P-256.
func (k JWK) Validate() error { _, err := k.point(); return err }

// PublicKey returns the key for signature verification.
func (k JWK) PublicKey() (*ecdsa.PublicKey, error) {
	p, err := k.point()
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(),
		X: new(big.Int).SetBytes(p[1:33]), Y: new(big.Int).SetBytes(p[33:])}, nil
}

// JWKFromPublicKey encodes a P-256 public key.
func JWKFromPublicKey(pub *ecdsa.PublicKey) (JWK, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return JWK{}, errors.New("not a P-256 key")
	}
	if pub.X == nil || pub.Y == nil {
		return JWK{}, errors.New("key has no coordinates")
	}
	x := pub.X.FillBytes(make([]byte, 32))
	y := pub.Y.FillBytes(make([]byte, 32))
	k := JWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(x), Y: b64.EncodeToString(y)}
	return k, k.Validate()
}

// Fingerprint is SHA-256 of the uncompressed point 0x04||X||Y (section 4.4).
type Fingerprint [32]byte

// Fingerprint returns the key's fingerprint; the key must be valid.
func (k JWK) Fingerprint() (Fingerprint, error) {
	p, err := k.point()
	if err != nil {
		return Fingerprint{}, err
	}
	return Fingerprint(sha256.Sum256(p)), nil
}

// Hex is the 64-digit lower-case form carried by lists and logs.
func (f Fingerprint) Hex() string { return hex.EncodeToString(f[:]) }

var shortEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

const shortChars = 20 // 100 bits, in four groups of five

func shortBody(f Fingerprint) string { return shortEnc.EncodeToString(f[:13])[:shortChars] }

// Short is the human form: the first 100 bits in base32, four groups of five,
// prefixed: CW-K7QF2-9XM4T-B3HLA-ZP6RD.
func (f Fingerprint) Short() string {
	b := shortBody(f)
	return "CW-" + b[0:5] + "-" + b[5:10] + "-" + b[10:15] + "-" + b[15:20]
}

// FingerprintRef is a parsed fingerprint in either form. Full is set for the
// 64-hex form; otherwise Short holds the 20 base32 characters, upper case,
// without prefix or dashes.
type FingerprintRef struct {
	Full   Fingerprint
	IsFull bool
	Short  string
}

// ParseFingerprint parses the 64-hex form or the short form; dashes are
// optional and case is ignored. Nothing else is accepted.
func ParseFingerprint(s string) (FingerprintRef, error) {
	if len(s) > 80 {
		return FingerprintRef{}, errors.New("fingerprint too long")
	}
	u := strings.ToUpper(s)
	if len(u) == 64 {
		b, err := hex.DecodeString(strings.ToLower(u))
		if err != nil {
			return FingerprintRef{}, errors.New("fingerprint: 64 characters but not hexadecimal")
		}
		var r FingerprintRef
		copy(r.Full[:], b)
		r.IsFull = true
		return r, nil
	}
	if !strings.HasPrefix(u, "CW") {
		return FingerprintRef{}, errors.New("fingerprint: expected 64 hex digits or CW-XXXXX-XXXXX-XXXXX-XXXXX")
	}
	if strings.Count(u, "-") > 4 {
		return FingerprintRef{}, errors.New("fingerprint: too many dashes")
	}
	body := strings.ReplaceAll(u[2:], "-", "")
	if len(body) != shortChars {
		return FingerprintRef{}, fmt.Errorf("fingerprint: %d characters after CW, want %d", len(body), shortChars)
	}
	for _, c := range body {
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return FingerprintRef{}, errors.New("fingerprint: characters must be base32 (A-Z, 2-7)")
		}
	}
	return FingerprintRef{Short: body}, nil
}

// Matches reports whether f is the fingerprint r names.
func (r FingerprintRef) Matches(f Fingerprint) bool {
	if r.IsFull {
		return r.Full == f
	}
	return shortBody(f) == r.Short
}

// VerifyRaw checks an ES256 signature (the 64-byte r||s form of RFC 7518
// section 3.4) by key over msg.
func VerifyRaw(k JWK, msg, sig []byte) error {
	if len(sig) != 64 {
		return errors.New("signature is not 64 bytes")
	}
	pub, err := k.PublicKey()
	if err != nil {
		return err
	}
	h := sha256.Sum256(msg)
	if !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return errors.New("signature does not verify")
	}
	return nil
}
