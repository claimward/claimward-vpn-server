package devices

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Sentinel refusals a caller (the server's reload loop) may want to tell apart.
var (
	ErrSignature = errors.New("no key of the keys file verifies the signature")
	ErrAudience  = errors.New("list is for another audience")
	ErrExpired   = errors.New("list has expired")
	ErrBelowMin  = errors.New("list version is below the floor")
)

// Options for Verify.
type Options struct {
	Audience     string    // required: the deployment's DEVICE_LIST_AUDIENCE
	MinVersion   uint64    // DEVICE_LIST_MIN_VERSION
	Now          time.Time // zero means time.Now()
	AllowExpired bool      // show and sign must read an expired list
}

const maxJSONDepth = 8

// The only member names that exist anywhere in the format. A name that is not
// exactly one of these is refused before decoding: encoding/json matches
// member names to fields case-insensitively, which a strict format must not.
var (
	headerNames  = map[string]bool{"alg": true, "typ": true, "kid": true, "crit": true}
	payloadNames = map[string]bool{
		"iss": true, "aud": true, "iat": true, "exp": true, "version": true, "devices": true, "revoked": true,
		"key": true, "label": true, "protection": true, "subjects": true, "approved_at": true, "approved_by": true,
		"kty": true, "crv": true, "x": true, "y": true,
		"fingerprint": true, "revoked_at": true, "reason": true,
	}
)

// strictJSON checks, without decoding into Go values, that data is exactly one
// JSON value, nested at most maxJSONDepth deep, whose object members are all
// in names and never repeated within an object.
func strictJSON(data []byte, names map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	budget := len(data) // an array has at most one element per input byte, in all
	if err := walk(dec, 0, names, 0, &budget); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// arrayLimit is the element bound of the array that is the value of member k
// of an object at the given depth; 0 means none. It is applied while walking,
// before anything is decoded, so that a count bomb inside the size bound is
// refused without allocating its elements.
func arrayLimit(depth int, k string) int {
	switch {
	case depth == 0 && k == "devices":
		return MaxDevices
	case depth == 0 && k == "revoked":
		return MaxTombstones
	case depth == 2 && k == "subjects":
		return MaxSubjects
	}
	return 0
}

func walk(dec *json.Decoder, depth int, names map[string]bool, limit int, budget *int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, _ := kt.(string)
			if !names[k] {
				return fmt.Errorf("unknown member %q", k)
			}
			if seen[k] {
				return fmt.Errorf("duplicate member %q", k)
			}
			seen[k] = true
			if err := walk(dec, depth+1, names, arrayLimit(depth, k), budget); err != nil {
				return err
			}
		}
	case '[':
		n := 0
		if limit == 0 {
			limit = MaxFileSize // an array has at most one element per input byte
		}
		for dec.More() {
			if n++; limit > 0 && n > limit {
				return fmt.Errorf("more than %d array elements", limit)
			}
			if *budget--; *budget < 0 {
				return errors.New("too many array elements")
			}
			if err := walk(dec, depth+1, names, 0, budget); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // the closing delimiter
	return err
}

// decodeStrict decodes data into v refusing unknown fields and trailing data.
func decodeStrict(data []byte, names map[string]bool, v any) error {
	if err := strictJSON(data, names); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

type header struct {
	Alg  string          `json:"alg"`
	Typ  string          `json:"typ"`
	Kid  json.RawMessage `json:"kid"` // ignored: every key is tried
	Crit json.RawMessage `json:"crit"`
}

// ParsePayload decodes and validates a payload (the middle segment, already
// base64url-decoded): the whole of section 6.3 except what needs a clock, an
// audience or a signature. It is the fuzz target of the format.
func ParsePayload(data []byte) (*List, error) {
	if len(data) > MaxFileSize {
		return nil, invalid("payload over %d bytes", MaxFileSize)
	}
	var p Payload
	if err := decodeStrict(data, payloadNames, &p); err != nil {
		return nil, invalid("payload: %v", err)
	}
	return NewList(p)
}

// Verify parses the compact JWS in data (RFC 7515 section 7.1), checks the
// signature against every key of keys (kid is ignored), then the payload, the
// audience, the validity window and the version floor of opts.
//
// Strictness: at most MaxFileSize bytes; three non-empty base64url segments
// without padding; typ claimward-devices+jwt and alg EdDSA only; crit, unknown
// members and duplicate members refused. One trailing newline is tolerated.
func Verify(data []byte, keys []ed25519.PublicKey, opts Options) (*List, error) {
	if opts.Audience == "" {
		return nil, errors.New("devices: Options.Audience is required")
	}
	if len(data) > MaxFileSize {
		return nil, invalid("file over %d bytes", MaxFileSize)
	}
	data = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	parts := strings.Split(string(data), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, invalid("not a compact JWS of three segments")
	}
	hdrJSON, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, invalid("header segment: %v", err)
	}
	payJSON, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, invalid("payload segment: %v", err)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, invalid("signature segment is not a 64-byte base64url value")
	}
	var h header
	if err := decodeStrict(hdrJSON, headerNames, &h); err != nil {
		return nil, invalid("header: %v", err)
	}
	if len(h.Crit) != 0 {
		return nil, invalid("header: crit is refused (RFC 7515 section 4.1.11: extensions are not understood)")
	}
	if h.Typ != Typ {
		return nil, invalid("header: typ is %q, want %q", h.Typ, Typ)
	}
	if h.Alg != "EdDSA" {
		return nil, invalid("header: alg is %q, only EdDSA is accepted", h.Alg)
	}
	signed := []byte(parts[0] + "." + parts[1])
	ok := false
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, signed, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, ErrSignature
	}
	l, err := ParsePayload(payJSON)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if l.Aud != opts.Audience {
		return nil, fmt.Errorf("%w: %q", ErrAudience, l.Aud)
	}
	if l.Iat > now.Unix()+MaxClockSkew {
		return nil, invalid("iat is in the future")
	}
	if !opts.AllowExpired && l.Expired(now.Unix()) {
		return nil, ErrExpired
	}
	if l.Version < opts.MinVersion {
		return nil, fmt.Errorf("%w: %d < %d", ErrBelowMin, l.Version, opts.MinVersion)
	}
	return l, nil
}

// marshalJSON is a seam: marshalling strings and integers cannot fail, but the
// error must be passed on.
var marshalJSON = json.Marshal

// Sign produces the compact JWS of p, validated as NewList does, followed by a
// newline.
func Sign(p Payload, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("devices: not an Ed25519 private key")
	}
	if p.Devices == nil {
		p.Devices = []Device{}
	}
	if p.Revoked == nil {
		p.Revoked = []Tombstone{}
	}
	for i := range p.Devices {
		if p.Devices[i].Subjects == nil {
			p.Devices[i].Subjects = []string{}
		}
	}
	if _, err := NewList(p); err != nil {
		return nil, err
	}
	hdr, err := marshalJSON(map[string]string{"alg": "EdDSA", "typ": Typ})
	if err != nil {
		return nil, err
	}
	pay, err := marshalJSON(p)
	if err != nil {
		return nil, err
	}
	signed := b64.EncodeToString(hdr) + "." + b64.EncodeToString(pay)
	sig := ed25519.Sign(priv, []byte(signed))
	out := signed + "." + b64.EncodeToString(sig) + "\n"
	if len(out) > MaxFileSize {
		return nil, invalid("signed list would exceed %d bytes", MaxFileSize)
	}
	return []byte(out), nil
}
