// Package devices implements the approved-device list of
// docs/design/device-approval.md: a compact JWS (RFC 7515) signed offline with
// Ed25519 (alg EdDSA, RFC 8037) that carries the machine keys an administrator
// approved and the tombstones of those revoked.
//
// Everything here parses attacker-reachable input (the file on a server may be
// replaced by whoever can write it), so the parser is strict and bounded, and
// has fuzz targets and a bomb test.
package devices

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Bounds of section 6.3; every one is a refusal.
const (
	MaxFileSize    = 1 << 20
	MaxDevices     = 10000
	MaxTombstones  = 10000
	MaxLabel       = 128 // bytes
	MaxApprovedBy  = 128 // bytes
	MaxReason      = 256 // bytes
	MaxSubjects    = 100 // per device
	MaxSubjectLen  = 512 // bytes
	MaxValidityDay = 31  // iat to exp, days (30 plus a day of slack, 6.6.11)
	MaxVersion     = 1<<53 - 1
	MaxClockSkew   = 60 // seconds an iat may lie in the future
	Issuer         = "claimward-devices"
	Typ            = "claimward-devices+jwt"
)

// Protection classes of a machine key (section 3.3).
const (
	SecureEnclave = "secure-enclave"
	TPM           = "tpm"
	Software      = "software"
)

// Device is an approved machine.
type Device struct {
	Key        JWK      `json:"key"`
	Label      string   `json:"label"`
	Protection string   `json:"protection"`
	Subjects   []string `json:"subjects"` // empty: any identity the server admits
	ApprovedAt int64    `json:"approved_at"`
	ApprovedBy string   `json:"approved_by"`
	Exp        int64    `json:"exp"` // 0: none
}

// Tombstone is a revoked machine key.
type Tombstone struct {
	Fingerprint string `json:"fingerprint"` // 64 lower-case hex
	RevokedAt   int64  `json:"revoked_at"`
	Reason      string `json:"reason"`
}

// Payload is the signed content, exactly the members of section 6.3.
type Payload struct {
	Iss     string      `json:"iss"`
	Aud     string      `json:"aud"`
	Iat     int64       `json:"iat"`
	Exp     int64       `json:"exp"`
	Version uint64      `json:"version"`
	Devices []Device    `json:"devices"`
	Revoked []Tombstone `json:"revoked"`
}

// Status of a fingerprint in a list.
type Status int

const (
	Unknown Status = iota
	Approved
	Revoked
)

func (s Status) String() string {
	switch s {
	case Approved:
		return "approved"
	case Revoked:
		return "revoked"
	}
	return "unknown"
}

// List is a validated Payload with an index. It is immutable once built:
// share it between goroutines as a snapshot.
type List struct {
	Payload
	dev  map[Fingerprint]int
	tomb map[Fingerprint]int
}

// ErrInvalid wraps every structural refusal.
var ErrInvalid = errors.New("invalid device list")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// NewList validates p (every bound and consistency rule of section 6.3) and
// indexes it. iat/exp and the audience are judged by Verify, not here.
func NewList(p Payload) (*List, error) {
	if p.Iss != Issuer {
		return nil, invalid("iss is %q, want %q", p.Iss, Issuer)
	}
	if p.Aud == "" || len(p.Aud) > 253 || !cleanText(p.Aud) {
		return nil, invalid("aud is empty, too long or not clean text")
	}
	if p.Iat <= 0 || p.Exp <= p.Iat {
		return nil, invalid("exp must be greater than iat, both positive")
	}
	if p.Exp-p.Iat > MaxValidityDay*86400 {
		return nil, invalid("validity exceeds %d days", MaxValidityDay)
	}
	if p.Version > MaxVersion {
		return nil, invalid("version must be an integer in [0, 2^53-1]")
	}
	if len(p.Devices) > MaxDevices {
		return nil, invalid("more than %d devices", MaxDevices)
	}
	if len(p.Revoked) > MaxTombstones {
		return nil, invalid("more than %d tombstones", MaxTombstones)
	}
	l := &List{Payload: p, dev: make(map[Fingerprint]int, len(p.Devices)), tomb: make(map[Fingerprint]int, len(p.Revoked))}
	for i := range p.Devices {
		d := &p.Devices[i]
		fp, err := d.Key.Fingerprint()
		if err != nil {
			return nil, invalid("device %d: %v", i, err)
		}
		if _, dup := l.dev[fp]; dup {
			return nil, invalid("device %d: duplicate key %s", i, fp.Short())
		}
		if err := checkDevice(d); err != nil {
			return nil, invalid("device %d (%s): %v", i, fp.Short(), err)
		}
		l.dev[fp] = i
	}
	for i := range p.Revoked {
		t := &p.Revoked[i]
		ref, err := ParseFingerprint(t.Fingerprint)
		if err != nil || !ref.IsFull || t.Fingerprint != ref.Full.Hex() {
			return nil, invalid("tombstone %d: fingerprint is not 64 lower-case hex digits", i)
		}
		if len(t.Reason) > MaxReason || !cleanText(t.Reason) {
			return nil, invalid("tombstone %d: reason is too long or not clean text", i)
		}
		if t.RevokedAt < 0 {
			return nil, invalid("tombstone %d: negative revoked_at", i)
		}
		if _, dup := l.tomb[ref.Full]; dup {
			return nil, invalid("tombstone %d: duplicate fingerprint", i)
		}
		if _, both := l.dev[ref.Full]; both {
			return nil, invalid("tombstone %d: key is both approved and revoked", i)
		}
		l.tomb[ref.Full] = i
	}
	return l, nil
}

func checkDevice(d *Device) error {
	if len(d.Label) > MaxLabel || !cleanText(d.Label) {
		return fmt.Errorf("label is over %d bytes or not clean text", MaxLabel)
	}
	if len(d.ApprovedBy) > MaxApprovedBy || !cleanText(d.ApprovedBy) {
		return fmt.Errorf("approved_by is over %d bytes or not clean text", MaxApprovedBy)
	}
	switch d.Protection {
	case SecureEnclave, TPM, Software:
	default:
		return fmt.Errorf("protection %q is not secure-enclave, tpm or software", d.Protection)
	}
	if d.ApprovedAt < 0 || d.Exp < 0 {
		return errors.New("negative time")
	}
	if len(d.Subjects) > MaxSubjects {
		return fmt.Errorf("more than %d subjects", MaxSubjects)
	}
	seen := make(map[string]bool, len(d.Subjects))
	for _, s := range d.Subjects {
		if err := CheckSubject(s); err != nil {
			return err
		}
		if seen[s] {
			return fmt.Errorf("duplicate subject %q", s)
		}
		seen[s] = true
	}
	return nil
}

// CheckSubject checks the server's subject format, issuer#sub: both parts
// non-empty, no control character, bounded.
func CheckSubject(s string) error {
	if len(s) > MaxSubjectLen || !cleanText(s) {
		return fmt.Errorf("subject %q is too long or not clean text", s)
	}
	i := strings.IndexByte(s, '#')
	if i <= 0 || i == len(s)-1 {
		return fmt.Errorf("subject %q is not issuer#sub", s)
	}
	return nil
}

// cleanText: valid UTF-8, no control characters (C0, DEL, C1).
func cleanText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

// Lookup returns the status of a machine key and its entry (a pointer into
// the list: do not modify it).
func (l *List) Lookup(f Fingerprint) (Status, *Device, *Tombstone) {
	if i, ok := l.dev[f]; ok {
		return Approved, &l.Devices[i], nil
	}
	if i, ok := l.tomb[f]; ok {
		return Revoked, nil, &l.Revoked[i]
	}
	return Unknown, nil, nil
}

// Expired reports whether the list itself has expired at unix time now.
func (l *List) Expired(now int64) bool { return now >= l.Exp }

// Expired reports whether the entry's own exp has passed at unix time now.
func (d *Device) Expired(now int64) bool { return d.Exp != 0 && now >= d.Exp }

// AllowsSubject reports whether an identity (issuer#sub) may use the device:
// always when the entry binds none.
func (d *Device) AllowsSubject(subject string) bool {
	if len(d.Subjects) == 0 {
		return true
	}
	for _, s := range d.Subjects {
		if s == subject {
			return true
		}
	}
	return false
}

// Resolve finds the one fingerprint in the list (approved or revoked) that
// ref names. A short form matching nothing, or more than one key, is an error;
// a full form is returned as given even when unlisted.
func (l *List) Resolve(ref FingerprintRef) (Fingerprint, error) {
	if ref.IsFull {
		return ref.Full, nil
	}
	var found []Fingerprint
	for f := range l.dev {
		if ref.Matches(f) {
			found = append(found, f)
		}
	}
	for f := range l.tomb {
		if ref.Matches(f) {
			found = append(found, f)
		}
	}
	switch len(found) {
	case 0:
		return Fingerprint{}, errors.New("no key in the list has that fingerprint")
	case 1:
		return found[0], nil
	}
	return Fingerprint{}, errors.New("several keys match that short fingerprint")
}

// Newer is the ordering of section 6.6.2: it reports whether candidate may
// replace held, that is (version, iat) of candidate is greater than or equal to
// held's in lexicographic order. A nil held accepts anything.
func Newer(held, candidate *List) bool {
	if held == nil {
		return candidate != nil
	}
	if candidate == nil {
		return false
	}
	if candidate.Version != held.Version {
		return candidate.Version > held.Version
	}
	return candidate.Iat >= held.Iat
}

// SameEntries reports whether two lists carry the same devices and
// tombstones (section 6.6.2: equal versions must).
func SameEntries(a, b *List) bool {
	if len(a.Devices) != len(b.Devices) || len(a.Revoked) != len(b.Revoked) {
		return false
	}
	for f, i := range a.dev {
		j, ok := b.dev[f]
		if !ok || !sameDevice(&a.Devices[i], &b.Devices[j]) {
			return false
		}
	}
	for f, i := range a.tomb {
		j, ok := b.tomb[f]
		if !ok || a.Revoked[i] != b.Revoked[j] {
			return false
		}
	}
	return true
}

func sameDevice(a, b *Device) bool {
	if a.Key != b.Key || a.Label != b.Label || a.Protection != b.Protection ||
		a.ApprovedAt != b.ApprovedAt || a.ApprovedBy != b.ApprovedBy || a.Exp != b.Exp ||
		len(a.Subjects) != len(b.Subjects) {
		return false
	}
	for i := range a.Subjects {
		if a.Subjects[i] != b.Subjects[i] {
			return false
		}
	}
	return true
}

// Narrowing lists what the change from device old to new removes from access
// (section 6.6.6): the reasons a version floor must be raised. Empty when the
// change only widens or keeps access.
func Narrowing(old, new *Device) []string {
	var why []string
	if new.Protection != old.Protection {
		why = append(why, "protection changed")
	}
	if new.Exp != 0 && (old.Exp == 0 || new.Exp < old.Exp) {
		why = append(why, "entry exp shortened")
	}
	if len(old.Subjects) == 0 && len(new.Subjects) > 0 {
		why = append(why, "subjects narrowed from any user")
	} else if len(new.Subjects) > 0 {
		keep := map[string]bool{}
		for _, s := range new.Subjects {
			keep[s] = true
		}
		for _, s := range old.Subjects {
			if !keep[s] {
				why = append(why, "subject removed: "+s)
			}
		}
	}
	return why
}
