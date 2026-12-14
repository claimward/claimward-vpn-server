package devices

import (
	"errors"
	"fmt"
	"time"
)

// DefaultValidity is the recommended list validity (section 6.4).
const DefaultValidity = 30 * 24 * time.Hour

// Result describes a change, for the signing tool to print.
type Result struct {
	Fingerprint Fingerprint
	// Floor is the DEVICE_LIST_MIN_VERSION to set on each server when the
	// change removes or narrows access (section 6.6.6); 0 when none is needed.
	Floor   uint64
	Reasons []string // why Floor is needed
}

// stamp returns the iat and exp of a new list: now, but strictly later than
// the held iat, and validity after it.
func stamp(held *List, now time.Time, validity time.Duration) (iat, exp int64, err error) {
	if validity <= 0 || validity > MaxValidityDay*24*time.Hour {
		return 0, 0, fmt.Errorf("validity must be positive and at most %d days", MaxValidityDay)
	}
	iat = now.Unix()
	if held != nil && iat <= held.Iat {
		iat = held.Iat + 1
	}
	return iat, iat + int64(validity/time.Second), nil
}

// clone copies a payload's slices so that edits do not touch the held list.
func clone(l *List) Payload {
	p := l.Payload
	p.Devices = append([]Device(nil), l.Devices...)
	for i := range p.Devices {
		p.Devices[i].Subjects = append([]string(nil), p.Devices[i].Subjects...)
	}
	p.Revoked = append([]Tombstone(nil), l.Revoked...)
	return p
}

// ApproveParams describe an approval.
type ApproveParams struct {
	Key        JWK
	Label      string
	Protection string
	Subjects   []string // empty: any user (the caller decides, never by accident)
	ApprovedBy string
	Exp        int64 // entry expiry, 0 none
	Reinstate  bool  // allow a tombstoned key back
	Replace    bool  // allow replacing the entry of an approved key
	Now        time.Time
	Validity   time.Duration
}

// Approve returns the payload that adds (or with Replace, replaces) a device
// to held, version incremented. held nil starts a list at version 1.
func Approve(held *List, aud string, a ApproveParams) (Payload, Result, error) {
	fp, err := a.Key.Fingerprint()
	if err != nil {
		return Payload{}, Result{}, err
	}
	res := Result{Fingerprint: fp}
	var p Payload
	var prev *Device
	if held == nil {
		p = Payload{Iss: Issuer, Aud: aud, Version: 1}
	} else {
		p = clone(held)
		p.Version++
		st, d, _ := held.Lookup(fp)
		switch st {
		case Approved:
			if !a.Replace {
				return Payload{}, res, errors.New("this key is already approved; use --replace to change its entry")
			}
			prev = d
		case Revoked:
			if !a.Reinstate {
				return Payload{}, res, errors.New("this key is revoked (tombstoned); use --reinstate to approve it again")
			}
		}
	}
	p.Iat, p.Exp, err = stamp(held, a.Now, a.Validity)
	if err != nil {
		return Payload{}, res, err
	}
	nd := Device{Key: a.Key, Label: a.Label, Protection: a.Protection, Subjects: append([]string{}, a.Subjects...),
		ApprovedAt: a.Now.Unix(), ApprovedBy: a.ApprovedBy, Exp: a.Exp}
	if prev != nil {
		nd.ApprovedAt = prev.ApprovedAt
		if res.Reasons = Narrowing(prev, &nd); len(res.Reasons) > 0 {
			res.Floor = p.Version
		}
		for i := range p.Devices {
			if f, _ := p.Devices[i].Key.Fingerprint(); f == fp {
				p.Devices[i] = nd
			}
		}
	} else {
		p.Devices = append(p.Devices, nd)
		kept := p.Revoked[:0:0]
		for _, t := range p.Revoked {
			if t.Fingerprint != fp.Hex() {
				kept = append(kept, t)
			}
		}
		p.Revoked = kept
	}
	return p, res, nil
}

// Revoke returns the payload that moves fp from approved to revoked (or adds a
// pre-emptive tombstone for an unlisted key), version incremented. It always
// needs a floor.
func Revoke(held *List, fp Fingerprint, reason string, now time.Time, validity time.Duration) (Payload, Result, error) {
	res := Result{Fingerprint: fp}
	if reason == "" {
		return Payload{}, res, errors.New("a reason is required")
	}
	st, _, _ := held.Lookup(fp)
	if st == Revoked {
		return Payload{}, res, errors.New("this key is already revoked")
	}
	p := clone(held)
	p.Version++
	var err error
	if p.Iat, p.Exp, err = stamp(held, now, validity); err != nil {
		return Payload{}, res, err
	}
	kept := p.Devices[:0:0]
	for _, d := range p.Devices {
		if f, _ := d.Key.Fingerprint(); f != fp {
			kept = append(kept, d)
		}
	}
	p.Devices = kept
	p.Revoked = append(p.Revoked, Tombstone{Fingerprint: fp.Hex(), RevokedAt: now.Unix(), Reason: reason})
	res.Floor = p.Version
	if st == Approved {
		res.Reasons = []string{"approved key revoked"}
	} else {
		res.Reasons = []string{"unlisted key tombstoned"}
	}
	return p, res, nil
}

// Renew returns the payload that renews held: the same version and entries, a
// later iat and a new exp (section 6.6.2). It refuses a result whose entries
// differ from held's.
func Renew(held *List, now time.Time, validity time.Duration) (Payload, error) {
	p := clone(held)
	var err error
	if p.Iat, p.Exp, err = stamp(held, now, validity); err != nil {
		return Payload{}, err
	}
	l, err := NewList(p)
	if err != nil {
		return Payload{}, err
	}
	return renewed(held, l, p)
}

// renewed returns p, the payload of l, unless l differs from held in its
// entries or its version, or does not move iat forward.
func renewed(held, l *List, p Payload) (Payload, error) {
	if !SameEntries(held, l) || l.Version != held.Version || !Newer(held, l) {
		return Payload{}, errors.New("renewal would change the entries or move the version")
	}
	return p, nil
}
