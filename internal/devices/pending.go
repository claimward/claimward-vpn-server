package devices

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Pending requests are attacker-reachable memory (design 5): only an
// authenticated, registered tenant member whose proof verified can create one,
// and the store is bounded in total and per subject.
const (
	// PendingEvictAfter is how old an entry must be before a full store may
	// evict it to make room (design 6.6.7).
	PendingEvictAfter = time.Hour
	// PendingTTL is when an entry vanishes by itself (design 5).
	PendingTTL = 7 * 24 * time.Hour
	// MaxPendingText caps the attacker-chosen device name and OS, in bytes.
	MaxPendingText = 64
)

// ErrPendingFull is returned by Pending.Record when nothing can be stored:
// the answer is 429 too_many_pending.
var ErrPendingFull = errors.New("devices: pending store is full")

// PendingEntry is one machine key asking for approval, by one subject.
type PendingEntry struct {
	Fingerprint Fingerprint
	Key         JWK
	Protection  string // as declared in the proof
	Name, OS    string // chosen by the requester: proves nothing, escape on display
	Subject     string // authenticated
	Email       string
	First, Last time.Time
	Count       int
}

type pendingKey struct {
	fp      Fingerprint
	subject string
}

// Pending is the bounded store of approval requests. It is safe for
// concurrent use and vanishes at restart (design 5).
type Pending struct {
	mu         sync.Mutex
	max        int // total
	perSubject int
	m          map[pendingKey]*PendingEntry
}

// NewPending returns a store of at most max entries, at most perSubject of
// them per subject. Both are clamped to at least 1.
func NewPending(max, perSubject int) *Pending {
	return &Pending{max: max64(max), perSubject: max64(perSubject), m: map[pendingKey]*PendingEntry{}}
}

func max64(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

// Record notes an attempt of fingerprint e.Fingerprint by e.Subject at now. A
// known (fingerprint, subject) is refreshed; a new one takes a slot, evicting
// the oldest entry older than PendingEvictAfter when the store or the subject
// is full; with nothing to evict the answer is ErrPendingFull and nothing is
// stored. Name and OS are sanitised and length-capped here.
func (p *Pending) Record(now time.Time, e PendingEntry) error {
	e.Name, e.OS = cleanPending(e.Name), cleanPending(e.OS)
	k := pendingKey{e.Fingerprint, e.Subject}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expire(now)
	if cur, ok := p.m[k]; ok {
		cur.Last, cur.Count = now, cur.Count+1
		cur.Name, cur.OS, cur.Protection, cur.Email = e.Name, e.OS, e.Protection, e.Email
		return nil
	}
	mine := 0
	for kk := range p.m {
		if kk.subject == e.Subject {
			mine++
		}
	}
	if mine >= p.perSubject && !p.evictOldest(now, e.Subject, true) {
		return ErrPendingFull
	}
	if len(p.m) >= p.max && !p.evictOldest(now, "", false) {
		return ErrPendingFull
	}
	e.First, e.Last, e.Count = now, now, 1
	p.m[k] = &e
	return nil
}

// expire drops what is older than PendingTTL. Caller holds mu.
func (p *Pending) expire(now time.Time) {
	for k, e := range p.m {
		if now.Sub(e.Last) >= PendingTTL {
			delete(p.m, k)
		}
	}
}

// evictOldest removes the entry with the oldest Last that is older than
// PendingEvictAfter, among a subject's entries or all. Caller holds mu.
func (p *Pending) evictOldest(now time.Time, subject string, onlySubject bool) bool {
	var (
		oldest pendingKey
		at     time.Time
		found  bool
	)
	for k, e := range p.m {
		if onlySubject && k.subject != subject {
			continue
		}
		if now.Sub(e.Last) < PendingEvictAfter {
			continue
		}
		if !found || e.Last.Before(at) {
			oldest, at, found = k, e.Last, true
		}
	}
	if found {
		delete(p.m, oldest)
	}
	return found
}

// List is a copy of the entries, oldest first attempt first.
func (p *Pending) List() []PendingEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]PendingEntry, 0, len(p.m))
	for _, e := range p.m {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].First.Equal(out[j].First) {
			return out[i].First.Before(out[j].First)
		}
		return out[i].Fingerprint.Hex() < out[j].Fingerprint.Hex()
	})
	return out
}

// Len is the number of entries.
func (p *Pending) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.m)
}

// Delete discards every entry of a fingerprint and reports how many.
func (p *Pending) Delete(f Fingerprint) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for k := range p.m {
		if k.fp == f {
			delete(p.m, k)
			n++
		}
	}
	return n
}

// JWKFromPoint is the JWK of a 65-byte uncompressed P-256 point, checked on
// the curve.
func JWKFromPoint(point []byte) (JWK, error) {
	if len(point) != 65 || point[0] != 4 {
		return JWK{}, errors.New("devices: not an uncompressed P-256 point")
	}
	k := JWK{Kty: "EC", Crv: "P-256", X: rawURL.EncodeToString(point[1:33]), Y: rawURL.EncodeToString(point[33:])}
	if err := k.Validate(); err != nil {
		return JWK{}, err
	}
	return k, nil
}

// cleanPending makes attacker-chosen text safe to store and show: valid
// UTF-8, no control or format character, at most MaxPendingText bytes.
func cleanPending(s string) string {
	s = strings.ToValidUTF8(s, "?")
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > MaxPendingText {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
