package devices

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func fpN(n byte) Fingerprint { var f Fingerprint; f[0] = n; return f }

var tp0 = time.Unix(1_800_000_000, 0)

func TestPendingRecordsAndRefreshes(t *testing.T) {
	p := NewPending(10, 10)
	e := PendingEntry{Fingerprint: fpN(1), Subject: "i#a", Name: "mac", Protection: "software"}
	if err := p.Record(tp0, e); err != nil {
		t.Fatal(err)
	}
	if err := p.Record(tp0.Add(time.Minute), e); err != nil {
		t.Fatal(err)
	}
	l := p.List()
	if len(l) != 1 || l[0].Count != 2 || !l[0].First.Equal(tp0) || !l[0].Last.Equal(tp0.Add(time.Minute)) {
		t.Fatalf("%+v", l)
	}
	// The same key asked for by another subject is another entry.
	e.Subject = "i#b"
	if err := p.Record(tp0, e); err != nil || p.Len() != 2 {
		t.Fatalf("%v %d", err, p.Len())
	}
	if n := p.Delete(fpN(1)); n != 2 || p.Len() != 0 {
		t.Fatalf("deleted %d, left %d", n, p.Len())
	}
}

func TestPendingFullRefusesUntilAnEntryIsOldEnough(t *testing.T) {
	p := NewPending(2, 5)
	for i := byte(1); i <= 2; i++ {
		if err := p.Record(tp0, PendingEntry{Fingerprint: fpN(i), Subject: "i#a"}); err != nil {
			t.Fatal(err)
		}
	}
	err := p.Record(tp0.Add(PendingEvictAfter-time.Second), PendingEntry{Fingerprint: fpN(3), Subject: "i#a"})
	if !errors.Is(err, ErrPendingFull) || p.Len() != 2 {
		t.Fatalf("%v %d", err, p.Len())
	}
	// At one hour the oldest goes.
	if err := p.Record(tp0.Add(PendingEvictAfter), PendingEntry{Fingerprint: fpN(3), Subject: "i#a"}); err != nil || p.Len() != 2 {
		t.Fatalf("%v %d", err, p.Len())
	}
}

func TestPendingPerSubjectCap(t *testing.T) {
	p := NewPending(100, 2)
	for i := byte(1); i <= 2; i++ {
		if err := p.Record(tp0, PendingEntry{Fingerprint: fpN(i), Subject: "i#a"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Record(tp0, PendingEntry{Fingerprint: fpN(3), Subject: "i#a"}); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("%v", err)
	}
	// Somebody else is not held back by a's flood.
	if err := p.Record(tp0, PendingEntry{Fingerprint: fpN(3), Subject: "i#b"}); err != nil {
		t.Fatal(err)
	}
	// a evicts only its own old entry.
	if err := p.Record(tp0.Add(2*time.Hour), PendingEntry{Fingerprint: fpN(4), Subject: "i#a"}); err != nil {
		t.Fatal(err)
	}
	var mineB int
	for _, e := range p.List() {
		if e.Subject == "i#b" {
			mineB++
		}
	}
	if mineB != 1 {
		t.Errorf("b's entry was evicted for a's")
	}
}

func TestPendingExpiresAfterSevenDays(t *testing.T) {
	p := NewPending(5, 5)
	_ = p.Record(tp0, PendingEntry{Fingerprint: fpN(1), Subject: "i#a"})
	_ = p.Record(tp0.Add(PendingTTL-time.Second), PendingEntry{Fingerprint: fpN(2), Subject: "i#a"})
	if p.Len() != 2 {
		t.Fatalf("%d", p.Len())
	}
	_ = p.Record(tp0.Add(PendingTTL), PendingEntry{Fingerprint: fpN(3), Subject: "i#a"})
	if p.Len() != 2 {
		t.Fatalf("%d entries, the 7-day-old one should be gone", p.Len())
	}
}

func TestPendingTextIsCleaned(t *testing.T) {
	long := strings.Repeat("é", 100)
	for _, c := range []struct{ in, want string }{
		{"mac\x00book\n", "macbook"},
		{"a‮b", "ab"},
		{"a b", "ab"},
		{"bad\xffutf", "bad?utf"},
		{"", ""},
		{long, strings.Repeat("é", MaxPendingText/2)},
	} {
		if got := cleanPending(c.in); got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
	p := NewPending(2, 2)
	_ = p.Record(tp0, PendingEntry{Fingerprint: fpN(1), Subject: "i#a", Name: long, OS: "x\x01"})
	if e := p.List()[0]; len(e.Name) > MaxPendingText || e.OS != "x" {
		t.Errorf("%+v", e)
	}
}

func TestPendingSizesAreClampedToOne(t *testing.T) {
	for _, n := range []int{0, -7} {
		p := NewPending(n, n)
		if err := p.Record(tp0, PendingEntry{Fingerprint: fpN(1), Subject: "i#a"}); err != nil {
			t.Fatalf("size %d: first entry refused: %v", n, err)
		}
		if err := p.Record(tp0, PendingEntry{Fingerprint: fpN(2), Subject: "i#b"}); !errors.Is(err, ErrPendingFull) {
			t.Fatalf("size %d: second entry: %v, want ErrPendingFull", n, err)
		}
	}
}

func TestPendingListOrder(t *testing.T) {
	p := NewPending(10, 10)
	// Same first attempt: ordered by fingerprint; a later one comes last.
	for _, c := range []struct {
		fp byte
		at time.Time
	}{{3, tp0}, {1, tp0}, {2, tp0.Add(-time.Second)}, {0, tp0.Add(time.Second)}} {
		if err := p.Record(c.at, PendingEntry{Fingerprint: fpN(c.fp), Subject: "i#a"}); err != nil {
			t.Fatal(err)
		}
	}
	var got []byte
	for _, e := range p.List() {
		got = append(got, e.Fingerprint[0])
	}
	if string(got) != string([]byte{2, 1, 3, 0}) {
		t.Fatalf("order %v, want [2 1 3 0]", got)
	}
}

func TestJWKFromPoint(t *testing.T) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if j, err := JWKFromPoint(k.PublicKey().Bytes()); err != nil || j.Kty != "EC" || j.Crv != "P-256" {
		t.Fatalf("a real point: %+v %v", j, err)
	}
	// Only the prefix byte is wrong, or a byte is missing: refused.
	pre := append([]byte(nil), k.PublicKey().Bytes()...)
	pre[0] = 2
	if _, err := JWKFromPoint(pre); err == nil {
		t.Error("a point with the compressed prefix was accepted")
	}
	if _, err := JWKFromPoint(k.PublicKey().Bytes()[:64]); err == nil {
		t.Error("a 64-byte point was accepted")
	}
	good := make([]byte, 65)
	good[0] = 4
	if _, err := JWKFromPoint(good); err == nil {
		t.Error("an all-zero point is not on the curve")
	}
	for _, bad := range [][]byte{nil, make([]byte, 64), append([]byte{2}, make([]byte, 64)...), make([]byte, 66)} {
		if _, err := JWKFromPoint(bad); err == nil {
			t.Errorf("%d bytes accepted", len(bad))
		}
	}
}

// Bomb: a flood of distinct machines from one subject stores no more than the
// cap, however long it lasts.
func TestPendingFloodIsBounded(t *testing.T) {
	p := NewPending(50, 50)
	refused := 0
	for i := 0; i < 5000; i++ {
		var f Fingerprint
		f[0], f[1] = byte(i), byte(i>>8)
		if err := p.Record(tp0, PendingEntry{Fingerprint: f, Subject: "i#a"}); errors.Is(err, ErrPendingFull) {
			refused++
		}
	}
	if p.Len() != 50 || refused != 4950 {
		t.Fatalf("len %d refused %d", p.Len(), refused)
	}
}
