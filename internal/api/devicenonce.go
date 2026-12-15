package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"time"
)

// NonceTTL is how long a device-proof nonce stays valid (design 4.3).
const NonceTTL = 120 * time.Second

// The client library has no nonce helper: the nonce is the server's own, so it
// lives here, in this one file. It is stateless,
//
//	base64url( expiry:8 big-endian unix seconds || HMAC-SHA-256(k, expiry) )
//
// with k random at start and held in memory only: a restart makes every
// outstanding nonce stale, which costs a client one 401 round trip. There is no
// per-nonce memory to flood; replay inside the 120 s window is bounded by what
// the proof is bound to (wg key, bearer hash, htm, htu, iat).
type nonceMint struct {
	key [32]byte
	now func() time.Time
}

var nonceEnc = base64.RawURLEncoding.Strict()

// newNonceMint draws the key from crypto/rand, which since Go 1.24 never
// returns an error (it ends the process if the system source fails), so
// there is none to handle here.
func newNonceMint(now func() time.Time) *nonceMint {
	m := &nonceMint{now: now}
	rand.Read(m.key[:])
	return m
}

func (m *nonceMint) mac(exp []byte) []byte {
	h := hmac.New(sha256.New, m.key[:])
	h.Write(exp)
	return h.Sum(nil)
}

// New is a fresh nonce, valid for NonceTTL.
func (m *nonceMint) New() string {
	var b [8 + sha256.Size]byte
	binary.BigEndian.PutUint64(b[:8], uint64(m.now().Add(NonceTTL).Unix()))
	copy(b[8:], m.mac(b[:8]))
	return nonceEnc.EncodeToString(b[:])
}

// Valid is whether s is a nonce this server minted and that has not run out.
// The comparison is constant time.
func (m *nonceMint) Valid(s string) bool {
	if len(s) != nonceEnc.EncodedLen(8+sha256.Size) {
		return false
	}
	b, err := nonceEnc.DecodeString(s)
	if err != nil || len(b) != 8+sha256.Size {
		return false
	}
	if !hmac.Equal(b[8:], m.mac(b[:8])) {
		return false
	}
	exp := binary.BigEndian.Uint64(b[:8])
	now := m.now().Unix()
	// A nonce expiring further away than the TTL was not minted by us.
	return now >= 0 && exp >= uint64(now) && exp <= uint64(now)+uint64(NonceTTL/time.Second)
}
