package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/deviceproof"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-server/internal/auth"
	"github.com/claimward/claimward-vpn-server/internal/config"
	"github.com/claimward/claimward-vpn-server/internal/devices"
	"github.com/claimward/claimward-vpn-server/internal/store"
)

const (
	testOrigin = "https://vpn.example.org"
	subAlice   = "https://authn.example.org#sub-alice"
	subBob     = "https://authn.example.org#sub-bob"
)

// machine is a test machine key.
type machine struct{ priv *ecdsa.PrivateKey }

func newMachine(t testing.TB) *machine {
	t.Helper()
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &machine{p}
}

func (m *machine) Public() ([]byte, error) { return m.priv.PublicKey.Bytes() }
func (m *machine) Sign(msg []byte) ([]byte, error) {
	d := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, m.priv, d[:])
}

func (m *machine) fp(t testing.TB) devices.Fingerprint {
	t.Helper()
	pr, err := deviceproof.Parse(m.proof(t, deviceproof.Claims{
		HTM: "POST", HTU: testOrigin + protocol.PathEnroll, IAT: time.Now().Unix(),
		Nonce: "x", WG: "w", ATH: "a", Prot: protocol.ProtectionSoftware,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return devices.Fingerprint(pr.Fingerprint())
}

func (m *machine) proof(t testing.TB, c deviceproof.Claims) string {
	t.Helper()
	s, err := deviceproof.Build(m, c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (m *machine) device(t testing.TB, prot string, subjects []string, exp int64) devices.Device {
	t.Helper()
	pt, _ := m.Public()
	k, err := devices.JWKFromPoint(pt)
	if err != nil {
		t.Fatal(err)
	}
	return devices.Device{Key: k, Label: "t", Protection: prot, Subjects: subjects, ApprovedAt: 1, ApprovedBy: "admin", Exp: exp}
}

// fakeList is a DeviceList whose answer a test sets.
type fakeList struct {
	l  atomic.Pointer[devices.List]
	st atomic.Int32
	// calls counts Snapshot calls; hook, when set, runs first with the count.
	calls atomic.Int32
	hook  func(n int32)
}

func (f *fakeList) Snapshot() (*devices.List, devices.State) {
	n := f.calls.Add(1)
	if f.hook != nil {
		f.hook(n)
	}
	st := devices.State(f.st.Load())
	if st != devices.Current {
		return nil, st
	}
	return f.l.Load(), st
}

func (f *fakeList) set(t testing.TB, devs []devices.Device, revoked ...devices.Fingerprint) {
	t.Helper()
	now := time.Now().Unix()
	p := devices.Payload{Iss: devices.Issuer, Aud: "vpn.example.org", Iat: now - 10, Exp: now + 3600, Version: 1, Devices: devs}
	for _, r := range revoked {
		p.Revoked = append(p.Revoked, devices.Tombstone{Fingerprint: r.Hex(), RevokedAt: now - 5, Reason: "lost"})
	}
	l, err := devices.NewList(p)
	if err != nil {
		t.Fatal(err)
	}
	f.l.Store(l)
	f.st.Store(int32(devices.Current))
}

type devEnv struct {
	s  *Server
	h  http.Handler
	fl *fakeList
}

func newDevEnv(t *testing.T, mode config.DeviceApprovalMode) *devEnv {
	t.Helper()
	s, _ := newServer(t)
	// A device list names people as "<issuer>#<sub>".
	oldAlice, oldBob := people["alice"], people["bob"]
	t.Cleanup(func() { people["alice"], people["bob"] = oldAlice, oldBob })
	people["alice"] = &auth.Claims{Subject: subAlice, Email: "alice@example.org", EmailVerified: true}
	people["bob"] = &auth.Claims{Subject: subBob, Email: "bob@example.org", EmailVerified: true}
	s.cfg.DeviceApproval = mode
	s.cfg.DeviceApprovalOrigin = testOrigin
	s.cfg.DevicePendingMax = 4
	s.cfg.MaxPeersPerMachine = 2
	s.cfg.MaxDevicesPerSubject = 3
	fl := &fakeList{}
	fl.set(t, nil)
	s.UseDevices(fl)
	return &devEnv{s, s.Handler(), fl}
}

func (e *devEnv) nonce() string { return e.s.dev.Load().nonces.New() }

// enroll posts an enrollment as person with an optional proof.
func (e *devEnv) enroll(t *testing.T, person, wgKey, proof string) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(protocol.EnrollRequest{PublicKey: wgKey, Device: protocol.DeviceInfo{Name: "laptop", OS: "macOS"}})
	r := httptest.NewRequest(http.MethodPost, protocol.PathEnroll, strings.NewReader(string(b)))
	r.Header.Set("Authorization", "Bearer "+person)
	r.Header.Set(protocol.HeaderProvider, testProvider)
	if proof != "" {
		r.Header.Set(protocol.HeaderDeviceProof, proof)
	}
	return serve(t, e.h, r)
}

func (e *devEnv) claims(person, wgKey, nonce, prot string) deviceproof.Claims {
	return deviceproof.Claims{
		HTM: "POST", HTU: testOrigin + protocol.PathEnroll, IAT: time.Now().Unix(),
		Nonce: nonce, WG: wgKey, ATH: deviceproof.Ath(person), Prot: prot,
	}
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var v struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	if v.Code != "" {
		return v.Code
	}
	return v.Error
}

func TestDeviceRefusalsInRequiredMode(t *testing.T) {
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	cases := []struct {
		name   string
		setup  func(e *devEnv)
		proof  func(e *devEnv, key string) string
		status int
		code   string
	}{
		{"no proof", func(e *devEnv) {}, func(e *devEnv, k string) string { return "" }, 403, "device_proof_required"},
		{"garbage proof", func(e *devEnv) {}, func(e *devEnv, k string) string { return "not.a.jwt" }, 403, "invalid_device_proof"},
		{"oversize proof", func(e *devEnv) {}, func(e *devEnv, k string) string { return strings.Repeat("a", 2049) }, 403, "invalid_device_proof"},
		{"wrong key in claim", func(e *devEnv) {}, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", newKey(t), e.nonce(), soft))
		}, 403, "invalid_device_proof"},
		{"other bearer", func(e *devEnv) {}, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("bob", k, e.nonce(), soft))
		}, 403, "invalid_device_proof"},
		{"stale nonce", func(e *devEnv) {}, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", k, "AAAA", soft))
		}, 401, "use_device_nonce"},
		{"list down", func(e *devEnv) { e.fl.st.Store(int32(devices.Unavailable)) }, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", k, e.nonce(), soft))
		}, 503, "device_list_unavailable"},
		{"list expired", func(e *devEnv) { e.fl.st.Store(int32(devices.Expired)) }, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", k, e.nonce(), soft))
		}, 503, "device_list_unavailable"},
		{"unknown", func(e *devEnv) {}, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", k, e.nonce(), soft))
		}, 403, "device_not_approved"},
		{"revoked", func(e *devEnv) { e.fl.set(t, nil, m.fp(t)) }, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", k, e.nonce(), soft))
		}, 403, "device_revoked"},
		{"entry expired", func(e *devEnv) {
			e.fl.set(t, []devices.Device{m.device(t, soft, nil, time.Now().Unix()-1)})
		}, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", k, e.nonce(), soft))
		}, 403, "device_not_approved"},
		{"protection mismatch", func(e *devEnv) {
			e.fl.set(t, []devices.Device{m.device(t, protocol.ProtectionTPM, nil, 0)})
		}, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", k, e.nonce(), soft))
		}, 403, "device_protection_mismatch"},
		{"not for identity", func(e *devEnv) {
			e.fl.set(t, []devices.Device{m.device(t, soft, []string{subBob}, 0)})
		}, func(e *devEnv, k string) string {
			return m.proof(t, e.claims("alice", k, e.nonce(), soft))
		}, 403, "device_not_for_identity"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newDevEnv(t, config.DeviceApprovalRequired)
			c.setup(e)
			k := newKey(t)
			w := e.enroll(t, "alice", k, c.proof(e, k))
			if w.Code != c.status || errCode(t, w) != c.code {
				t.Fatalf("got %d %s, want %d %s", w.Code, w.Body, c.status, c.code)
			}
			if (c.status == 401) != (w.Header().Get(protocol.HeaderDeviceNonce) != "") {
				t.Errorf("nonce header %q on %d", w.Header().Get(protocol.HeaderDeviceNonce), w.Code)
			}
			if e.s.store.Get(k) != nil {
				t.Error("a refused enrollment left a peer")
			}
		})
	}
}

func TestDeviceApprovedEnrolls(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	e.fl.set(t, []devices.Device{m.device(t, soft, []string{subAlice}, 0)})
	k := newKey(t)
	w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft)))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w.Header().Get(protocol.HeaderDeviceNonce) == "" {
		t.Error("no fresh nonce on success")
	}
	if p := e.s.store.Get(k); p == nil || p.Machine != m.fp(t).Hex() {
		t.Fatalf("peer %+v", p)
	}
}

func TestDeviceLeaseCappedAtApprovalExp(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	exp := time.Now().Add(10 * time.Minute).Unix()
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, exp)})
	k := newKey(t)
	w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft)))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got := e.s.store.Get(k).LeaseExpiry.Unix(); got != exp {
		t.Errorf("lease %d, want %d", got, exp)
	}
}

func TestDevicePerMachineCap(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
	var keys []string
	for i := 0; i < 2; i++ {
		k := newKey(t)
		keys = append(keys, k)
		if w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft))); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	k := newKey(t)
	w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft)))
	if w.Code != 429 || errCode(t, w) != "too_many_devices" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// A re-enrollment of a key already there takes no second place.
	if w := e.enroll(t, "alice", keys[0], m.proof(t, e.claims("alice", keys[0], e.nonce(), soft))); w.Code != 200 {
		t.Fatalf("re-enroll %d %s", w.Code, w.Body)
	}
}

func TestDevicePendingRecordedAndBounded(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	soft := protocol.ProtectionSoftware
	var first *machine
	for i := 0; i < 3; i++ { // per-subject cap is 3
		m := newMachine(t)
		if first == nil {
			first = m
		}
		k := newKey(t)
		w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft)))
		if w.Code != 403 || errCode(t, w) != "device_not_approved" {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	if n := pendingLen(t, e.s); n != 3 {
		t.Fatalf("pending %d", n)
	}
	// The same machine again does not take a new slot, even at the cap.
	k0 := newKey(t)
	if w := e.enroll(t, "alice", k0, first.proof(t, e.claims("alice", k0, e.nonce(), soft))); w.Code != 403 || errCode(t, w) != "device_not_approved" {
		t.Fatalf("same machine: %d %s", w.Code, w.Body)
	}
	if n := pendingLen(t, e.s); n != 3 {
		t.Fatalf("the same machine took a slot: pending %d", n)
	}
	// A fourth machine of the same subject is refused as flooding.
	m := newMachine(t)
	k := newKey(t)
	w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft)))
	if w.Code != 429 || errCode(t, w) != "too_many_pending" {
		t.Fatalf("flood: %d %s", w.Code, w.Body)
	}
	if n := pendingLen(t, e.s); n != 3 {
		t.Fatalf("pending grew to %d", n)
	}
}

func TestDeviceReportModeNeverRefuses(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalReport)
	soft := protocol.ProtectionSoftware
	// No proof at all: admitted, no machine.
	k := newKey(t)
	if w := e.enroll(t, "alice", k, ""); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if p := e.s.store.Get(k); p.Machine != "" {
		t.Errorf("machine %q without a proof", p.Machine)
	}
	// Unknown machine, stale nonce: admitted, machine set, pending recorded.
	m := newMachine(t)
	k2 := newKey(t)
	if w := e.enroll(t, "alice", k2, m.proof(t, e.claims("alice", k2, "AAAA", soft))); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if p := e.s.store.Get(k2); p.Machine != m.fp(t).Hex() {
		t.Errorf("machine %q", p.Machine)
	}
	if n := pendingLen(t, e.s); n != 1 {
		t.Errorf("pending %d", n)
	}
	// Garbage proof: admitted without machine.
	k3 := newKey(t)
	if w := e.enroll(t, "alice", k3, "junk"); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if e.s.store.Get(k3).Machine != "" {
		t.Error("machine from garbage")
	}
	// Peers without a machine are not counted against any machine's cap
	// (MaxPeersPerMachine is 2 here and two such peers are already stored).
	// Report mode only logs what it would refuse: the log must stay silent.
	var logs bytes.Buffer
	e.s.log = slog.New(slog.NewTextHandler(&logs, nil))
	if w := e.enroll(t, "bob", newKey(t), ""); w.Code != 200 {
		t.Fatalf("a third peer without a proof: %d %s", w.Code, w.Body)
	}
	if strings.Contains(logs.String(), "too_many_devices") {
		t.Errorf("peers without a machine were counted as one machine: %s", logs.String())
	}
	// Sweep and heartbeat remove nothing in report mode.
	e.s.SweepDevices()
	if e.s.store.Get(k2) == nil {
		t.Error("report mode swept a peer")
	}
}

func TestDeviceSweepAndHeartbeat(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
	k := newKey(t)
	if w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft))); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	hb := func() *httptest.ResponseRecorder {
		return call(t, e.h, protocol.PathHeartbeat, "alice", protocol.HeartbeatRequest{PublicKey: k})
	}
	if w := hb(); w.Code != 200 || w.Header().Get(protocol.HeaderDeviceNonce) == "" {
		t.Fatalf("heartbeat %d %s", w.Code, w.Body)
	}
	// A legacy peer (no machine) gets 404 and is removed.
	legacy := newKey(t)
	e.s.cfg.DeviceApproval = config.DeviceApprovalOff
	if w := call(t, e.h, protocol.PathEnroll, "alice", protocol.EnrollRequest{PublicKey: legacy}); w.Code != 200 {
		t.Fatalf("legacy %d", w.Code)
	}
	e.s.cfg.DeviceApproval = config.DeviceApprovalRequired
	if w := call(t, e.h, protocol.PathHeartbeat, "alice", protocol.HeartbeatRequest{PublicKey: legacy}); w.Code != 404 || errCode(t, w) != "not_enrolled" {
		t.Fatalf("legacy heartbeat %d %s", w.Code, w.Body)
	}
	if e.s.store.Get(legacy) != nil {
		t.Error("legacy peer stayed")
	}
	// Revocation: the sweep removes, the heartbeat would too.
	e.fl.set(t, nil, m.fp(t))
	noPanic(t, "sweep of a revoked machine", e.s.SweepDevices)
	if e.s.store.Get(k) != nil {
		t.Fatal("revoked machine's peer survived the sweep")
	}
	// A list that is not Current sweeps nobody.
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
	k2 := newKey(t)
	if w := e.enroll(t, "alice", k2, m.proof(t, e.claims("alice", k2, e.nonce(), soft))); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.fl.st.Store(int32(devices.Expired))
	noPanic(t, "sweep of an expired list", e.s.SweepDevices)
	if e.s.store.Get(k2) == nil {
		t.Fatal("an expired list swept a peer")
	}
	if w := call(t, e.h, protocol.PathHeartbeat, "alice", protocol.HeartbeatRequest{PublicKey: k2}); w.Code != 404 {
		t.Fatalf("heartbeat on an expired list: %d", w.Code)
	}
}

// noPanic fails the test, as an assertion, when f crashes.
func noPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() != nil {
			t.Errorf("%s crashed", what)
		}
	}()
	f()
}

// pendingLen reads the pending store's size; a missing store is a failure
// and -1, not a crash.
func pendingLen(t *testing.T, s *Server) int {
	t.Helper()
	p := s.Pending()
	if p == nil {
		t.Error("no pending store")
		return -1
	}
	return p.Len()
}

// The list can change between the check and the Put: the in-lock decision is
// taken again on the snapshot then in force (design 6.6.5).
func TestDeviceRecheckUnderLockSeesARevocation(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
	e.fl.calls.Store(0)
	e.fl.hook = func(n int32) {
		if n == 2 { // the second look is the one under the lock
			e.fl.set(t, nil, m.fp(t))
		}
	}
	k := newKey(t)
	w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft)))
	if w.Code != 403 || errCode(t, w) != "device_revoked" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if e.s.store.Get(k) != nil {
		t.Error("a peer was stored after the machine was revoked")
	}
}

func TestDevicePeerOK(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
	hexfp := m.fp(t).Hex()
	now := time.Now()
	for _, c := range []struct {
		name    string
		machine string
		subject string
		prot    string
		want    bool
	}{
		{"approved", hexfp, subAlice, soft, true},
		{"empty", "", subAlice, soft, false},
		{"unknown machine", newMachine(t).fp(t).Hex(), subAlice, soft, false},
		{"a byte too many", hexfp + "00", subAlice, soft, false},
		{"a byte missing", hexfp[:len(hexfp)-2], subAlice, soft, false},
		{"not hex", hexfp[:len(hexfp)-1] + "z", subAlice, soft, false},
		{"a class the list no longer holds", hexfp, subAlice, protocol.ProtectionTPM, false},
		{"no class recorded", hexfp, subAlice, "", false},
	} {
		noPanic(t, c.name, func() {
			p := &store.Peer{Machine: c.machine, Subject: c.subject, Prot: c.prot}
			if ok, _ := e.s.peerDeviceOK(p, now); ok != c.want {
				t.Errorf("%s: ok = %v", c.name, ok)
			}
		})
	}
}

// A proof with no nonce, or an empty one, is the bootstrap of design 4.3: the
// client has none yet. Required mode answers 401 and a fresh nonce; report mode
// logs it, admits, and records no machine.
func TestDeviceNonceBootstrap(t *testing.T) {
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	for _, drop := range []string{"missing", "empty"} {
		t.Run("required/"+drop, func(t *testing.T) {
			e := newDevEnv(t, config.DeviceApprovalRequired)
			k := newKey(t)
			w := e.enroll(t, "alice", k, withoutNonce(t, m.proof(t, e.claims("alice", k, "x", soft)), drop))
			if w.Code != 401 || errCode(t, w) != "use_device_nonce" || w.Header().Get(protocol.HeaderDeviceNonce) == "" {
				t.Fatalf("%d %s %v", w.Code, w.Body, w.Header())
			}
			if e.s.store.Get(k) != nil || pendingLen(t, e.s) != 0 {
				t.Error("a nonceless proof left a peer or a pending entry")
			}
		})
		t.Run("report/"+drop, func(t *testing.T) {
			e := newDevEnv(t, config.DeviceApprovalReport)
			var logs bytes.Buffer
			e.s.log = slog.New(slog.NewTextHandler(&logs, nil))
			k := newKey(t)
			w := e.enroll(t, "alice", k, withoutNonce(t, m.proof(t, e.claims("alice", k, "x", soft)), drop))
			if w.Code != 200 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if p := e.s.store.Get(k); p == nil || p.Machine != "" {
				t.Errorf("peer %+v", p)
			}
			if !strings.Contains(logs.String(), "use_device_nonce") {
				t.Errorf("not logged: %s", logs.String())
			}
		})
	}
	// Garbage stays a 403: only a readable claims object without a nonce is the bootstrap.
	e := newDevEnv(t, config.DeviceApprovalRequired)
	// A claims segment that is a complete JSON object followed by a bad
	// character decodes to its prefix with an error: it must not read as nonceless.
	badTail := base64.RawURLEncoding.EncodeToString([]byte(`{"a":123}`)) + "!"
	for _, junk := range []string{"a.!!.c", "a.e30.c.d", "a." + "bm90anNvbg" + ".c", "a." + badTail + ".c"} {
		if w := e.enroll(t, "alice", newKey(t), junk); w.Code != 403 {
			t.Errorf("%q: %d", junk, w.Code)
		}
	}
}

// withoutNonce re-encodes a proof's claims with the nonce member deleted or
// emptied; the signature no longer holds, which is fine: it is never reached.
func withoutNonce(t *testing.T, proof, how string) string {
	t.Helper()
	parts := strings.Split(proof, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if how == "missing" {
		delete(c, "nonce")
	} else {
		c["nonce"] = ""
	}
	raw, _ = json.Marshal(c)
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	return strings.Join(parts, ".")
}

// Report mode learns the machine from every verified proof, also when the list
// is down or the pending store is full (design 8.1).
func TestDeviceReportModeCollectsWhateverVerified(t *testing.T) {
	soft := protocol.ProtectionSoftware
	e := newDevEnv(t, config.DeviceApprovalReport)
	e.fl.st.Store(int32(devices.Unavailable))
	m := newMachine(t)
	k := newKey(t)
	if w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft))); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if p := e.s.store.Get(k); p.Machine != m.fp(t).Hex() {
		t.Errorf("list down: machine %q", p.Machine)
	}
	if n := pendingLen(t, e.s); n != 1 {
		t.Errorf("list down: pending %d, want the fingerprint collected", n)
	}
	// Pending full (4 in all): admitted all the same, machine kept.
	e = newDevEnv(t, config.DeviceApprovalReport)
	for i, who := range []string{"alice", "alice", "alice", "bob", "bob"} {
		mi := newMachine(t)
		ki := newKey(t)
		if w := e.enroll(t, who, ki, mi.proof(t, e.claims(who, ki, e.nonce(), soft))); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if p := e.s.store.Get(ki); p.Machine != mi.fp(t).Hex() {
			t.Errorf("enrollment %d: machine %q", i, p.Machine)
		}
	}
	if n := pendingLen(t, e.s); n != 4 {
		t.Errorf("pending %d, want 4", n)
	}
}

// A protection class narrowed in the list is a narrowed approval: heartbeat
// and sweep agree (design 6.6.3, 6.6.6).
func TestDeviceProtectionNarrowedRemovesThePeer(t *testing.T) {
	soft := protocol.ProtectionSoftware
	for _, via := range []string{"heartbeat", "sweep"} {
		t.Run(via, func(t *testing.T) {
			e := newDevEnv(t, config.DeviceApprovalRequired)
			m := newMachine(t)
			e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
			k := newKey(t)
			if w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft))); w.Code != 200 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if p := e.s.store.Get(k); p.Prot != soft {
				t.Fatalf("prot %q", p.Prot)
			}
			e.fl.set(t, []devices.Device{m.device(t, protocol.ProtectionTPM, nil, 0)})
			if via == "sweep" {
				e.s.SweepDevices()
			} else if w := call(t, e.h, protocol.PathHeartbeat, "alice", protocol.HeartbeatRequest{PublicKey: k}); w.Code != 404 {
				t.Fatalf("heartbeat %d %s", w.Code, w.Body)
			}
			if e.s.store.Get(k) != nil {
				t.Error("a peer of a narrowed class stayed")
			}
		})
	}
}

// The heartbeat judges the peer, then judges again what is stored under the
// lock: a key that re-enrolled on an approved machine in between stays.
func TestDeviceHeartbeatRejudgesUnderTheLock(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
	k := newKey(t)
	if w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft))); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	good := e.fl.l.Load()
	e.fl.set(t, nil) // the first look: not approved
	e.fl.calls.Store(0)
	e.fl.hook = func(n int32) {
		if n == 2 { // the look under the lock: approved again
			e.fl.l.Store(good)
		}
	}
	if w := call(t, e.h, protocol.PathHeartbeat, "alice", protocol.HeartbeatRequest{PublicKey: k}); w.Code != 404 {
		t.Fatalf("heartbeat %d %s", w.Code, w.Body)
	}
	if e.s.store.Get(k) == nil {
		t.Error("a peer approved under the lock was dropped on a stale verdict")
	}
}

// One snapshot judges the whole sweep: a list that lapses after the first look
// removes nobody.
func TestDeviceSweepUsesOneSnapshot(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalRequired)
	m := newMachine(t)
	soft := protocol.ProtectionSoftware
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
	var keys []string
	for i := 0; i < 2; i++ {
		k := newKey(t)
		keys = append(keys, k)
		if w := e.enroll(t, "alice", k, m.proof(t, e.claims("alice", k, e.nonce(), soft))); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	e.fl.calls.Store(0)
	e.fl.hook = func(n int32) {
		if n >= 2 {
			e.fl.st.Store(int32(devices.Expired))
		}
	}
	e.s.SweepDevices()
	if n := e.fl.calls.Load(); n != 1 {
		t.Errorf("the sweep looked at the list %d times", n)
	}
	for _, k := range keys {
		if e.s.store.Get(k) == nil {
			t.Error("a peer was swept on a list that was in force at the sweep's snapshot")
		}
	}
}

func TestDevicePeerAllowed(t *testing.T) {
	soft := protocol.ProtectionSoftware
	m := newMachine(t)
	p := &store.Peer{Machine: m.fp(t).Hex(), Subject: subAlice, Prot: soft}
	for _, mode := range []config.DeviceApprovalMode{config.DeviceApprovalOff, config.DeviceApprovalReport} {
		e := newDevEnv(t, mode)
		if !e.s.PeerAllowed(&store.Peer{}) {
			t.Errorf("%q: a peer was refused outside required mode", mode)
		}
	}
	e := newDevEnv(t, config.DeviceApprovalRequired)
	if e.s.PeerAllowed(p) {
		t.Error("an unapproved machine was allowed")
	}
	e.fl.set(t, []devices.Device{m.device(t, soft, nil, 0)})
	if !e.s.PeerAllowed(p) {
		t.Error("an approved machine was refused")
	}
}

// Before UseDevices has run (the list's first reload can land first) nothing
// may panic and nobody is removed.
func TestDeviceCallsBeforeUseDevices(t *testing.T) {
	s, _ := newServer(t)
	s.cfg.DeviceApproval = config.DeviceApprovalRequired
	noPanic(t, "SweepDevices", s.SweepDevices)
	noPanic(t, "Pending", func() {
		if s.Pending() != nil {
			t.Error("a pending store before UseDevices")
		}
	})
	noPanic(t, "peerDeviceOK", func() {
		if ok, _ := s.peerDeviceOK(&store.Peer{Machine: strings.Repeat("ab", 32)}, time.Now()); ok {
			t.Error("a peer was approved with no list")
		}
	})
}

func TestDeviceDiscoveryMember(t *testing.T) {
	for mode, want := range map[config.DeviceApprovalMode]string{
		config.DeviceApprovalOff: "", config.DeviceApprovalReport: "report", config.DeviceApprovalRequired: "required",
	} {
		e := newDevEnv(t, mode)
		w := get(t, e.h, protocol.PathWellKnownConfiguration, "")
		var doc protocol.Configuration
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		switch {
		case want == "" && doc.DeviceApproval != nil:
			t.Errorf("%q: member present", mode)
		case want != "" && (doc.DeviceApproval == nil || doc.DeviceApproval.Mode != want || len(doc.DeviceApproval.Alg) != 1 || doc.DeviceApproval.Alg[0] != "ES256"):
			t.Errorf("%q: %+v", mode, doc.DeviceApproval)
		}
	}
}

// Off is today's behaviour: the header is ignored, nothing is read.
func TestDeviceOffIgnoresProofAndAddsNoHeader(t *testing.T) {
	s, _ := newServer(t)
	h := s.Handler()
	k := newKey(t)
	b, _ := json.Marshal(protocol.EnrollRequest{PublicKey: k})
	r := httptest.NewRequest(http.MethodPost, protocol.PathEnroll, strings.NewReader(string(b)))
	r.Header.Set("Authorization", "Bearer alice")
	r.Header.Set(protocol.HeaderProvider, testProvider)
	r.Header.Set(protocol.HeaderDeviceProof, "junk")
	w := serve(t, h, r)
	if w.Code != 200 || w.Header().Get(protocol.HeaderDeviceNonce) != "" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	if s.store.Get(k).Machine != "" {
		t.Error("machine set in off mode")
	}
	s.SweepDevices() // nil-tolerant, a no-op
}

func TestDeviceOffCostsNothing(t *testing.T) {
	e := newDevEnv(t, config.DeviceApprovalOff)
	k := newKey(t)
	if w := call(t, e.h, protocol.PathEnroll, "alice", protocol.EnrollRequest{PublicKey: k}); w.Code != 200 || w.Header().Get(protocol.HeaderDeviceNonce) != "" {
		t.Fatalf("enroll %d %v", w.Code, w.Header())
	}
	if w := call(t, e.h, protocol.PathHeartbeat, "alice", protocol.HeartbeatRequest{PublicKey: k}); w.Code != 200 || w.Header().Get(protocol.HeaderDeviceNonce) != "" {
		t.Fatalf("heartbeat %d %v", w.Code, w.Header())
	}
	// Off never reads the list, and its rules allocate nothing.
	if n := e.fl.calls.Load(); n != 0 {
		t.Errorf("off mode read the list %d times", n)
	}
	p := e.s.store.Get(k)
	if n := testing.AllocsPerRun(100, func() {
		if e.s.deviceMode() != config.DeviceApprovalOff || !e.s.PeerAllowed(p) {
			t.Fatal("mode")
		}
		e.s.SweepDevices()
	}); n != 0 {
		t.Errorf("%v allocations", n)
	}
	if e.fl.calls.Load() != 0 {
		t.Error("the sweep or the gate read the list in off mode")
	}
}

func TestRequiredWithoutHolderFailsClosed(t *testing.T) {
	s, _ := newServer(t)
	s.cfg.DeviceApproval = config.DeviceApprovalRequired
	s.cfg.DeviceApprovalOrigin = testOrigin
	w := call(t, s.Handler(), protocol.PathEnroll, "alice", protocol.EnrollRequest{PublicKey: newKey(t)})
	if w.Code != 503 || errCode(t, w) != "device_list_unavailable" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestNonce(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cur := now
	nm := newNonceMint(func() time.Time { return cur })
	n := nm.New()
	if !nm.Valid(n) {
		t.Fatal("fresh nonce refused")
	}
	cur = now.Add(120 * time.Second)
	if !nm.Valid(n) {
		t.Fatal("nonce at its last second refused")
	}
	cur = now.Add(121 * time.Second)
	if nm.Valid(n) {
		t.Fatal("expired nonce accepted")
	}
	cur = now
	for _, bad := range []string{"", "AAAA", n[:len(n)-1], n + "A", strings.ToUpper(n), strings.Repeat("A", 4096)} {
		noPanic(t, "Valid", func() {
			if bad != n && nm.Valid(bad) {
				t.Errorf("%q accepted", bad)
			}
		})
	}
	// Another server's nonce, and a nonce dated in the far future.
	other := newNonceMint(func() time.Time { return cur })
	if nm.Valid(other.New()) {
		t.Error("foreign nonce accepted")
	}
	cur = now.Add(-time.Hour)
	if nm.Valid(n) {
		t.Error("a nonce from the future was accepted")
	}
}

// Bomb: an enrollment body far over the 64 KiB bound is refused before any
// device work, and so is a header far over the proof bound.
func TestDeviceOversizeInputsAreRefused(t *testing.T) {
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(512 << 20))
	e := newDevEnv(t, config.DeviceApprovalRequired)
	big := `{"public_key":"` + aliceKey + `","device":{"name":"` + strings.Repeat("a", 1<<20) + `"}}`
	r := httptest.NewRequest(http.MethodPost, protocol.PathEnroll, strings.NewReader(big))
	r.Header.Set("Authorization", "Bearer alice")
	r.Header.Set(protocol.HeaderProvider, testProvider)
	if w := serve(t, e.h, r); w.Code < 400 || w.Code >= 500 {
		t.Errorf("oversize body: %d", w.Code)
	}
	k := newKey(t)
	if w := e.enroll(t, "alice", k, strings.Repeat("a", 1<<20)); w.Code != 403 || errCode(t, w) != "invalid_device_proof" {
		t.Errorf("oversize header: %d %s", w.Code, w.Body)
	}
	if pendingLen(t, e.s) != 0 {
		t.Error("oversize input recorded a pending request")
	}
}

func FuzzDeviceProofHeader(f *testing.F) {
	m := newMachine(f)
	good := m.proof(f, deviceproof.Claims{HTM: "POST", HTU: testOrigin + protocol.PathEnroll, IAT: time.Now().Unix(), Nonce: "n", WG: "w", ATH: "a", Prot: "software"})
	f.Add(good)
	f.Add("")
	f.Add("a.b.c")
	f.Add(strings.Repeat(".", 3000))
	s, _ := newServer(f)
	s.cfg.DeviceApproval = config.DeviceApprovalRequired
	s.cfg.DeviceApprovalOrigin = testOrigin
	fl := &fakeList{}
	fl.set(f, nil)
	s.UseDevices(fl)
	h := s.Handler()
	f.Fuzz(func(t *testing.T, hdr string) {
		if strings.ContainsAny(hdr, "\r\n\x00") {
			t.Skip()
		}
		b := `{"public_key":"` + aliceKey + `"}`
		r := httptest.NewRequest(http.MethodPost, protocol.PathEnroll, strings.NewReader(b))
		r.Header.Set("Authorization", "Bearer alice")
		r.Header.Set(protocol.HeaderProvider, testProvider)
		r.Header.Set(protocol.HeaderDeviceProof, hdr)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		// The list is in force, so not even a 503 is a legitimate answer.
		if w.Code == 200 || w.Code >= 500 {
			t.Fatalf("a junk proof got %d", w.Code)
		}
	})
}
