package devices

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDisk is the list file and the keys file, replaceable at will.
type fakeDisk struct {
	mu                 sync.Mutex
	list, keys         []byte
	listErr, keysErr   error
	keysRead, listRead int
}

func (d *fakeDisk) readList(string) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.listRead++
	return d.list, d.listErr
}

func (d *fakeDisk) loadKeys(string) ([]ed25519.PublicKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keysRead++
	if d.keysErr != nil {
		return nil, d.keysErr
	}
	return ParseKeys(d.keys)
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type rig struct {
	h    *Holder
	disk *fakeDisk
	log  *logBuf
	now  time.Time
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newRig(t *testing.T, minVersion uint64) *rig {
	t.Helper()
	r := &rig{disk: &fakeDisk{}, log: &logBuf{}, now: t0.Add(time.Hour)}
	r.pub, r.priv = admin(t)
	r.disk.keys = []byte(FormatPublicKey(r.pub) + "\n")
	h, err := NewHolder(HolderConfig{
		ListPath: "/list", KeysPath: "/keys", Audience: aud, MinVersion: minVersion, Refresh: time.Minute,
		Log: slog.New(slog.NewTextHandler(r.log, nil)), Now: func() time.Time { return r.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	h.readList, h.loadKeys = r.disk.readList, r.disk.loadKeys
	r.h = h
	return r
}

// payload is a minimal valid payload: version v, issued at iat, valid for days.
func payload(v uint64, iat time.Time, days int) Payload {
	return Payload{Iss: Issuer, Aud: aud, Iat: iat.Unix(), Exp: iat.Add(time.Duration(days) * 24 * time.Hour).Unix(),
		Version: v, Devices: []Device{}, Revoked: []Tombstone{}}
}

func (r *rig) sign(t *testing.T, p Payload) []byte {
	t.Helper()
	b, err := Sign(p, r.priv)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (r *rig) put(t *testing.T, p Payload) { t.Helper(); r.disk.list = r.sign(t, p) }

func (r *rig) version(t *testing.T) (uint64, State) {
	t.Helper()
	l, st := r.h.Snapshot()
	if l == nil {
		return 0, st
	}
	return l.Version, st
}

func TestHolderStartsUnavailable(t *testing.T) {
	r := newRig(t, 0)
	if l, st := r.h.Snapshot(); l != nil || st != Unavailable || st.String() != "unavailable" {
		t.Errorf("before any Reload: list %v state %v, want nil unavailable", l, st)
	}
	r.disk.listErr = os.ErrNotExist
	if acc, _ := r.h.Reload(); acc {
		t.Error("a missing list was accepted")
	}
	if _, st := r.h.Snapshot(); st != Unavailable {
		t.Errorf("state after a missing list = %v, want unavailable", st)
	}
	if !strings.Contains(r.log.String(), "device list unreadable; keeping the held list") {
		t.Errorf("log lacks the unreadable-list line:\n%s", r.log)
	}
}

func TestHolderAcceptsAndOrders(t *testing.T) {
	r := newRig(t, 0)
	r.put(t, payload(5, t0, 30))
	if acc, _ := r.h.Reload(); !acc {
		t.Fatalf("first list not accepted:\n%s", r.log)
	}
	if v, st := r.version(t); v != 5 || st != Current || st.String() != "current" {
		t.Fatalf("held version %d state %v, want 5 current", v, st)
	}

	// Lower version: refused whatever its iat.
	r.put(t, payload(4, t0.Add(time.Hour), 30))
	if acc, _ := r.h.Reload(); acc {
		t.Error("a lower version replaced the held list")
	}
	if v, _ := r.version(t); v != 5 {
		t.Errorf("held version %d after a rollback, want 5", v)
	}
	if !strings.Contains(r.log.String(), "device list is older than the held one (version, iat); keeping the held list") {
		t.Errorf("log lacks the rollback line:\n%s", r.log)
	}

	// Same version, earlier iat: refused.
	r.put(t, payload(5, t0.Add(-time.Hour), 30))
	if acc, _ := r.h.Reload(); acc {
		t.Error("a same-version list with an earlier iat replaced the held list")
	}

	// Same version, later iat, same entries: a renewal.
	renewed := payload(5, t0.Add(time.Hour), 30)
	r.put(t, renewed)
	if acc, _ := r.h.Reload(); !acc {
		t.Errorf("a renewal (same version, later iat) was not accepted:\n%s", r.log)
	}
	if l, _ := r.h.Snapshot(); l == nil || l.Iat != renewed.Iat {
		t.Errorf("held iat after renewal is not the renewal's")
	}

	// Higher version, earlier iat: accepted, version leads.
	r.put(t, payload(6, t0, 30))
	if acc, _ := r.h.Reload(); !acc {
		t.Errorf("a higher version with an earlier iat was refused:\n%s", r.log)
	}
	if v, _ := r.version(t); v != 6 {
		t.Errorf("held version %d, want 6", v)
	}
}

func TestHolderSameVersionOtherEntries(t *testing.T) {
	r := newRig(t, 0)
	_, j := machine(t)
	p := payload(7, t0, 30)
	r.put(t, p)
	r.h.Reload()

	p2 := payload(7, t0.Add(time.Hour), 30)
	p2.Devices = []Device{{Key: j, Label: "LAB-1", Protection: TPM, Subjects: []string{"https://idp.example.org#alice"},
		ApprovedAt: t0.Unix(), ApprovedBy: "root"}}
	r.put(t, p2)
	if acc, _ := r.h.Reload(); acc {
		t.Error("a list with the held version and other entries was accepted")
	}
	if l, _ := r.h.Snapshot(); l == nil || len(l.Devices) != 0 {
		t.Error("held list changed")
	}
	if !strings.Contains(r.log.String(), "device list has the held version but other entries; keeping the held list") {
		t.Errorf("log lacks the same-version line:\n%s", r.log)
	}
}

func TestHolderFloor(t *testing.T) {
	r := newRig(t, 10)
	r.put(t, payload(9, t0, 30))
	if acc, _ := r.h.Reload(); acc {
		t.Error("a list below the floor was accepted")
	}
	if _, st := r.h.Snapshot(); st != Unavailable {
		t.Errorf("state = %v, want unavailable: a floor above the file's version fails closed", st)
	}
	if !strings.Contains(r.log.String(), "list version is below the floor: 9 < 10") {
		t.Errorf("log lacks the floor refusal:\n%s", r.log)
	}
	r.put(t, payload(10, t0, 30))
	if acc, _ := r.h.Reload(); !acc {
		t.Errorf("a list at the floor was refused:\n%s", r.log)
	}
}

func TestHolderFailedReloadKeepsTheLastGoodList(t *testing.T) {
	r := newRig(t, 0)
	r.put(t, payload(3, t0, 30))
	r.h.Reload()
	good := r.disk.list

	other, otherPriv := admin(t)
	_ = other
	wrongSig, err := Sign(payload(4, t0, 30), otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	wrongAud := payload(4, t0, 30)
	wrongAud.Aud = "other.example.org"
	for _, tc := range []struct {
		name string
		data []byte
		err  error
		want string
	}{
		{"truncated", good[:len(good)/2], nil, "not a compact JWS"},
		{"garbage", []byte("not a list"), nil, "not a compact JWS"},
		{"signed by an unknown key", wrongSig, nil, "no key of the keys file verifies the signature"},
		{"another audience", r.sign(t, wrongAud), nil, `list is for another audience: \"other.example.org\"`}, // slog quotes the err value
		{"unreadable", nil, errors.New("input/output error"), "input/output error"},
	} {
		r.disk.list, r.disk.listErr = tc.data, tc.err
		if acc, _ := r.h.Reload(); acc {
			t.Errorf("%s: accepted", tc.name)
		}
		if v, st := r.version(t); v != 3 || st != Current {
			t.Errorf("%s: held version %d state %v, want 3 current", tc.name, v, st)
		}
		if !strings.Contains(r.log.String(), tc.want) {
			t.Errorf("%s: log lacks %q:\n%s", tc.name, tc.want, r.log)
		}
	}
}

func TestHolderExpiryFailsClosed(t *testing.T) {
	r := newRig(t, 0)
	p := payload(3, t0, 30)
	r.put(t, p)
	r.h.Reload()
	if _, st := r.h.Snapshot(); st != Current {
		t.Fatalf("state = %v, want current", st)
	}
	r.now = time.Unix(p.Exp, 0) // exp itself is already over
	l, st := r.h.Snapshot()
	if l != nil || st != Expired || st.String() != "expired" {
		t.Errorf("at exp: list %v state %v, want nil expired", l, st)
	}
	// The expired file is refused (ErrExpired) and the held one stays unusable.
	if acc, _ := r.h.Reload(); acc {
		t.Error("an expired list was accepted")
	}
	if !strings.Contains(r.log.String(), "the device list has expired: new enrollments are refused until it is re-signed") {
		t.Errorf("log lacks the expiry line:\n%s", r.log)
	}
	// A renewal restores service.
	r.now = t0.Add(time.Hour)
	r.put(t, payload(3, t0.Add(time.Hour), 30))
	r.now = time.Unix(p.Exp, 0)
	if acc, _ := r.h.Reload(); !acc {
		t.Errorf("a renewal of an expired list was refused:\n%s", r.log)
	}
	if _, st := r.h.Snapshot(); st != Current {
		t.Errorf("state after renewal = %v, want current", st)
	}
}

func TestHolderExpiryWarning(t *testing.T) {
	r := newRig(t, 0)
	p := payload(3, t0, 30)
	r.put(t, p)
	r.h.Reload()
	if strings.Contains(r.log.String(), "expires soon") {
		t.Errorf("warned with 30 days left:\n%s", r.log)
	}
	r.now = time.Unix(p.Exp, 0).Add(-6 * 24 * time.Hour)
	r.h.Reload()
	r.h.Reload()
	if n := strings.Count(r.log.String(), "the device list expires soon: re-sign it (claimward-devices sign)"); n != 1 {
		t.Errorf("expiry warning logged %d times, want once:\n%s", n, r.log)
	}
}

func TestHolderKeysFileIsReRead(t *testing.T) {
	r := newRig(t, 0)
	r.put(t, payload(1<<50, t0, 30)) // an absurd version, as a stolen key would plant
	if acc, _ := r.h.Reload(); !acc {
		t.Fatalf("not accepted:\n%s", r.log)
	}

	// The key is removed from the keys file: the list it signed is gone, at once.
	newPub, newPriv := admin(t)
	r.disk.keys = []byte(FormatPublicKey(newPub) + "\n")
	disk := r.disk.list
	r.disk.list = nil
	r.disk.listErr = errors.New("gone")
	if _, dropped := r.h.Reload(); !dropped {
		t.Error("the list signed by a removed key was not reported dropped")
	}
	if l, st := r.h.Snapshot(); l != nil || st != Unavailable {
		t.Errorf("after the key was removed: list %v state %v, want nil unavailable", l, st)
	}
	if !strings.Contains(r.log.String(), "the held device list is no longer verified by the keys file: dropped") {
		t.Errorf("log lacks the dropped line:\n%s", r.log)
	}

	// The old file, still on disk, signed by the removed key, stays refused.
	r.disk.list, r.disk.listErr = disk, nil
	if acc, _ := r.h.Reload(); acc {
		t.Error("the list of a removed key was accepted again")
	}

	// (version, iat) was forgotten: a list of version 1 from the new key is accepted.
	b, err := Sign(payload(1, t0, 30), newPriv)
	if err != nil {
		t.Fatal(err)
	}
	r.disk.list = b
	if acc, _ := r.h.Reload(); !acc {
		t.Errorf("a version-1 list from the new key was refused after the reset:\n%s", r.log)
	}
	if v, _ := r.version(t); v != 1 {
		t.Errorf("held version %d, want 1", v)
	}
}

// Keys added alongside the old one leave the held list alone.
func TestHolderKeyAddedKeepsTheList(t *testing.T) {
	r := newRig(t, 0)
	r.put(t, payload(2, t0, 30))
	r.h.Reload()
	extra, _ := admin(t)
	r.disk.keys = []byte(FormatPublicKey(r.pub) + "\n" + FormatPublicKey(extra) + "\n")
	if _, dropped := r.h.Reload(); dropped {
		t.Error("adding a key dropped the held list")
	}
	if v, st := r.version(t); v != 2 || st != Current {
		t.Errorf("held version %d state %v, want 2 current", v, st)
	}
}

func TestHolderUnreadableKeysKeepThePreviousSet(t *testing.T) {
	r := newRig(t, 0)
	r.put(t, payload(2, t0, 30))
	r.h.Reload()
	r.disk.keysErr = errors.New("permission denied")
	r.put(t, payload(3, t0, 30))
	if acc, _ := r.h.Reload(); !acc {
		t.Errorf("with the keys file unreadable, a list the previous keys verify was refused:\n%s", r.log)
	}
	if !strings.Contains(r.log.String(), "device list keys file unreadable; keeping the previous keys") {
		t.Errorf("log lacks the keys line:\n%s", r.log)
	}
	r.disk.keysErr = nil
	r.h.Reload()
	if !strings.Contains(r.log.String(), "device list keys file readable again") {
		t.Errorf("log lacks the recovery line:\n%s", r.log)
	}
}

func TestHolderNoKeysNoList(t *testing.T) {
	r := newRig(t, 0)
	r.disk.keysErr = errors.New("no such file")
	r.put(t, payload(2, t0, 30))
	if acc, _ := r.h.Reload(); acc {
		t.Error("a list was accepted with no key ever read")
	}
	if _, st := r.h.Snapshot(); st != Unavailable {
		t.Errorf("state = %v, want unavailable", st)
	}
	if r.disk.listRead != 0 {
		t.Error("the list was read although there was no key to verify it")
	}
}

// A quiet run says nothing it need not: the keys are announced once, a clean
// start is not "readable again", and keys that arrive with no list held drop
// nothing.
func TestHolderQuietWhenNothingChanges(t *testing.T) {
	r := newRig(t, 0)
	r.put(t, payload(2, t0, 30))
	r.disk.listErr = nil
	// The first keys are read with a list on disk but none held yet.
	if _, dropped := r.h.Reload(); dropped {
		t.Error("the first keys, with no list held, reported a drop")
	}
	for range 3 {
		r.h.Reload()
	}
	out := r.log.String()
	if n := strings.Count(out, "device list keys changed"); n != 1 {
		t.Errorf("keys announced %d times over 4 reloads of the same keys file, want once:\n%s", n, out)
	}
	if strings.Contains(out, "no longer verified") {
		t.Errorf("a drop was logged with nothing held:\n%s", out)
	}
	if strings.Contains(out, "readable again") {
		t.Errorf("a recovery was logged though nothing had failed:\n%s", out)
	}
}

func TestHolderLogsEachProblemOnce(t *testing.T) {
	r := newRig(t, 0)
	r.disk.listErr = errors.New("boom")
	for range 5 {
		r.h.Reload()
	}
	if n := strings.Count(r.log.String(), "device list unreadable"); n != 1 {
		t.Errorf("the same failure was logged %d times, want once", n)
	}
}

func TestHolderRunReloadsEveryPeriod(t *testing.T) {
	r := newRig(t, 0)
	r.h.cfg.Refresh = 5 * time.Millisecond
	r.put(t, payload(2, t0, 30))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.h.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, st := r.h.Snapshot(); st == Current {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run never loaded the list")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

// OnAccept is how the server sweeps peers (design 6.6.4): it runs after a list
// was accepted, with the new list already in force, and not on a quiet reload.
func TestHolderRunCallsOnAcceptAfterTheListIsInForce(t *testing.T) {
	r := newRig(t, 0)
	r.h.cfg.Refresh = 5 * time.Millisecond
	calls := make(chan State, 100)
	r.h.cfg.OnAccept = func() { _, st := r.h.Snapshot(); calls <- st }
	r.put(t, payload(2, t0, 30))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.h.Run(ctx); close(done) }()
	select {
	case st := <-calls:
		if st != Current {
			t.Errorf("OnAccept ran with the list in state %v", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnAccept never ran")
	}
	time.Sleep(50 * time.Millisecond) // ~10 quiet reloads
	cancel()
	<-done
	if n := len(calls); n != 0 {
		t.Errorf("OnAccept ran %d more times on reloads that changed nothing", n)
	}
}

// After a key is added, a list signed by the added key is accepted: the new set
// replaces the old one, it is not judged "the same".
func TestHolderListSignedByAnAddedKeyIsAccepted(t *testing.T) {
	r := newRig(t, 0)
	r.put(t, payload(2, t0, 30))
	r.h.Reload()
	extra, extraPriv := admin(t)
	r.disk.keys = []byte(FormatPublicKey(r.pub) + "\n" + FormatPublicKey(extra) + "\n")
	r.h.Reload()
	b, err := Sign(payload(3, t0, 30), extraPriv)
	if err != nil {
		t.Fatal(err)
	}
	r.disk.list = b
	if acc, _ := r.h.Reload(); !acc {
		t.Errorf("a list signed by the added key was refused:\n%s", r.log)
	}
	if v, st := r.version(t); v != 3 || st != Current {
		t.Errorf("held version %d state %v, want 3 current", v, st)
	}
}

// A key change asks whether a key still stands behind the held list, not whether
// the list is still valid: an expired list stays held, and with it the
// (version, iat) that a lower list must not undo.
func TestHolderExpiredListSurvivesAKeyChange(t *testing.T) {
	r := newRig(t, 0)
	p := payload(5, t0, 30)
	r.put(t, p)
	r.h.Reload()
	r.now = time.Unix(p.Exp, 0)
	extra, _ := admin(t)
	r.disk.keys = []byte(FormatPublicKey(r.pub) + "\n" + FormatPublicKey(extra) + "\n")
	r.put(t, payload(4, r.now, 30))
	acc, dropped := r.h.Reload()
	if dropped {
		t.Errorf("a key change dropped the expired list:\n%s", r.log)
	}
	if acc {
		t.Error("a list of version 4 replaced the remembered version 5")
	}
	if _, st := r.h.Snapshot(); st != Expired {
		t.Errorf("state = %v, want expired", st)
	}
	if !strings.Contains(r.log.String(), "device list is older than the held one (version, iat); keeping the held list") {
		t.Errorf("log lacks the older-list line:\n%s", r.log)
	}
}

// A clock stepped back more than MaxClockSkew makes the held list's iat look
// future-dated. That says nothing about the keys, so a key change keeps the list.
func TestHolderClockStepBackDoesNotDropTheListOnAKeyChange(t *testing.T) {
	r := newRig(t, 0)
	r.put(t, payload(2, t0, 30))
	r.h.Reload()
	r.now = t0.Add(-5 * time.Minute)
	extra, _ := admin(t)
	r.disk.keys = []byte(FormatPublicKey(r.pub) + "\n" + FormatPublicKey(extra) + "\n")
	if _, dropped := r.h.Reload(); dropped {
		t.Errorf("a key change with the clock stepped back dropped the list:\n%s", r.log)
	}
	if v, st := r.version(t); v != 2 || st != Current {
		t.Errorf("held version %d state %v, want 2 current", v, st)
	}
	if !strings.Contains(r.log.String(), "the held device list could not be re-verified after a keys change: keeping it") {
		t.Errorf("log lacks the re-verification line:\n%s", r.log)
	}
}

// With no list held, a key change has nothing to re-verify and says nothing about it.
func TestHolderKeyChangeWithNoListIsSilent(t *testing.T) {
	r := newRig(t, 0)
	r.disk.listErr = errors.New("not there yet")
	r.h.Reload()
	extra, _ := admin(t)
	r.disk.keys = []byte(FormatPublicKey(r.pub) + "\n" + FormatPublicKey(extra) + "\n")
	r.h.Reload()
	if strings.Contains(r.log.String(), "re-verified") || strings.Contains(r.log.String(), "no longer verified") {
		t.Errorf("a key change with no list held logged a re-verification:\n%s", r.log)
	}
}

// The expiry warning is once per accepted list: a second list accepted near its
// exp warns again.
func TestHolderExpiryWarningRearmsOnAccept(t *testing.T) {
	const warn = "the device list expires soon: re-sign it (claimward-devices sign)"
	r := newRig(t, 0)
	p := payload(1, t0, 30)
	r.put(t, p)
	r.h.Reload()
	r.now = time.Unix(p.Exp, 0).Add(-6 * 24 * time.Hour)
	r.h.Reload()
	r.put(t, payload(2, r.now, 3))
	if acc, _ := r.h.Reload(); !acc {
		t.Fatalf("second list refused:\n%s", r.log)
	}
	if n := strings.Count(r.log.String(), warn); n != 2 {
		t.Errorf("expiry warning logged %d times over two accepted lists, want 2:\n%s", n, r.log)
	}
}

// An expired list is reported once, not at every refresh; a renewal that later
// expires again is reported again.
func TestHolderExpiryIsLoggedOnce(t *testing.T) {
	const gone = "the device list has expired: new enrollments are refused until it is re-signed"
	r := newRig(t, 0)
	p := payload(1, t0, 30)
	r.put(t, p)
	r.h.Reload()
	r.now = time.Unix(p.Exp, 0)
	r.h.Reload()
	r.h.Reload()
	r.h.Reload()
	if n := strings.Count(r.log.String(), gone); n != 1 {
		t.Errorf("expiry logged %d times over three reloads, want once:\n%s", n, r.log)
	}
	p2 := payload(2, r.now, 1)
	r.put(t, p2)
	if acc, _ := r.h.Reload(); !acc {
		t.Fatalf("renewal refused:\n%s", r.log)
	}
	r.now = time.Unix(p2.Exp, 0)
	r.h.Reload()
	if n := strings.Count(r.log.String(), gone); n != 2 {
		t.Errorf("expiry logged %d times over two expiries, want 2:\n%s", n, r.log)
	}
}

func TestNewHolderRefusals(t *testing.T) {
	ok := HolderConfig{ListPath: "/l", KeysPath: "/k", Audience: aud, Refresh: time.Second}
	for _, tc := range []struct {
		name string
		mod  func(*HolderConfig)
		want string
	}{
		{"no list", func(c *HolderConfig) { c.ListPath = "" }, "devices: HolderConfig.ListPath is required"},
		{"no keys", func(c *HolderConfig) { c.KeysPath = "" }, "devices: HolderConfig.KeysPath is required"},
		{"no audience", func(c *HolderConfig) { c.Audience = "" }, "devices: HolderConfig.Audience is required"},
		{"no refresh", func(c *HolderConfig) { c.Refresh = 0 }, "devices: HolderConfig.Refresh must be positive"},
		{"floor too high", func(c *HolderConfig) { c.MinVersion = MaxVersion + 1 }, "devices: HolderConfig.MinVersion is above 2^53-1"},
	} {
		c := ok
		tc.mod(&c)
		if _, err := NewHolder(c); err == nil || err.Error() != tc.want {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	if _, err := NewHolder(ok); err != nil {
		t.Errorf("a complete config was refused: %v", err)
	}
}
