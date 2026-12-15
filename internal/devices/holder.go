package devices

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// State of the held list as the server sees it now (section 6.4).
type State int

const (
	// Unavailable: no list has been accepted, or the key that signed it was
	// removed (6.6.12). New enrollments answer 503 device_list_unavailable.
	Unavailable State = iota
	// Expired: the held list's own exp has passed. Fail closed, as Unavailable.
	Expired
	// Current: a list is held and has not expired.
	Current
)

func (s State) String() string {
	switch s {
	case Current:
		return "current"
	case Expired:
		return "expired"
	}
	return "unavailable"
}

// ExpiryWarning is how long before a list's exp the log starts to warn (6.4).
const ExpiryWarning = 7 * 24 * time.Hour

// HolderConfig is what a Holder needs; the fields are the server settings of
// section 8.1.
type HolderConfig struct {
	ListPath   string
	KeysPath   string
	Audience   string
	MinVersion uint64        // DEVICE_LIST_MIN_VERSION
	Refresh    time.Duration // DEVICE_LIST_REFRESH
	Log        *slog.Logger
	Now        func() time.Time // nil: time.Now
	// OnAccept, when set, is called by Run after a reload that accepted a list
	// (the sweep of design 6.6.4). Not called for the caller's own first Reload.
	OnAccept func()
}

// Holder keeps the accepted device list of this server and re-reads it. It
// enforces nothing: a caller asks Snapshot and decides.
//
// The rules are section 6.6: a reload that fails in any way keeps the last good
// list (1); a candidate replaces the held list only when (version, iat) is not
// lower (2) and a list of the same version carries the same entries; the keys
// file is re-read at every reload, and a held list that the new key set no
// longer verifies is dropped, its (version, iat) forgotten (12).
type Holder struct {
	cfg HolderConfig

	// Seams for the tests; the real ones read the files with their checks.
	loadKeys func(string) ([]ed25519.PublicKey, error)
	readList func(string) ([]byte, error)

	reload sync.Mutex // one Reload at a time; guards the fields below
	keys   []ed25519.PublicKey
	raw    []byte // the signed bytes of list, for the re-verification at a key change
	// lastKeysErr, lastListErr and lastWarn make the log say a problem once, not
	// every refresh period.
	lastKeysErr, lastListErr string
	// warned and expiredLogged: the expiry messages, once per accepted list.
	warned, expiredLogged bool

	mu   sync.RWMutex
	list *List
}

// NewHolder checks cfg. It reads nothing: call Reload, then Run.
func NewHolder(cfg HolderConfig) (*Holder, error) {
	switch {
	case cfg.ListPath == "":
		return nil, errors.New("devices: HolderConfig.ListPath is required")
	case cfg.KeysPath == "":
		return nil, errors.New("devices: HolderConfig.KeysPath is required")
	case cfg.Audience == "":
		return nil, errors.New("devices: HolderConfig.Audience is required")
	case cfg.Refresh <= 0:
		return nil, errors.New("devices: HolderConfig.Refresh must be positive")
	case cfg.MinVersion > MaxVersion:
		return nil, errors.New("devices: HolderConfig.MinVersion is above 2^53-1")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Holder{cfg: cfg, loadKeys: LoadKeys, readList: ReadList}, nil
}

func (h *Holder) opts(allowExpired bool) Options {
	return Options{Audience: h.cfg.Audience, MinVersion: h.cfg.MinVersion, Now: h.cfg.Now(), AllowExpired: allowExpired}
}

// Snapshot is the held list, immutable, and the state it is in. The list is nil
// unless the state is Current: an expired list is never handed out.
func (h *Holder) Snapshot() (*List, State) {
	h.mu.RLock()
	l := h.list
	h.mu.RUnlock()
	switch {
	case l == nil:
		return nil, Unavailable
	case l.Expired(h.cfg.Now().Unix()):
		return nil, Expired
	}
	return l, Current
}

// Reload reads the keys file, then the list file, once. It never returns an
// error: every failure is logged (once per distinct message) and the last good
// state is kept. The result tells a test, or a caller that sweeps, whether a
// list was accepted by this call and whether the held list was dropped.
func (h *Holder) Reload() (accepted, dropped bool) {
	h.reload.Lock()
	defer h.reload.Unlock()

	dropped = h.reloadKeys()
	accepted = h.reloadList()
	h.warnExpiry()
	return accepted, dropped
}

// reloadKeys re-reads the keys file (6.6.12). It reports whether the held list
// was dropped because the new key set no longer verifies it.
func (h *Holder) reloadKeys() (dropped bool) {
	keys, err := h.loadKeys(h.cfg.KeysPath)
	if err != nil {
		h.complain(&h.lastKeysErr, "device list keys file unreadable; keeping the previous keys", err)
		return false
	}
	h.recover(&h.lastKeysErr, "device list keys file readable again")
	if sameKeys(keys, h.keys) {
		return false
	}
	h.keys = keys
	h.cfg.Log.Info("device list keys changed", "keys", len(keys))
	if h.raw == nil {
		return false
	}
	// AllowExpired: an expired list is judged by its exp, not dropped here; what
	// this asks is only whether a key still stands behind it. Only that answer
	// drops the list: any other refusal (a clock stepped back, say) is about
	// the clock or the settings, not the keys, and the list is kept.
	if _, err := Verify(h.raw, keys, h.opts(true)); err != nil {
		if !errors.Is(err, ErrSignature) {
			h.cfg.Log.Error("the held device list could not be re-verified after a keys change: keeping it", "err", err)
			return false
		}
		h.mu.Lock()
		h.list = nil
		h.mu.Unlock()
		h.raw = nil
		h.cfg.Log.Error("the held device list is no longer verified by the keys file: dropped, new enrollments are refused until a list signed by a current key is read", "err", err)
		return true
	}
	return false
}

// reloadList re-reads the list file and accepts it if it may replace the held
// one. It reports whether it was accepted.
func (h *Holder) reloadList() bool {
	if h.keys == nil {
		h.complain(&h.lastListErr, "device list not read: no verification key yet", errors.New("no keys"))
		return false
	}
	data, err := h.readList(h.cfg.ListPath)
	if err != nil {
		h.complain(&h.lastListErr, "device list unreadable; keeping the held list", err)
		return false
	}
	cand, err := Verify(data, h.keys, h.opts(false))
	if err != nil {
		h.complain(&h.lastListErr, "device list refused; keeping the held list", err)
		return false
	}
	h.mu.RLock()
	held := h.list
	h.mu.RUnlock()
	if !Newer(held, cand) {
		h.complain(&h.lastListErr, "device list is older than the held one (version, iat); keeping the held list",
			fmt.Errorf("version %d iat %d < version %d iat %d", cand.Version, cand.Iat, held.Version, held.Iat))
		return false
	}
	if held != nil && cand.Version == held.Version && !SameEntries(held, cand) {
		h.complain(&h.lastListErr, "device list has the held version but other entries; keeping the held list",
			fmt.Errorf("version %d", cand.Version))
		return false
	}
	h.recover(&h.lastListErr, "device list readable again")
	if held != nil && bytes.Equal(h.raw, data) {
		return false // the same file again: nothing changed
	}
	h.mu.Lock()
	h.list = cand
	h.mu.Unlock()
	h.raw = data
	h.warned = false
	h.expiredLogged = false
	h.cfg.Log.Info("device list accepted", "version", cand.Version, "iat", cand.Iat, "exp", cand.Exp,
		"devices", len(cand.Devices), "revoked", len(cand.Revoked))
	return true
}

// warnExpiry logs once per accepted list when exp is near, and once more when
// it has expired.
func (h *Holder) warnExpiry() {
	h.mu.RLock()
	l := h.list
	h.mu.RUnlock()
	if l == nil {
		return
	}
	now := h.cfg.Now()
	switch {
	case l.Expired(now.Unix()):
		if h.expiredLogged {
			return
		}
		h.expiredLogged = true
		h.cfg.Log.Error("the device list has expired: new enrollments are refused until it is re-signed",
			"version", l.Version, "exp", l.Exp)
	case !h.warned && time.Unix(l.Exp, 0).Sub(now) < ExpiryWarning:
		h.warned = true
		h.cfg.Log.Warn("the device list expires soon: re-sign it (claimward-devices sign)",
			"version", l.Version, "exp", l.Exp)
	}
}

func (h *Holder) complain(last *string, msg string, err error) {
	if *last == err.Error() {
		return
	}
	*last = err.Error()
	h.cfg.Log.Error(msg, "err", err)
}

func (h *Holder) recover(last *string, msg string) {
	if *last == "" {
		return
	}
	*last = ""
	h.cfg.Log.Info(msg)
}

// Run reloads every Refresh until ctx ends. The first Reload is the caller's,
// before it serves.
func (h *Holder) Run(ctx context.Context) {
	t := time.NewTicker(h.cfg.Refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if accepted, _ := h.Reload(); accepted && h.cfg.OnAccept != nil {
				h.cfg.OnAccept()
			}
		}
	}
}

func sameKeys(a, b []ed25519.PublicKey) bool {
	if len(a) != len(b) {
		return false
	}
	have := make(map[string]bool, len(a))
	for _, k := range a {
		have[string(k)] = true
	}
	for _, k := range b {
		if !have[string(k)] {
			return false
		}
	}
	return true
}
