package api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/deviceproof"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-server/internal/auth"
	"github.com/claimward/claimward-vpn-server/internal/config"
	"github.com/claimward/claimward-vpn-server/internal/devices"
	"github.com/claimward/claimward-vpn-server/internal/store"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Device approval, server side (design sections 4, 6.6, 8). Three modes:
//
//	off       today's behaviour: the proof header is ignored and nothing here
//	          reads a list, a clock or a nonce.
//	report    a proof, when sent, is verified (without nonce enforcement) and
//	          every refusal "required" would have made is logged; a machine
//	          unknown to the list is recorded as pending; nobody is refused,
//	          nothing is swept.
//	required  enforced: the error table of design 8.3.

// DeviceList is what enforcement reads: an immutable snapshot of the approved
// list and the state it is in. *devices.Holder is one.
type DeviceList interface {
	Snapshot() (*devices.List, devices.State)
}

// deviceState is everything device approval needs beyond the config. It is
// swapped in whole (UseDevices) so a request never sees half of it.
type deviceState struct {
	list    DeviceList
	pending *devices.Pending
	nonces  *nonceMint
	now     func() time.Time
}

// UseDevices turns the approved-machine list on for the modes that read it. The
// mode itself is the DEVICE_APPROVAL setting; a mode other than off with no
// list given fails closed (503 device_list_unavailable).
func (s *Server) UseDevices(l DeviceList) {
	now := time.Now
	s.dev.Store(&deviceState{
		list:    l,
		pending: devices.NewPending(s.cfg.DevicePendingMax, s.maxDevices()),
		nonces:  newNonceMint(now),
		now:     now,
	})
}

// Pending is the store of approval requests (for the admin API, S4); nil when
// UseDevices was not called.
func (s *Server) Pending() *devices.Pending {
	if d := s.dev.Load(); d != nil {
		return d.pending
	}
	return nil
}

// deviceMode is the setting, with anything unknown read as off.
func (s *Server) deviceMode() config.DeviceApprovalMode {
	switch m := s.cfg.DeviceApproval; m {
	case config.DeviceApprovalReport, config.DeviceApprovalRequired:
		return m
	}
	return config.DeviceApprovalOff
}

// refusal is one row of the error table (design 8.3).
type refusal struct {
	status int
	code   string
	msg    string
}

func (r *refusal) write(w http.ResponseWriter) { writeErr(w, r.status, r.code, r.msg) }

var (
	errProofRequired = &refusal{http.StatusForbidden, protocol.ErrDeviceProofRequired, "this server requires a device proof"}
	errInvalidProof  = &refusal{http.StatusForbidden, protocol.ErrInvalidDeviceProof, "the device proof is not valid"}
	errUseNonce      = &refusal{http.StatusUnauthorized, protocol.ErrUseDeviceNonce, "sign the proof again with the nonce in the response header"}
	errNotApproved   = &refusal{http.StatusForbidden, protocol.ErrDeviceNotApproved, "this device is not approved yet; ask an administrator"}
	errRevoked       = &refusal{http.StatusForbidden, protocol.ErrDeviceRevoked, "this device has been revoked"}
	errNotForUser    = &refusal{http.StatusForbidden, protocol.ErrDeviceNotForIdentity, "this device is approved for other users"}
	errProtMismatch  = &refusal{http.StatusForbidden, protocol.ErrDeviceProtMismatch, "the device's key protection is not the approved one"}
	errTooPending    = &refusal{http.StatusTooManyRequests, protocol.ErrTooManyPending, "too many approval requests are waiting; try again later"}
	errTooManyPeers  = &refusal{http.StatusTooManyRequests, protocol.ErrTooManyDevices, "this machine already has the maximum number of enrolled devices"}
	errListDown      = &refusal{http.StatusServiceUnavailable, protocol.ErrDeviceListUnavailable, "the approved-device list is not available"}
)

// deviceCheck is what a verified proof established.
type deviceCheck struct {
	fp      devices.Fingerprint
	machine string // hex of fp; empty until a proof verified
	prot    string
	exp     int64 // the list entry's exp, 0 none
	d       *deviceState
}

// checkDevice runs the checks of design 8.2 that need no lock: the proof, the
// nonce, the list. In report mode (required false) the nonce is not enforced
// and the caller only logs the refusal it returns; dc says how far it got.
func (s *Server) checkDevice(r *http.Request, claims *auth.Claims, req *protocol.EnrollRequest, required bool) (dc deviceCheck, ref *refusal) {
	d := s.dev.Load()
	if d == nil {
		return dc, errListDown
	}
	dc.d = d
	hs := r.Header.Values(protocol.HeaderDeviceProof)
	switch {
	case len(hs) == 0:
		return dc, errProofRequired
	case len(hs) > 1 || len(hs[0]) > protocol.DeviceProofMaxBytes:
		return dc, errInvalidProof
	}
	now := d.now()
	// A client with no nonce yet signs a proof without one (or with an empty
	// one); the library cannot parse that, so it is told apart here and answered
	// as design 4.3 says: 401 and a fresh nonce.
	if noNonce(hs[0]) {
		return dc, errUseNonce
	}
	p, err := deviceproof.Parse(hs[0])
	if err != nil || !deviceproof.ValidProtection(p.Claims.Prot) {
		return dc, errInvalidProof
	}
	if err := p.Check(deviceproof.Expect{
		Method: http.MethodPost,
		URL:    strings.TrimSuffix(s.cfg.DeviceApprovalOrigin, "/") + protocol.PathEnroll,
		WG:     req.PublicKey,
		Bearer: bearerToken(r),
		Now:    now,
	}); err != nil {
		return dc, errInvalidProof
	}
	dc.fp = devices.Fingerprint(p.Fingerprint())
	dc.machine, dc.prot = dc.fp.Hex(), p.Claims.Prot
	if required && !d.nonces.Valid(p.Claims.Nonce) {
		return dc, errUseNonce
	}
	list, st := d.list.Snapshot()
	ref, unknown, exp := decide(list, st, dc.fp, dc.prot, claims.Subject, now)
	dc.exp = exp
	// Report mode collects every fingerprint in use (design 8.1), also while no
	// list is in force: that is the natural roll-out, before the first list.
	if !required && ref == errListDown {
		unknown = true
	}
	if unknown {
		// Only an identity already admitted, holding a key it proved, costs a
		// slot (design 5).
		key, kerr := devices.JWKFromPoint(p.Point)
		if kerr == nil {
			kerr = d.pending.Record(now, devices.PendingEntry{
				Fingerprint: dc.fp, Key: key, Protection: dc.prot,
				Name: req.Device.Name, OS: req.Device.OS,
				Subject: claims.Subject, Email: claims.Email,
			})
		}
		if errors.Is(kerr, devices.ErrPendingFull) {
			return dc, errTooPending
		}
	}
	return dc, ref
}

// noNonce is whether a proof's claims have no nonce member, or an empty one:
// the only case the library's Parse refuses that design 4.3 answers with 401.
// Anything it cannot read as a JSON object is left to Parse (403).
func noNonce(proof string) bool {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var c struct {
		Nonce *string `json:"nonce"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return false
	}
	return c.Nonce == nil || *c.Nonce == ""
}

// decide is the list's answer for a verified machine key, in the order of
// design 8.2: list available, approved and not revoked, protection, subject.
// unknown says the key is to be recorded as pending.
func decide(list *devices.List, st devices.State, fp devices.Fingerprint, prot, subject string, now time.Time) (ref *refusal, unknown bool, exp int64) {
	if st != devices.Current || list == nil {
		return errListDown, false, 0
	}
	status, dev, _ := list.Lookup(fp)
	switch status {
	case devices.Revoked:
		return errRevoked, false, 0
	case devices.Approved:
		if !dev.Expired(now.Unix()) {
			switch {
			case dev.Protection != prot:
				return errProtMismatch, false, 0
			case !dev.AllowsSubject(subject):
				return errNotForUser, false, 0
			}
			return nil, false, dev.Exp
		}
	}
	return errNotApproved, true, 0
}

// recheckDevice is design 6.6.5, under mu: the list decision again on the
// snapshot in force now (a revocation or a reload between the check and the
// Put must not be missed), then the per-machine cap. In report mode only the
// cap is looked at, and only to be logged by the caller.
func (s *Server) recheckDevice(mode config.DeviceApprovalMode, dc *deviceCheck, claims *auth.Claims, key string) *refusal {
	d := dc.d // set by checkDevice, which found the state in force
	if dc.machine == "" {
		return nil
	}
	if mode == config.DeviceApprovalRequired {
		list, st := d.list.Snapshot()
		ref, _, exp := decide(list, st, dc.fp, dc.prot, claims.Subject, d.now())
		if ref != nil {
			return ref
		}
		dc.exp = exp
	}
	if s.machinesOf(dc.machine, key) >= s.maxPerMachine() {
		return errTooManyPeers
	}
	return nil
}

// machinesOf counts the peers enrolled from a machine, not counting key (a
// re-enrollment of the same key does not take a second place). Caller holds mu.
func (s *Server) machinesOf(machine, key string) int {
	n := 0
	for _, p := range s.store.List() {
		if p.Machine == machine && p.PublicKey != key {
			n++
		}
	}
	return n
}

func (s *Server) maxPerMachine() int {
	if s.cfg.MaxPeersPerMachine > 0 {
		return s.cfg.MaxPeersPerMachine
	}
	return 5
}

// setNonce puts a fresh nonce on a response (design 4.3): every success and
// every 401 use_device_nonce carries one.
func (s *Server) setNonce(w http.ResponseWriter) {
	if d := s.dev.Load(); d != nil {
		w.Header().Set(protocol.HeaderDeviceNonce, d.nonces.New())
	}
}

// logWouldRefuse is the report mode's whole output.
func (s *Server) logWouldRefuse(what string, ref *refusal, claims *auth.Claims, machine string) {
	s.log.Warn("device approval (report): would refuse", "on", what, "code", ref.code,
		"email", claims.Email, "machine", machine)
}

// peerDeviceOK is the heartbeat and sweep rule (design 6.6.3): the peer's
// machine is on the current list, approved for the peer's subject, not
// expired. capExp is the entry's exp, 0 for none. A peer with no machine is
// refused (it was enrolled before approval was switched on). Report mode
// never calls it for a verdict.
func (s *Server) peerDeviceOK(p *store.Peer, now time.Time) (ok bool, capExp int64) {
	d := s.dev.Load()
	if d == nil {
		return false, 0
	}
	list, st := d.list.Snapshot()
	if st != devices.Current || list == nil {
		return false, 0
	}
	return judgePeer(list, p, now)
}

// judgePeer is peerDeviceOK on one snapshot: the entry must still be approved
// for the peer's subject, not expired, and still of the protection class the
// peer enrolled with (a narrowed class is a narrowed approval, design 6.6.6).
func judgePeer(list *devices.List, p *store.Peer, now time.Time) (ok bool, capExp int64) {
	var fp devices.Fingerprint
	if b, err := hex.DecodeString(p.Machine); err != nil || len(b) != len(fp) {
		return false, 0
	} else {
		copy(fp[:], b)
	}
	status, dev, _ := list.Lookup(fp)
	if status != devices.Approved || dev.Expired(now.Unix()) || !dev.AllowsSubject(p.Subject) || dev.Protection != p.Prot {
		return false, 0
	}
	return true, dev.Exp
}

// PeerAllowed is the gRPC Watch rule (design 7.1): the heartbeat's judgement,
// without the removal. Outside required mode every peer is allowed.
func (s *Server) PeerAllowed(p *store.Peer) bool {
	if s.deviceMode() != config.DeviceApprovalRequired {
		return true
	}
	ok, _ := s.peerDeviceOK(p, time.Now())
	return ok
}

// dropPeerLocked removes a peer from the gateway, the store and the pool. The
// caller holds mu and resyncs the firewall afterwards.
func (s *Server) dropPeerLocked(p *store.Peer, why string) {
	if pub, err := wgtypes.ParseKey(p.PublicKey); err == nil {
		if err := s.gw.RemovePeer(pub); err != nil {
			s.log.Error("remove peer failed", "why", why, "err", err)
		}
	}
	s.store.Delete(p.PublicKey)
	s.alloc.Release(p.IP)
	s.log.Info("peer removed", "why", why, "email", p.Email, "ip", p.IP.String())
}

// SweepDevices removes every peer whose machine the current list no longer
// approves for it (design 6.6.4): revoked, narrowed, expired. It is called after
// every accepted reload, covers every peer that has a Machine (not only the
// registry provider's, unlike Reconcile), and removes nothing in report mode.
// Peers with no Machine are judged by their next heartbeat, not here.
func (s *Server) SweepDevices() {
	if s.deviceMode() != config.DeviceApprovalRequired {
		return
	}
	d := s.dev.Load()
	if d == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Only a list that is in force may remove anybody: a list that just
	// lapsed is the heartbeat's business, not a mass removal here. One snapshot
	// judges every peer, so a list lapsing mid-loop cannot sweep the rest.
	list, st := d.list.Snapshot()
	if st != devices.Current || list == nil {
		return
	}
	now := d.now()
	removed := false
	for _, p := range s.store.List() {
		if p.Machine == "" {
			continue
		}
		if ok, _ := judgePeer(list, p, now); !ok {
			s.dropPeerLocked(p, "machine no longer approved")
			removed = true
		}
	}
	if removed {
		s.resyncFirewall()
	}
}
