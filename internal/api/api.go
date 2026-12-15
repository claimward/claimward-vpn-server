// Package api wires the HTTP handlers for claimward-vpn-server together with
// the OIDC verifier, IP allocator, peer store and WireGuard gateway.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-server/internal/auth"
	"github.com/claimward/claimward-vpn-server/internal/config"
	"github.com/claimward/claimward-vpn-server/internal/ipam"
	"github.com/claimward/claimward-vpn-server/internal/metrics"
	"github.com/claimward/claimward-vpn-server/internal/store"
	"github.com/claimward/claimward-vpn-server/internal/tenant"
	"github.com/claimward/claimward-vpn-server/internal/wg"
	"github.com/go-authn/wireguard"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Server holds the dependencies shared by all handlers.
type Server struct {
	cfg          *config.Config
	auth         auth.Authenticator
	alloc        *ipam.Allocator
	store        *store.Store
	gw           wg.Gateway
	tenants      *tenant.Store
	afterChoose  func() // test seam, nil in production
	metrics      *metrics.Metrics
	serverPubKey string
	log          *slog.Logger

	// mu serialises every change to the set of enrolled peers and their
	// addresses (enroll, deregister, reap, reconcile).
	mu sync.Mutex

	// peers, when set, is the provider's list of registered keys: a key is
	// enrolled only if its owner registered it there (a go-authn provider).
	peers Registry
	// peersProvider is the one provider (a go-authn one) whose people the
	// registry speaks for; everybody else is outside it.
	peersProvider string
	// peersPrefix is what that provider's Subjects start with ("<issuer>#").
	peersPrefix string

	// fwSync reinstalls the gateway's firewall from the current peers and
	// tenants (internal/fw); nil means no firewall (tests, dry-run).
	fwSync func() error

	// dev is device approval's state (device.go); nil until UseDevices.
	dev atomic.Pointer[deviceState]
}

// Registry says whose a WireGuard key is, and until when -- the go-authn
// provider's list (internal/peers).
type Registry interface {
	Lookup(key string) (wireguard.Peer, bool)
}

// UseFirewall makes the gateway's firewall follow the enrolled peers: sync is
// called after every change to them, and an enrollment whose sync fails is
// refused.
func (s *Server) UseFirewall(sync func() error) { s.fwSync = sync }

func (s *Server) syncFirewall() error {
	if s.fwSync == nil {
		return nil
	}
	return s.fwSync()
}

// resyncFirewall is after a peer LEFT: the table is rebuilt without it. A
// failure leaves deny-all installed (see fw.Manager.Sync) and is logged.
func (s *Server) resyncFirewall() {
	if err := s.syncFirewall(); err != nil {
		s.log.Error("firewall sync failed; deny-all installed", "err", err)
	}
}

// UsePeers makes enrollment depend on reg: a key must be registered there,
// by the person enrolling it.
// It binds only the people of provider providerID, whose subjects start with
// "<issuer>#" (issuer).
func (s *Server) UsePeers(reg Registry, providerID, issuer string) {
	s.peers, s.peersProvider, s.peersPrefix = reg, providerID, issuer+"#"
}

// registered is whether the key may be enrolled by claims' subject, and the
// latest its lease may run to. Without a registry every key may, until the
// lease TTL.
func (s *Server) registered(key string, claims *auth.Claims, lease time.Time) (time.Time, bool) {
	// ⛔ The registry binds the go-authn provider's people ONLY, and by the
	// provider's own subject: a person of another provider is never matched
	// against it, and a go-authn "sub" is never read as theirs.
	if s.peers == nil || claims.Provider != s.peersProvider {
		return lease, true
	}
	p, ok := s.peers.Lookup(key)
	if !ok || claims.Native == "" || p.Subject != claims.Native {
		return time.Time{}, false
	}
	if p.Expires.Before(lease) {
		lease = p.Expires
	}
	return lease, true
}

// Reconcile drops every enrolled peer allowed no longer: a key the provider
// took back, or one now registered to somebody else. Only the peers of the
// registry's provider are judged (Subject starting with the UsePeers prefix);
// allowed receives the provider's own subject.
func (s *Server) Reconcile(allowed func(key, subject string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := false
	defer func() {
		if removed {
			s.resyncFirewall()
		}
	}()
	for _, p := range s.store.List() {
		if s.peersPrefix == "" || !strings.HasPrefix(p.Subject, s.peersPrefix) {
			continue
		}
		if allowed(p.PublicKey, strings.TrimPrefix(p.Subject, s.peersPrefix)) {
			continue
		}
		removed = true
		if pub, err := wgtypes.ParseKey(p.PublicKey); err == nil {
			if err := s.gw.RemovePeer(pub); err != nil {
				s.log.Error("reconcile remove peer failed", "err", err)
			}
		}
		s.store.Delete(p.PublicKey)
		s.alloc.Release(p.IP)
		s.log.Info("key no longer registered, peer removed", "email", p.Email, "ip", p.IP.String())
	}
}

// New builds the API server.
func New(cfg *config.Config, v auth.Authenticator, alloc *ipam.Allocator, st *store.Store, gw wg.Gateway, ts *tenant.Store, m *metrics.Metrics, serverPub string, log *slog.Logger) *Server {
	return &Server{cfg: cfg, auth: v, alloc: alloc, store: st, gw: gw, tenants: ts, metrics: m, serverPubKey: serverPub, log: log}
}

// Handler returns the configured HTTP mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.PathHealthz, s.handleHealthz)
	mux.HandleFunc("GET "+protocol.PathWellKnownConfiguration, s.handleConfiguration)
	mux.HandleFunc("GET "+protocol.PathWellKnownLogo, s.handleLogo)
	mux.Handle("POST "+protocol.PathEnroll, s.authenticated(s.handleEnroll))
	mux.Handle("POST "+protocol.PathHeartbeat, s.authenticated(s.handleHeartbeat))
	mux.Handle("POST "+protocol.PathDeregister, s.authenticated(s.handleDeregister))
	mux.Handle("GET "+protocol.PathTenants, s.authenticated(s.handleTenants))
	return s.withLogging(mux)
}

// claimsKey is the context key carrying verified identity claims.
type claimsKey struct{}

// authenticated verifies the bearer ID token and injects the claims.
func (s *Server) authenticated(next func(http.ResponseWriter, *http.Request, *auth.Claims)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := bearerToken(r)
		if raw == "" {
			writeErr(w, http.StatusUnauthorized, "missing_token", "Authorization: Bearer <id_token> required")
			return
		}
		// ⛔ The request names its provider, and the token is verified by that
		// provider ONLY: never tried against the others.
		claims, err := s.auth.Verify(r.Context(), r.Header.Get(protocol.HeaderProvider), raw)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrMissingProvider):
				writeErr(w, http.StatusUnauthorized, protocol.ErrMissingProvider, err.Error())
			case errors.Is(err, auth.ErrUnknownProvider):
				writeErr(w, http.StatusUnauthorized, protocol.ErrUnknownProvider, err.Error())
			default:
				writeErr(w, http.StatusUnauthorized, "invalid_token", err.Error())
			}
			return
		}
		ctx := context.WithValue(r.Context(), claimsKey{}, claims)
		next(w, r.WithContext(ctx), claims)
	})
}

// handleTenants lists the tenants the caller may connect to, for a client to
// offer the choice.
func (s *Server) handleTenants(w http.ResponseWriter, _ *http.Request, claims *auth.Claims) {
	ts := s.tenants.For(claims.Tenancy())
	if len(ts) == 0 {
		writeErr(w, http.StatusForbidden, "not_a_member", "you are not a member of any tenant")
		return
	}
	out := make([]protocol.TenantInfo, 0, len(ts))
	for _, t := range ts {
		out = append(out, protocol.TenantInfo{ID: t.ID, Name: t.Name})
	}
	writeJSON(w, http.StatusOK, out)
}

// chooseTenant is the tenant an enrollment is for: the one asked for, if the
// caller is a member; with none asked for, the caller's only tenant. A
// person in several must choose -- connecting them to one picked here would
// route them into a network they did not ask for. A non-zero code is the
// refusal, with its error code and message.
func (s *Server) chooseTenant(asked string, claims *auth.Claims) (string, int, [2]string) {
	ts := s.tenants.For(claims.Tenancy())
	// ⛔ Matching no tenant is a refusal: there is no default to fall into.
	if len(ts) == 0 {
		return "", http.StatusForbidden, [2]string{"not_a_member", "you are not a member of any tenant"}
	}
	if asked == "" {
		if len(ts) == 1 {
			return ts[0].ID, 0, [2]string{}
		}
		ids := make([]string, 0, len(ts))
		for _, t := range ts {
			ids = append(ids, t.ID)
		}
		return "", http.StatusConflict, [2]string{"tenant_required", "you belong to several tenants; choose one of: " + strings.Join(ids, ", ")}
	}
	for _, t := range ts {
		if t.ID == asked {
			return asked, 0, [2]string{}
		}
	}
	return "", http.StatusForbidden, [2]string{"not_a_member", "you are not a member of tenant " + asked}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleConfiguration serves the public discovery document at
// /.well-known/claimward-configuration, so a client can learn, before it
// signs in, which provider to use, the public client IDs, and whether the
// server is exclusive.
//
// RFC 8615 section 3: the name is one path segment under /.well-known/, at the
// root of the path; section 3.1 asks for it to be registered with IANA (not
// done: this is the application's own name, "claimward-configuration");
// section 4.2 advises X-Content-Type-Options: nosniff.
// RFC 8414 section 3.1: retrieved with HTTP GET (the mux refuses every other
// method with a 405); section 3.2: a 200 whose body is a JSON object, with a
// claim that has no value omitted rather than sent empty.
// Neither RFC says anything on caching: the document changes only when the
// server restarts with new configuration, so it may be cached for five minutes.
// A browser page on another origin gets no CORS header and so cannot read it.
//
// ⛔ It is unauthenticated, so it is built field by field from public values:
// never from the whole Config, which holds secrets.
func (s *Server) handleConfiguration(w http.ResponseWriter, _ *http.Request) {
	doc := protocol.Configuration{
		Version:    protocol.ConfigurationVersion,
		ServerName: s.cfg.ServerName,
		Providers:  make([]protocol.Provider, 0, len(s.cfg.Providers)),
		Exclusive:  s.cfg.Exclusive,
	}
	for _, p := range s.cfg.Providers {
		doc.Providers = append(doc.Providers, p.Public())
	}
	if len(s.cfg.Logo) > 0 {
		doc.Logo = &protocol.Logo{Path: protocol.PathWellKnownLogo, SHA256: s.cfg.LogoSHA256}
	}
	if m := s.deviceMode(); m != config.DeviceApprovalOff {
		doc.DeviceApproval = &protocol.DeviceApproval{Mode: string(m), Alg: []string{protocol.DeviceProofAlg}}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, doc)
}

// handleLogo serves the logo SERVER_LOGO_FILE named, which config.Load already
// proved safe (internal/svgsafe). Even so it is served as an inert image: a
// CSP that allows nothing, `sandbox`, and nosniff, so a browser that opens the
// URL directly runs nothing from it. The ETag is the content's SHA-256, the
// same value the discovery document carries.
func (s *Server) handleLogo(w http.ResponseWriter, r *http.Request) {
	if len(s.cfg.Logo) == 0 {
		http.NotFound(w, r)
		return
	}
	etag := `"` + s.cfg.LogoSHA256 + `"`
	h := w.Header()
	h.Set("Content-Type", "image/svg+xml")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(s.cfg.Logo)
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	var req protocol.EnrollRequest
	if !decode(w, r, &req) {
		return
	}
	pub, err := wgtypes.ParseKey(req.PublicKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_public_key", err.Error())
		return
	}

	expiry, ok := s.registered(req.PublicKey, claims, time.Now().Add(s.cfg.LeaseTTL))
	if !ok {
		writeErr(w, http.StatusForbidden, "key_not_registered", "register this device's key with the identity provider first")
		return
	}
	tenantID, code, why := s.chooseTenant(req.Tenant, claims)
	if code != 0 {
		writeErr(w, code, why[0], why[1])
		return
	}
	if s.afterChoose != nil {
		s.afterChoose() // test seam: the tenant may be deleted right here
	}
	// An unknown tenant is an error, never the default tenant's routes.
	rs, err := s.tenants.Routes(tenantID)
	if err != nil {
		writeErr(w, http.StatusForbidden, "not_a_member", err.Error())
		return
	}

	// Device approval (design 8.2): the proof and the list, before the lock. Off
	// is one comparison and nothing else.
	var dc deviceCheck
	mode := s.deviceMode()
	if mode != config.DeviceApprovalOff {
		required := mode == config.DeviceApprovalRequired
		var ref *refusal
		dc, ref = s.checkDevice(r, claims, &req, required)
		if ref != nil {
			if required {
				if ref == errUseNonce {
					s.setNonce(w)
				}
				ref.write(w)
				return
			}
			// dc.machine is set only once a proof verified, whatever the
			// list then said (list down, pending full, not approved...).
			s.logWouldRefuse("enroll", ref, claims, dc.machine)
		}
	}

	// ⛔ One critical section from Get to Put: two concurrent enrollments of one
	// key used to both see "not enrolled", allocate two addresses and leave one
	// owned by nobody. Departures take the same lock, so an address is never
	// released under an enrollment that is about to reuse it.
	s.mu.Lock()
	defer s.mu.Unlock()

	if mode != config.DeviceApprovalOff {
		// The list may have moved since the check: decide again on the snapshot
		// now in force, and count the machine's peers under the lock (6.6.5).
		if ref := s.recheckDevice(mode, &dc, claims, req.PublicKey); ref != nil {
			if mode == config.DeviceApprovalRequired {
				ref.write(w)
				return
			}
			s.logWouldRefuse("enroll, per-machine cap", ref, claims, dc.machine)
		}
	}

	// Reuse the existing assignment if this device is already enrolled.
	var ip net.IP
	allocated := false // true only for an address taken in THIS request
	if existing := s.store.Get(req.PublicKey); existing != nil {
		// ⛔ A public key is public: anybody can read one off a peer list or
		// a configuration. Enrolling it again under another identity used to
		// make that identity its owner -- and the owner may deregister it --
		// so a key stays with whoever enrolled it, as heartbeat and
		// deregister already assumed.
		if existing.Subject != claims.Subject {
			writeErr(w, http.StatusConflict, "key_taken", "this key is enrolled by another user")
			return
		}
		ip = existing.IP
	} else {
		// ⛔ A per-subject cap, checked BEFORE Allocate: one identity could
		// otherwise enrol keys until the pool was empty for everybody.
		if s.devicesOf(claims.Subject) >= s.maxDevices() {
			writeErr(w, http.StatusTooManyRequests, "too_many_devices", "this account already has the maximum number of enrolled devices")
			return
		}
		ip, err = s.alloc.Allocate()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "pool_exhausted", err.Error())
			return
		}
		allocated = true
	}

	if err := s.gw.AddPeer(pub, ip); err != nil {
		// Release only what this request allocated: on a re-enroll the
		// address still belongs to the live peer.
		if allocated {
			s.alloc.Release(ip)
		}
		s.log.Error("gateway add peer failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "gateway_error", "could not program gateway")
		return
	}

	if dc.exp > 0 && mode == config.DeviceApprovalRequired {
		// A lease never outlives the approval it rests on.
		if e := time.Unix(dc.exp, 0); e.Before(expiry) {
			expiry = e
		}
	}
	s.store.Put(&store.Peer{
		Machine:     dc.machine,
		Prot:        dc.prot,
		PublicKey:   req.PublicKey,
		Subject:     claims.Subject,
		Email:       claims.Email,
		IP:          ip,
		Device:      req.Device,
		EnrolledAt:  time.Now(),
		LeaseExpiry: expiry,
		Tenant:      tenantID,
	})
	// ⛔ Fail closed: a peer is only up once the gateway's firewall knows it.
	// Without that rule set it would be in no tenant's set, so dropped anyway;
	// but a device told it is enrolled that cannot reach anything is worse than
	// an error, and a half-enrolled peer must not stay on the interface.
	if err := s.syncFirewall(); err != nil {
		if rerr := s.gw.RemovePeer(pub); rerr != nil {
			s.log.Error("remove peer after firewall failure", "err", rerr)
		}
		s.store.Delete(req.PublicKey)
		s.alloc.Release(ip)
		s.log.Error("firewall sync failed, enrollment refused", "err", err)
		writeErr(w, http.StatusInternalServerError, "gateway_error", "could not program gateway firewall")
		return
	}
	s.log.Info("enrolled", "email", claims.Email, "ip", ip.String(), "device", req.Device.Name, "platform", req.Device.Platform)

	s.metrics.EnrollInc(tenantID)
	s.log.Info("enrolled tenant routes", "tenant", tenantID, "email", claims.Email, "routes", rs.AllowedIPs)
	if mode != config.DeviceApprovalOff {
		s.setNonce(w)
	}
	writeJSON(w, http.StatusOK, protocol.EnrollResponse{
		AssignedIP:          ip.String() + "/32",
		ServerPublicKey:     s.serverPubKey,
		Endpoint:            s.cfg.WGEndpoint,
		AllowedIPs:          rs.AllowedIPs,
		DNS:                 rs.DNS,
		GRPCEndpoint:        s.cfg.GRPCEndpoint,
		PersistentKeepalive: s.cfg.Keepalive,
		MTU:                 s.cfg.TunnelMTU,
		LeaseExpiresAt:      expiry,
	})
}

// DefaultMaxDevicesPerSubject is the cap when none is configured.
const DefaultMaxDevicesPerSubject = 5

func (s *Server) maxDevices() int {
	if s.cfg.MaxDevicesPerSubject > 0 {
		return s.cfg.MaxDevicesPerSubject
	}
	return DefaultMaxDevicesPerSubject
}

// devicesOf counts the peers enrolled by subject.
func (s *Server) devicesOf(subject string) int {
	n := 0
	for _, p := range s.store.List() {
		if p.Subject == subject {
			n++
		}
	}
	return n
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	var req protocol.HeartbeatRequest
	if !decode(w, r, &req) {
		return
	}
	peer := s.store.Get(req.PublicKey)
	if peer == nil || peer.Subject != claims.Subject {
		writeErr(w, http.StatusNotFound, "not_enrolled", "no active enrollment for this key")
		return
	}
	// A person removed from the tenant -- a group, a domain, an institution
	// taken off it -- renews nothing in it.
	if !s.tenants.IsMember(peer.Tenant, claims.Tenancy()) {
		writeErr(w, http.StatusForbidden, "not_a_member", "you are no longer a member of this tenant")
		return
	}
	// A lease is renewed only while the key is still registered, and never
	// past its registration.
	expiry, ok := s.registered(req.PublicKey, claims, time.Now().Add(s.cfg.LeaseTTL))
	if !ok {
		writeErr(w, http.StatusForbidden, "key_not_registered", "this device's key is no longer registered with the identity provider")
		return
	}
	if s.deviceMode() == config.DeviceApprovalRequired {
		// The machine must still be approved for this person (design 6.6.3).
		ok, capExp := s.peerDeviceOK(peer, time.Now())
		if !ok {
			s.mu.Lock()
			// Judge again what is stored now: the key may have re-enrolled on
			// an approved machine since the verdict above.
			if cur := s.store.Get(req.PublicKey); cur != nil {
				if curOK, _ := s.peerDeviceOK(cur, time.Now()); !curOK {
					s.dropPeerLocked(cur, "machine not approved at heartbeat")
					s.resyncFirewall()
				}
			}
			s.mu.Unlock()
			writeErr(w, http.StatusNotFound, "not_enrolled", "no active enrollment for this key")
			return
		}
		if capExp > 0 {
			if e := time.Unix(capExp, 0); e.Before(expiry) {
				expiry = e
			}
		}
	}
	s.store.Renew(req.PublicKey, expiry)
	if s.deviceMode() != config.DeviceApprovalOff {
		s.setNonce(w)
	}
	writeJSON(w, http.StatusOK, protocol.HeartbeatResponse{LeaseExpiresAt: expiry})
}

func (s *Server) handleDeregister(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	var req protocol.DeregisterRequest
	if !decode(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	peer := s.store.Get(req.PublicKey)
	if peer == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if peer.Subject != claims.Subject {
		writeErr(w, http.StatusForbidden, "not_owner", "this key belongs to another user")
		return
	}
	pub, err := wgtypes.ParseKey(req.PublicKey)
	if err == nil {
		if err := s.gw.RemovePeer(pub); err != nil {
			s.log.Error("gateway remove peer failed", "err", err)
		}
	}
	s.store.Delete(req.PublicKey)
	s.alloc.Release(peer.IP)
	s.resyncFirewall()
	s.log.Info("deregistered", "email", claims.Email, "ip", peer.IP.String())
	w.WriteHeader(http.StatusNoContent)
}

// ReapExpired removes peers whose lease has ended. Called periodically.
func (s *Server) ReapExpired() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	expired := s.store.Expired(now)
	defer func() {
		if len(expired) > 0 {
			s.resyncFirewall()
		}
	}()
	for _, p := range expired {
		if pub, err := wgtypes.ParseKey(p.PublicKey); err == nil {
			if err := s.gw.RemovePeer(pub); err != nil {
				s.log.Error("reap remove peer failed", "err", err)
			}
		}
		s.store.Delete(p.PublicKey)
		s.alloc.Release(p.IP)
		s.log.Info("lease expired, peer removed", "email", p.Email, "ip", p.IP.String())
	}
}

// --- helpers ---

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: code, Message: msg})
}

func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		s.log.Debug("request", "method", r.Method, "path", r.URL.Path, "status", sw.status, "dur", time.Since(start).String())
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

var _ = errors.New // reserved for future typed errors
