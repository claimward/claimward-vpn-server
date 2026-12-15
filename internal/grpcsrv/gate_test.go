package grpcsrv

// The peer gate (device approval, design 7.1): a Watch is refused, at its start
// and at every recheck, for a peer whose machine is no longer approved.

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/claimward/claimward-vpn-client/pkg/routespb"
	"github.com/claimward/claimward-vpn-server/internal/store"
	"github.com/claimward/claimward-vpn-server/internal/tenant"
)

func gated(t *testing.T, allow *atomic.Bool) (*chanStream, chan error) {
	t.Helper()
	ts := tenant.New([]string{"10.80.0.0/24"}, nil)
	ts.Create(tenant.Tenant{ID: "hpc", Groups: []string{"t:hpc"}, AllowedIPs: []string{"10.2.0.0/16"}})
	peers := store.New()
	peers.Put(&store.Peer{PublicKey: "k", Subject: "sub-carol", Tenant: "hpc"})
	srv := New(ts, peers)
	srv.recheck = 20 * time.Millisecond
	srv.UsePeerGate(func(*store.Peer) bool { return allow.Load() })
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), claimsKey, carol()), 5*time.Second)
	t.Cleanup(cancel)
	st := &chanStream{stream: stream{ctx: ctx}, out: make(chan *routespb.RouteUpdate, 4)}
	done := make(chan error, 1)
	go func() { done <- srv.Watch(&routespb.WatchRequest{PublicKey: "k"}, st) }()
	return st, done
}

func TestWatchRefusesAPeerTheGateRefuses(t *testing.T) {
	var allow atomic.Bool
	st, done := gated(t, &allow)
	select {
	case err := <-done:
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("got %v, want PermissionDenied", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the stream stayed open")
	}
	select {
	case <-st.out:
		t.Error("a refused peer was pushed a route set")
	default:
	}
}

func TestWatchEndsWhenTheGateTurnsAgainstThePeer(t *testing.T) {
	var allow atomic.Bool
	allow.Store(true)
	st, done := gated(t, &allow)
	select {
	case <-st.out:
	case <-time.After(2 * time.Second):
		t.Fatal("no initial route set")
	}
	allow.Store(false)
	select {
	case err := <-done:
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("got %v, want PermissionDenied", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an idle stream outlived its device's approval")
	}
}
