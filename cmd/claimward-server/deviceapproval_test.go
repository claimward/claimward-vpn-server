package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-server/internal/config"
	"github.com/claimward/claimward-vpn-server/internal/devices"
)

func TestUnveiledOffIsTheOldSet(t *testing.T) {
	cfg := &config.Config{
		TLSCert: "/c", TLSKey: "/k", TenantsFile: "/t",
		DeviceApproval: config.DeviceApprovalOff, DeviceListFile: "/l", DeviceListKeysFile: "/dk",
	}
	if got, want := unveiled(cfg), []string{"/c", "/k", "/t"}; !reflect.DeepEqual(got, want) {
		t.Errorf("unveiled with approval off = %v, want %v", got, want)
	}
}

func TestUnveiledAddsTheDeviceFiles(t *testing.T) {
	for _, m := range []config.DeviceApprovalMode{config.DeviceApprovalReport, config.DeviceApprovalRequired} {
		cfg := &config.Config{TLSCert: "/c", TLSKey: "/k", TenantsFile: "/t",
			DeviceApproval: m, DeviceListFile: "/l", DeviceListKeysFile: "/dk"}
		if got, want := unveiled(cfg), []string{"/c", "/k", "/t", "/l", "/dk"}; !reflect.DeepEqual(got, want) {
			t.Errorf("mode %q: unveiled = %v, want %v", m, got, want)
		}
	}
}

func TestStartDeviceListOffDoesNothing(t *testing.T) {
	h, err := startDeviceList(context.Background(), &config.Config{DeviceApproval: config.DeviceApprovalOff}, slog.Default(), nil)
	if h != nil || err != nil {
		t.Errorf("approval off: holder %v err %v, want nil nil", h, err)
	}
}

func TestStartDeviceListRefusesABadHolderConfig(t *testing.T) {
	cfg := &config.Config{DeviceApproval: config.DeviceApprovalRequired} // no files, no audience
	h, err := startDeviceList(context.Background(), cfg, slog.Default(), nil)
	if h != nil || err == nil || err.Error() != "devices: HolderConfig.ListPath is required" {
		t.Errorf("holder %v err %v, want the ListPath refusal", h, err)
	}
}

// run stops when the holder cannot be built; it does not serve without one.
func TestRunStopsWhenTheHolderCannotBeBuilt(t *testing.T) {
	runEnv(t)
	dir := t.TempDir()
	t.Setenv("DEVICE_APPROVAL", "report")
	t.Setenv("DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org")
	t.Setenv("DEVICE_LIST_FILE", dir+"/list")
	t.Setenv("DEVICE_LIST_KEYS_FILE", dir+"/keys")
	t.Setenv("DEVICE_LIST_AUDIENCE", "vpn.example.org")
	old := newHolder
	t.Cleanup(func() { newHolder = old })
	want := errors.New("seam refusal")
	newHolder = func(devices.HolderConfig) (*devices.Holder, error) { return nil, want }
	stop := time.AfterFunc(3*time.Second, func() {
		if p, err := os.FindProcess(os.Getpid()); err == nil {
			_ = p.Signal(os.Interrupt)
		}
	})
	defer stop.Stop()
	if err := run(quiet, nil); !errors.Is(err, want) {
		t.Fatalf("run err = %v, want the holder's", err)
	}
}

// A list that cannot be read does not stop the server (design 6.6.6).
func TestStartDeviceListMissingFilesStartsUnavailable(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := &config.Config{
		DeviceApproval: config.DeviceApprovalReport, DeviceApprovalOrigin: "https://vpn.example.org",
		DeviceListFile: dir + "/list", DeviceListKeysFile: dir + "/keys", DeviceListAudience: "vpn.example.org",
		DeviceListRefresh: 60e9,
	}
	h, err := startDeviceList(ctx, cfg, log, nil)
	if err != nil || h == nil {
		t.Fatalf("holder %v err %v, want a holder", h, err)
	}
	if l, st := h.Snapshot(); l != nil || st.String() != "unavailable" {
		t.Errorf("list %v state %v, want nil unavailable", l, st)
	}
	if !strings.Contains(buf.String(), "state=unavailable") {
		t.Errorf("the start-up line does not say unavailable:\n%s", buf.String())
	}
}
