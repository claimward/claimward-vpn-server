package main

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/claimward/claimward-vpn-server/internal/config"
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
	h, err := startDeviceList(context.Background(), &config.Config{DeviceApproval: config.DeviceApprovalOff}, slog.Default())
	if h != nil || err != nil {
		t.Errorf("approval off: holder %v err %v, want nil nil", h, err)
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
	h, err := startDeviceList(ctx, cfg, log)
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
