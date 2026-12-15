package main

import (
	"context"
	"log/slog"

	"github.com/claimward/claimward-vpn-server/internal/config"
	"github.com/claimward/claimward-vpn-server/internal/devices"
)

// unveiled lists the files the unprivileged process may still read once it
// has locked itself down. The device list and its keys file are there only
// when approval is on: with DEVICE_APPROVAL=off the set is what it always was.
func unveiled(cfg *config.Config) []string {
	files := []string{cfg.TLSCert, cfg.TLSKey, cfg.TenantsFile}
	if cfg.DeviceApproval != config.DeviceApprovalOff {
		files = append(files, cfg.DeviceListFile, cfg.DeviceListKeysFile)
	}
	return files
}

// newHolder is a seam for tests.
var newHolder = devices.NewHolder

// startDeviceList loads the device list before the server listens, then keeps
// it fresh. It returns nil when approval is off. A list that cannot be loaded
// is not fatal (design 6.6.6): the holder stays unavailable, which S3 turns
// into 503 device_list_unavailable for new enrollments, and says why in the
// log. It enforces nothing itself.
func startDeviceList(ctx context.Context, cfg *config.Config, log *slog.Logger) (*devices.Holder, error) {
	if cfg.DeviceApproval == config.DeviceApprovalOff {
		return nil, nil
	}
	h, err := newHolder(devices.HolderConfig{
		ListPath: cfg.DeviceListFile, KeysPath: cfg.DeviceListKeysFile,
		Audience: cfg.DeviceListAudience, MinVersion: cfg.DeviceListMinVersion,
		Refresh: cfg.DeviceListRefresh, Log: log,
	})
	if err != nil {
		return nil, err
	}
	h.Reload()
	_, st := h.Snapshot()
	go h.Run(ctx)
	log.Info("device approval", "mode", string(cfg.DeviceApproval), "origin", cfg.DeviceApprovalOrigin,
		"list", cfg.DeviceListFile, "state", st.String(), "refresh", cfg.DeviceListRefresh)
	return h, nil
}
