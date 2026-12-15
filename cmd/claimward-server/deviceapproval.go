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
	return append([]string{cfg.TLSCert, cfg.TLSKey, cfg.TenantsFile}, deviceFiles(cfg)...)
}

// deviceFiles is the device list and its keys file, or nothing with approval
// off. They may be missing at start (design 6.6.6: the server starts and
// answers 503), so an unveil that finds no path for them is not fatal.
func deviceFiles(cfg *config.Config) []string {
	if cfg.DeviceApproval == config.DeviceApprovalOff {
		return nil
	}
	return []string{cfg.DeviceListFile, cfg.DeviceListKeysFile}
}

// newHolder is a seam for tests.
var newHolder = devices.NewHolder

// startDeviceList loads the device list before the server listens, then keeps
// it fresh. It returns nil when approval is off. A list that cannot be loaded
// is not fatal (design 6.6.6): the holder stays unavailable, which S3 turns
// into 503 device_list_unavailable for new enrollments, and says why in the
// log. It enforces nothing itself.
//
// onAccept, when not nil, runs after every reload that accepted a list: the
// sweep of peers whose machine left the list (design 6.6.4).
func startDeviceList(ctx context.Context, cfg *config.Config, log *slog.Logger, onAccept func()) (*devices.Holder, error) {
	if cfg.DeviceApproval == config.DeviceApprovalOff {
		return nil, nil
	}
	h, err := newHolder(devices.HolderConfig{
		ListPath: cfg.DeviceListFile, KeysPath: cfg.DeviceListKeysFile,
		Audience: cfg.DeviceListAudience, MinVersion: cfg.DeviceListMinVersion,
		Refresh: cfg.DeviceListRefresh, Log: log, OnAccept: onAccept,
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
