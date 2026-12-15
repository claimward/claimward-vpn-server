package config

import (
	"strings"
	"testing"
	"time"
)

// approvalEnv is a complete report-mode environment on top of baseEnv.
func approvalEnv(t *testing.T, mode string) {
	t.Helper()
	baseEnv(t)
	t.Setenv("DEVICE_APPROVAL", mode)
	t.Setenv("DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org")
	t.Setenv("DEVICE_LIST_FILE", "/etc/claimward/devices.jws")
	t.Setenv("DEVICE_LIST_KEYS_FILE", "/etc/claimward/devices.keys")
	t.Setenv("DEVICE_LIST_AUDIENCE", "vpn.example.org")
}

func TestDeviceApprovalOffIsTheDefault(t *testing.T) {
	baseEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.DeviceApproval != "off" {
		t.Errorf("DeviceApproval = %q, want off", c.DeviceApproval)
	}
	if c.DeviceListRefresh != 60*time.Second || c.DevicePendingMax != 256 || c.MaxPeersPerMachine != 5 || c.DeviceListMinVersion != 0 {
		t.Errorf("defaults: refresh %v pending %d per machine %d floor %d, want 60s 256 5 0",
			c.DeviceListRefresh, c.DevicePendingMax, c.MaxPeersPerMachine, c.DeviceListMinVersion)
	}
}

// With the mode off nothing else is read: a half-configured or malformed
// DEVICE_* setting must not change, or stop, today's behaviour.
func TestDeviceApprovalOffIgnoresTheRest(t *testing.T) {
	for _, mode := range []string{"", "off"} {
		baseEnv(t)
		t.Setenv("DEVICE_APPROVAL", mode)
		t.Setenv("DEVICE_LIST_FILE", "/x")
		t.Setenv("DEVICE_LIST_REFRESH", "not a duration")
		t.Setenv("MAX_PEERS_PER_MACHINE", "-3")
		c, err := Load()
		if err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
		if c.DeviceApproval != "off" || c.DeviceListFile != "" || c.DeviceListRefresh != 60*time.Second || c.MaxPeersPerMachine != 5 {
			t.Errorf("mode %q: off must read nothing else, got %+v", mode, c)
		}
	}
}

func TestDeviceApprovalModes(t *testing.T) {
	for _, mode := range []string{"report", "required"} {
		approvalEnv(t, mode)
		c, err := Load()
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if string(c.DeviceApproval) != mode || c.DeviceListFile != "/etc/claimward/devices.jws" ||
			c.DeviceListKeysFile != "/etc/claimward/devices.keys" || c.DeviceListAudience != "vpn.example.org" ||
			c.DeviceApprovalOrigin != "https://vpn.example.org" {
			t.Errorf("%s: settings not carried: %+v", mode, c)
		}
	}
}

func TestDeviceApprovalValues(t *testing.T) {
	approvalEnv(t, "required")
	t.Setenv("DEVICE_LIST_MIN_VERSION", "42")
	t.Setenv("DEVICE_LIST_REFRESH", "5s")
	t.Setenv("DEVICE_PENDING_MAX", "10")
	t.Setenv("MAX_PEERS_PER_MACHINE", "2")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.DeviceListMinVersion != 42 || c.DeviceListRefresh != 5*time.Second || c.DevicePendingMax != 10 || c.MaxPeersPerMachine != 2 {
		t.Errorf("got floor %d refresh %v pending %d per machine %d, want 42 5s 10 2",
			c.DeviceListMinVersion, c.DeviceListRefresh, c.DevicePendingMax, c.MaxPeersPerMachine)
	}
}

// The edges of the accepted ranges: refresh from 1s to 60s (design 7.1 bounds
// the revocation latency by it), ports 1 to 65535, an optional trailing slash.
func TestDeviceApprovalEdges(t *testing.T) {
	for _, tc := range []struct {
		name, key, val string
		refresh        time.Duration
	}{
		{"refresh 1s", "DEVICE_LIST_REFRESH", "1s", time.Second},
		{"refresh 60s", "DEVICE_LIST_REFRESH", "60s", 60 * time.Second},
		{"origin port 1", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org:1", 60 * time.Second},
		{"origin port 65535", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org:65535", 60 * time.Second},
		{"origin with slash", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org/", 60 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			approvalEnv(t, "required")
			t.Setenv(tc.key, tc.val)
			c, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if c.DeviceListRefresh != tc.refresh {
				t.Errorf("refresh = %v, want %v", c.DeviceListRefresh, tc.refresh)
			}
		})
	}
}

func TestDeviceApprovalRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, key, val, want string
	}{
		{"unknown mode", "DEVICE_APPROVAL", "enforce", `DEVICE_APPROVAL "enforce": want off, report or required`},
		{"mode is case sensitive", "DEVICE_APPROVAL", "Required", `DEVICE_APPROVAL "Required": want off, report or required`},
		{"no list", "DEVICE_LIST_FILE", "", "DEVICE_APPROVAL=required needs DEVICE_LIST_FILE"},
		{"no keys", "DEVICE_LIST_KEYS_FILE", "", "DEVICE_APPROVAL=required needs DEVICE_LIST_KEYS_FILE"},
		{"no audience", "DEVICE_LIST_AUDIENCE", "", "DEVICE_APPROVAL=required needs DEVICE_LIST_AUDIENCE"},
		{"no origin", "DEVICE_APPROVAL_ORIGIN", "", "DEVICE_APPROVAL=required needs DEVICE_APPROVAL_ORIGIN"},
		{"http origin", "DEVICE_APPROVAL_ORIGIN", "http://vpn.example.org", "want https://host or https://host:port"},
		{"origin with path", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org/enroll", "want https://host or https://host:port"},
		{"origin with user", "DEVICE_APPROVAL_ORIGIN", "https://a@vpn.example.org", "want https://host or https://host:port"},
		{"origin with query", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org?a=b", "want https://host or https://host:port"},
		{"origin with fragment", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org#f", "want https://host or https://host:port"},
		{"origin opaque", "DEVICE_APPROVAL_ORIGIN", "https:vpn.example.org", "want https://host or https://host:port"},
		{"origin without host", "DEVICE_APPROVAL_ORIGIN", "https://", "want https://host or https://host:port"},
		{"origin with empty port", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org:", "want https://host or https://host:port"},
		{"origin with port 0", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org:0", "want https://host or https://host:port"},
		{"origin with port 99999", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org:99999", "want https://host or https://host:port"},
		{"origin with port 65536", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org:65536", "want https://host or https://host:port"},
		{"origin with empty query", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org?", "want https://host or https://host:port"},
		{"origin with empty fragment", "DEVICE_APPROVAL_ORIGIN", "https://vpn.example.org#", "want https://host or https://host:port"},
		{"refresh just above 60s", "DEVICE_LIST_REFRESH", "60001ms", "DEVICE_LIST_REFRESH"},
		{"refresh just below 1s", "DEVICE_LIST_REFRESH", "999ms", "DEVICE_LIST_REFRESH"},
		{"floor not a number", "DEVICE_LIST_MIN_VERSION", "x", "DEVICE_LIST_MIN_VERSION"},
		{"floor negative", "DEVICE_LIST_MIN_VERSION", "-1", "DEVICE_LIST_MIN_VERSION"},
		{"floor above 2^53-1", "DEVICE_LIST_MIN_VERSION", "9007199254740992", "DEVICE_LIST_MIN_VERSION"},
		{"refresh unparsable", "DEVICE_LIST_REFRESH", "soon", "DEVICE_LIST_REFRESH"},
		{"refresh zero", "DEVICE_LIST_REFRESH", "0s", "DEVICE_LIST_REFRESH"},
		{"refresh too fast", "DEVICE_LIST_REFRESH", "10ms", "DEVICE_LIST_REFRESH"},
		{"refresh too slow", "DEVICE_LIST_REFRESH", "48h", "DEVICE_LIST_REFRESH"},
		{"pending zero", "DEVICE_PENDING_MAX", "0", "DEVICE_PENDING_MAX"},
		{"pending huge", "DEVICE_PENDING_MAX", "100001", "DEVICE_PENDING_MAX"},
		{"per machine zero", "MAX_PEERS_PER_MACHINE", "0", "MAX_PEERS_PER_MACHINE"},
		{"per machine not a number", "MAX_PEERS_PER_MACHINE", "five", "MAX_PEERS_PER_MACHINE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			approvalEnv(t, "required")
			t.Setenv(tc.key, tc.val)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

// report needs the same files as required: it exists to collect fingerprints
// from a list that is already in place.
func TestDeviceApprovalReportNeedsTheFiles(t *testing.T) {
	approvalEnv(t, "report")
	t.Setenv("DEVICE_LIST_FILE", "")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "DEVICE_APPROVAL=report needs DEVICE_LIST_FILE") {
		t.Errorf("err = %v, want DEVICE_APPROVAL=report needs DEVICE_LIST_FILE", err)
	}
}
