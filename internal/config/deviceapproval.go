package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/claimward/claimward-vpn-server/internal/devices"
)

// DeviceApprovalMode is DEVICE_APPROVAL (design 8.1).
type DeviceApprovalMode string

const (
	// DeviceApprovalOff is today's behaviour: the proof header is ignored.
	DeviceApprovalOff DeviceApprovalMode = "off"
	// DeviceApprovalReport verifies and logs; nobody is refused.
	DeviceApprovalReport DeviceApprovalMode = "report"
	// DeviceApprovalRequired enforces.
	DeviceApprovalRequired DeviceApprovalMode = "required"
)

// Defaults of section 8.1.
const (
	defaultDeviceListRefresh  = 60 * time.Second
	defaultDevicePendingMax   = 256
	defaultMaxPeersPerMachine = 5

	minDeviceListRefresh = time.Second
	maxDeviceListRefresh = 60 * time.Second // design 7.1: revocation latency is bounded by it
	maxDevicePendingMax  = 100000
	maxPeersPerMachine   = 1000
)

// loadDeviceApproval reads the DEVICE_* settings into c. With the mode off
// (unset, empty or "off") it reads nothing else, so a stale setting cannot
// change today's behaviour; the defaults are filled in all the same. Anything
// it does read is read strictly: a value that does not parse, or is out of
// range, stops the start rather than becoming a default.
func loadDeviceApproval(c *Config) error {
	c.DeviceListRefresh = defaultDeviceListRefresh
	c.DevicePendingMax = defaultDevicePendingMax
	c.MaxPeersPerMachine = defaultMaxPeersPerMachine

	switch v := os.Getenv("DEVICE_APPROVAL"); v {
	case "", string(DeviceApprovalOff):
		c.DeviceApproval = DeviceApprovalOff
		return nil
	case string(DeviceApprovalReport), string(DeviceApprovalRequired):
		c.DeviceApproval = DeviceApprovalMode(v)
	default:
		return fmt.Errorf("DEVICE_APPROVAL %q: want off, report or required", v)
	}

	c.DeviceApprovalOrigin = os.Getenv("DEVICE_APPROVAL_ORIGIN")
	c.DeviceListFile = os.Getenv("DEVICE_LIST_FILE")
	c.DeviceListKeysFile = os.Getenv("DEVICE_LIST_KEYS_FILE")
	c.DeviceListAudience = os.Getenv("DEVICE_LIST_AUDIENCE")
	for _, s := range []struct{ name, val string }{
		{"DEVICE_APPROVAL_ORIGIN", c.DeviceApprovalOrigin},
		{"DEVICE_LIST_FILE", c.DeviceListFile},
		{"DEVICE_LIST_KEYS_FILE", c.DeviceListKeysFile},
		{"DEVICE_LIST_AUDIENCE", c.DeviceListAudience},
	} {
		if s.val == "" {
			return fmt.Errorf("DEVICE_APPROVAL=%s needs %s", c.DeviceApproval, s.name)
		}
	}
	if err := checkOrigin(c.DeviceApprovalOrigin); err != nil {
		return err
	}

	var err error
	if v := os.Getenv("DEVICE_LIST_MIN_VERSION"); v != "" {
		if c.DeviceListMinVersion, err = strconv.ParseUint(v, 10, 64); err != nil || c.DeviceListMinVersion > devices.MaxVersion {
			return fmt.Errorf("DEVICE_LIST_MIN_VERSION %q: want a whole number from 0 to 2^53-1", v)
		}
	}
	if v := os.Getenv("DEVICE_LIST_REFRESH"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < minDeviceListRefresh || d > maxDeviceListRefresh {
			return fmt.Errorf("DEVICE_LIST_REFRESH %q: want a duration from %s to %s", v, minDeviceListRefresh, maxDeviceListRefresh)
		}
		c.DeviceListRefresh = d
	}
	if c.DevicePendingMax, err = boundedInt("DEVICE_PENDING_MAX", defaultDevicePendingMax, maxDevicePendingMax); err != nil {
		return err
	}
	if c.MaxPeersPerMachine, err = boundedInt("MAX_PEERS_PER_MACHINE", defaultMaxPeersPerMachine, maxPeersPerMachine); err != nil {
		return err
	}
	return nil
}

// boundedInt reads a whole number in [1, max], or def when the variable is unset.
func boundedInt(name string, def, max int) (int, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, fmt.Errorf("%s %q: want a whole number from 1 to %d", name, v, max)
	}
	return n, nil
}

// checkOrigin accepts https://host or https://host:port and nothing else: it
// is the htu a proof is bound to, and a path, query or user would never match.
func checkOrigin(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("DEVICE_APPROVAL_ORIGIN %q: want https://host or https://host:port", s)
	}
	// An empty query ("?"), an empty fragment ("#") and an empty port ("host:")
	// leave no trace in the parsed fields above.
	if u.ForceQuery || strings.HasSuffix(s, "#") || strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("DEVICE_APPROVAL_ORIGIN %q: want https://host or https://host:port, with no empty query, fragment or port", s)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("DEVICE_APPROVAL_ORIGIN %q: want https://host or https://host:port, with a port from 1 to 65535", s)
		}
	}
	return nil
}
