package devices

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Bounds of the keys file.
const (
	MaxKeysFile = 64 << 10
	MaxKeys     = 64
	KeyPrefix   = "ed25519:"
)

// FormatPublicKey is the one-line text form of an administrator key.
func FormatPublicKey(k ed25519.PublicKey) string { return KeyPrefix + b64.EncodeToString(k) }

// ParsePublicKey parses one "ed25519:<base64url>" token.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	rest, ok := strings.CutPrefix(s, KeyPrefix)
	if !ok {
		return nil, fmt.Errorf("key %q does not start with %s", clip(s), KeyPrefix)
	}
	b, err := b64.DecodeString(rest)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("key %q is not 32 bytes of unpadded base64url", clip(s))
	}
	return ed25519.PublicKey(b), nil
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// ParseKeys parses a keys file: one key per line, "ed25519:<base64url>", empty
// lines and lines starting with # ignored. Nothing else is accepted (no
// leading or trailing space, no inline comment); at least one key; no
// duplicates.
func ParseKeys(data []byte) ([]ed25519.PublicKey, error) {
	if len(data) > MaxKeysFile {
		return nil, fmt.Errorf("keys file over %d bytes", MaxKeysFile)
	}
	var keys []ed25519.PublicKey
	seen := map[string]bool{}
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := ParsePublicKey(line)
		if err != nil {
			return nil, fmt.Errorf("keys file line %d: %w", n+1, err)
		}
		if seen[string(k)] {
			return nil, fmt.Errorf("keys file line %d: duplicate key", n+1)
		}
		seen[string(k)] = true
		if len(keys) == MaxKeys {
			return nil, fmt.Errorf("keys file: more than %d keys", MaxKeys)
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("keys file holds no key")
	}
	return keys, nil
}

// LoadKeys reads DEVICE_LIST_KEYS_FILE. It is the root of trust, so the file is
// opened without following a symbolic link and judged through its descriptor
// (as the credentials directory is, internal/creds): a regular file owned by
// root or by this process, with no group or other write permission. Readable by
// all is fine: the keys are public.
func LoadKeys(path string) ([]ed25519.PublicKey, error) {
	b, err := readChecked(path, MaxKeysFile, false)
	if err != nil {
		return nil, fmt.Errorf("keys file %s: %w", path, err)
	}
	return ParseKeys(b)
}

// ReadList reads a signed list file, bounded by MaxFileSize, through
// O_NOFOLLOW; the list is signed, so no ownership rule applies.
func ReadList(path string) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f, MaxFileSize)
}

// readBounded reads at most max bytes and refuses a longer file, never
// allocating more than max+1.
func readBounded(f *os.File, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("file is larger than %d bytes, refused", max)
	}
	return b, nil
}

// readChecked opens path, judges the descriptor (private: the file must not be
// accessible by group or other at all) and reads it, bounded.
func readChecked(path string, max int64, private bool) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := checkFile(f, private); err != nil {
		return nil, err
	}
	return readBounded(f, max)
}

// A private signing key file: "ed25519-seed:<base64url of the 32-byte seed>".
const seedPrefix = "ed25519-seed:"

// FormatPrivateKey is the text form written by keygen.
func FormatPrivateKey(k ed25519.PrivateKey) string {
	return seedPrefix + b64.EncodeToString(k.Seed()) + "\n"
}

// LoadPrivateKey reads a signing key file; the file must be the process's
// own with no group or other access (0600, 0400).
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := readChecked(path, 1024, true)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", path, err)
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	rest, ok := strings.CutPrefix(s, seedPrefix)
	if !ok {
		return nil, fmt.Errorf("signing key %s: not an %s file", path, seedPrefix)
	}
	seed, err := b64.DecodeString(rest)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("signing key %s: seed is not 32 bytes of unpadded base64url", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// WritePrivateKey creates path with mode 0600, refusing to overwrite.
func WritePrivateKey(path string, k ed25519.PrivateKey) error {
	f, err := createExcl(path)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, FormatPrivateKey(k)); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// createExcl is a seam: a write or a close that fails on a file just created
// cannot be provoked on a real one.
var createExcl = func(path string) (io.WriteCloser, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return f, nil
}
