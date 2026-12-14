package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"time"

	"github.com/claimward/claimward-vpn-server/internal/devices"
	"github.com/go-hamadryad/hamadryad/cobra"
)

// clock and the variables below are seams: the tests replace them to reach
// failures (signing, disk, entropy, the OS user) that a real run cannot provoke.
var (
	clock      = time.Now
	signList   = devices.Sign
	loadSigner = devices.LoadPrivateKey
	verifyList = devices.Verify
	genKey     = ed25519.GenerateKey
	rename     = os.Rename
	loadKeys   = devices.LoadKeys
	renewList  = devices.Renew

	currentUser = user.Current

	fingerprintOf = func(k devices.JWK) (devices.Fingerprint, error) { return k.Fingerprint() }
	createTemp    = func(dir, pattern string) (tempFile, error) { return os.CreateTemp(dir, pattern) }
)

// tempFile is the part of *os.File that save uses.
type tempFile interface {
	io.Writer
	Chmod(os.FileMode) error
	Sync() error
	Close() error
	Name() string
}

// tool holds the persistent flags shared by the subcommands.
type tool struct {
	list       string
	signingKey string
	keysFile   string
	audience   string
}

// RootCmd builds the command tree; tests drive it with SetArgs/SetOut/SetErr.
func RootCmd() *cobra.Command {
	t := &tool{}
	root := &cobra.Command{
		Use:           "claimward-devices",
		Short:         "Administer the signed list of approved devices",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	pf := root.PersistentFlags()
	pf.StringVar(&t.list, "list", "", "path of the signed device list (the working state)")
	pf.StringVar(&t.signingKey, "signing-key", "", "path of the Ed25519 private key file (from keygen)")
	pf.StringVar(&t.keysFile, "keys", "", "public keys file to verify with, instead of the signing key (show only)")
	pf.StringVar(&t.audience, "audience", "", "the deployment's DEVICE_LIST_AUDIENCE")
	root.AddCommand(t.keygenCmd(), t.approveCmd(), t.revokeCmd(), t.signCmd(), t.showCmd())
	return root
}

// ---- shared plumbing ----

func (t *tool) need(list, key, aud bool) error {
	if list && t.list == "" {
		return errors.New("--list is required")
	}
	if key && t.signingKey == "" {
		return errors.New("--signing-key is required")
	}
	if aud && t.audience == "" {
		return errors.New("--audience is required")
	}
	return nil
}

// verifyKeys are the public keys a held list is checked against.
func (t *tool) verifyKeys() ([]ed25519.PublicKey, error) {
	if t.keysFile != "" {
		return loadKeys(t.keysFile)
	}
	if t.signingKey == "" {
		return nil, errors.New("--signing-key or --keys is required")
	}
	priv, err := devices.LoadPrivateKey(t.signingKey)
	if err != nil {
		return nil, err
	}
	return []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}, nil
}

// held reads and verifies the signed file.
func (t *tool) held(allowExpired bool) (*devices.List, error) {
	keys, err := t.verifyKeys()
	if err != nil {
		return nil, err
	}
	data, err := devices.ReadList(t.list)
	if err != nil {
		return nil, err
	}
	return devices.Verify(data, keys, devices.Options{Audience: t.audience, Now: clock(), AllowExpired: allowExpired})
}

// save signs p, checks that the result verifies and is not older than the
// held list, and replaces the file atomically (temp file, rename).
func (t *tool) save(held *devices.List, p devices.Payload) (*devices.List, error) {
	priv, err := loadSigner(t.signingKey)
	if err != nil {
		return nil, err
	}
	data, err := signList(p, priv)
	if err != nil {
		return nil, err
	}
	l, err := verifyList(data, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}, devices.Options{Audience: t.audience, Now: clock()})
	if err != nil {
		return nil, fmt.Errorf("the new list does not verify: %w", err)
	}
	if !devices.Newer(held, l) {
		return nil, errors.New("the new list is not newer than the held one")
	}
	tmp, err := createTemp(filepath.Dir(t.list), ".devices-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := rename(tmp.Name(), t.list); err != nil {
		return nil, err
	}
	return l, nil
}

// report prints what was written and, when access was removed or narrowed, the
// floor to set (section 6.6.6).
func report(out io.Writer, l *devices.List, res devices.Result) {
	fmt.Fprintf(out, "wrote version %d, valid until %s\n", l.Version, time.Unix(l.Exp, 0).UTC().Format(time.RFC3339))
	if res.Floor == 0 {
		return
	}
	for _, r := range res.Reasons {
		fmt.Fprintf(out, "narrows or removes access: %s\n", r)
	}
	fmt.Fprintf(out, "DEVICE_LIST_MIN_VERSION=%d\n", res.Floor)
	fmt.Fprintln(out, "Deploy the new list to every server first, then set DEVICE_LIST_MIN_VERSION on each (section 6.6.6),")
	fmt.Fprintln(out, "or a server that still holds an older list keeps accepting the removed access.")
}

// ---- keygen ----

func (t *tool) keygenCmd() *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:          "keygen",
		Short:        "Generate the Ed25519 signing key (file mode 0600, never overwritten)",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				return errors.New("--out is required")
			}
			pub, priv, err := genKey(rand.Reader)
			if err != nil {
				return err
			}
			if err := devices.WritePrivateKey(out, priv); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "private key written to %s (keep it offline)\n", out)
			fmt.Fprintln(cmd.OutOrStdout(), "line for the servers' DEVICE_LIST_KEYS file:")
			fmt.Fprintln(cmd.OutOrStdout(), devices.FormatPublicKey(pub))
			return nil
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "path of the private key file to create")
	return cmd
}

// ---- approve ----

// readSmall reads a regular file of at most max bytes.
func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return data, nil
}

func osUser() string {
	if u, err := currentUser(); err == nil && u.Username != "" {
		return u.Username
	}
	return "unknown"
}

func (t *tool) approveCmd() *cobra.Command {
	var (
		request, keyFile, fingerprint, label, protection, exp, approvedBy string
		subjects                                                          []string
		anyUser, reinstate, replace, create                               bool
		validity                                                          time.Duration
	)
	cmd := &cobra.Command{
		Use:   "approve",
		Short: "Approve a machine key from a request file (--request) or a JWK file (--key)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			if err := t.need(true, true, true); err != nil {
				return err
			}
			if (request == "") == (keyFile == "") {
				return errors.New("exactly one of --request and --key is required")
			}
			if anyUser == (len(subjects) > 0) {
				return errors.New("exactly one of --subject (repeatable) and --any-user is required")
			}
			for _, s := range subjects {
				if err := devices.CheckSubject(s); err != nil {
					return err
				}
			}
			var key devices.JWK
			if request != "" {
				data, err := readSmall(request, devices.MaxRequestFile)
				if err != nil {
					return err
				}
				r, err := devices.ParseRequest(data)
				if err != nil {
					return err
				}
				key = r.Key
				if label == "" {
					label = r.Name
				}
				if protection == "" {
					protection = r.Prot
				}
			} else {
				data, err := readSmall(keyFile, devices.MaxRequestFile)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(data, &key); err != nil {
					return fmt.Errorf("%s: %w", keyFile, err)
				}
				if err := key.Validate(); err != nil {
					return fmt.Errorf("%s: %w", keyFile, err)
				}
			}
			fp, err := fingerprintOf(key)
			if err != nil {
				return err
			}
			if fingerprint != "" {
				ref, err := devices.ParseFingerprint(fingerprint)
				if err != nil {
					return err
				}
				if !ref.Matches(fp) {
					return fmt.Errorf("the key's fingerprint is %s, not the %s that was expected", fp.Short(), fingerprint)
				}
			}
			fmt.Fprintf(out, "key fingerprint %s\n                %s\n", fp.Short(), fp.Hex())
			var expAt int64
			if exp != "" {
				at, err := time.Parse(time.RFC3339, exp)
				if err != nil {
					return fmt.Errorf("--exp: %w", err)
				}
				expAt = at.Unix()
			}
			if approvedBy == "" {
				approvedBy = osUser()
			}
			who := "any user"
			if len(subjects) > 0 {
				who = fmt.Sprint(subjects)
			}
			fmt.Fprintf(out, "approving %q (%s) for %s\n", label, protection, who)
			unlock, err := lockList(t.list)
			if err != nil {
				return err
			}
			defer unlock()
			var held *devices.List
			if create {
				if _, err := os.Lstat(t.list); err == nil {
					return fmt.Errorf("%s exists: --new creates a list and refuses to replace one", t.list)
				}
			} else if held, err = t.held(true); err != nil {
				return err
			}
			p, res, err := devices.Approve(held, t.audience, devices.ApproveParams{
				Key: key, Label: label, Protection: protection, Subjects: subjects,
				ApprovedBy: approvedBy, Exp: expAt, Reinstate: reinstate, Replace: replace,
				Now: clock(), Validity: validity,
			})
			if err != nil {
				return err
			}
			l, err := t.save(held, p)
			if err != nil {
				return err
			}
			report(out, l, res)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&request, "request", "", "approval request file (section 6.6.10)")
	f.StringVar(&keyFile, "key", "", "file with the machine public key as a JWK")
	f.StringVar(&fingerprint, "fingerprint", "", "the fingerprint the administrator expects (a check, not a source)")
	f.StringArrayVar(&subjects, "subject", nil, "subject allowed on this device, issuer#sub (repeatable)")
	f.BoolVar(&anyUser, "any-user", false, "the device may be used by any identity the server admits")
	f.StringVar(&label, "label", "", "device label (default: the request's name)")
	f.StringVar(&protection, "protection", "", "secure-enclave, tpm or software (default: the request's)")
	f.StringVar(&exp, "exp", "", "expiry of this entry, RFC 3339 (default: none)")
	f.BoolVar(&reinstate, "reinstate", false, "allow a revoked (tombstoned) key back")
	f.BoolVar(&replace, "replace", false, "replace the entry of an already approved key")
	f.StringVar(&approvedBy, "approved-by", "", "administrator recorded in the entry (default: the OS user)")
	f.DurationVar(&validity, "validity", devices.DefaultValidity, "validity of the new list")
	f.BoolVar(&create, "new", false, "create the list (the file must not exist)")
	return cmd
}

// ---- revoke ----

func (t *tool) revokeCmd() *cobra.Command {
	var (
		reason   string
		validity time.Duration
	)
	cmd := &cobra.Command{
		Use:   "revoke <fingerprint>",
		Short: "Revoke a machine key (a tombstone), short or full fingerprint",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := t.need(true, true, true); err != nil {
				return err
			}
			if reason == "" {
				return errors.New("--reason is required")
			}
			ref, err := devices.ParseFingerprint(args[0])
			if err != nil {
				return err
			}
			unlock, err := lockList(t.list)
			if err != nil {
				return err
			}
			defer unlock()
			held, err := t.held(true)
			if err != nil {
				return err
			}
			fp, err := held.Resolve(ref)
			if err != nil {
				return err
			}
			p, res, err := devices.Revoke(held, fp, reason, clock(), validity)
			if err != nil {
				return err
			}
			l, err := t.save(held, p)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "revoked %s\n", fp.Short())
			report(cmd.OutOrStdout(), l, res)
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "why the key is revoked (recorded in the tombstone)")
	cmd.Flags().DurationVar(&validity, "validity", devices.DefaultValidity, "validity of the new list")
	return cmd
}

// ---- sign (renewal) ----

func (t *tool) signCmd() *cobra.Command {
	var validity time.Duration
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Renew the list: same version and entries, later iat and exp",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := t.need(true, true, true); err != nil {
				return err
			}
			unlock, err := lockList(t.list)
			if err != nil {
				return err
			}
			defer unlock()
			held, err := t.held(true)
			if err != nil {
				return err
			}
			p, err := renewList(held, clock(), validity)
			if err != nil {
				return err
			}
			cand, err := devices.NewList(p)
			if err != nil {
				return err
			}
			if !devices.SameEntries(held, cand) {
				return errors.New("internal error: the renewed list differs from the held one")
			}
			l, err := t.save(held, p)
			if err != nil {
				return err
			}
			report(cmd.OutOrStdout(), l, devices.Result{})
			return nil
		},
	}
	cmd.Flags().DurationVar(&validity, "validity", devices.DefaultValidity, "validity of the renewed list")
	return cmd
}

// ---- show ----

func (t *tool) showCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Verify the list and print its status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := t.need(true, false, true); err != nil {
				return err
			}
			l, err := t.held(true)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			now := clock()
			state := "valid"
			if l.Expired(now.Unix()) {
				state = "EXPIRED"
			}
			ts := func(u int64) string { return time.Unix(u, 0).UTC().Format(time.RFC3339) }
			fmt.Fprintf(out, "signature ok; version %d; %s\n", l.Version, state)
			fmt.Fprintf(out, "iat %s\nexp %s\n", ts(l.Iat), ts(l.Exp))
			fmt.Fprintf(out, "%d device(s), %d revoked\n", len(l.Devices), len(l.Revoked))
			for i := range l.Devices {
				d := &l.Devices[i]
				fp, err := fingerprintOf(d.Key)
				if err != nil {
					return err
				}
				who := "any user"
				if len(d.Subjects) > 0 {
					who = fmt.Sprint(d.Subjects)
				}
				entry := "no expiry"
				if d.Exp != 0 {
					entry = "exp " + ts(d.Exp)
					if d.Expired(now.Unix()) {
						entry += " EXPIRED"
					}
				}
				fmt.Fprintf(out, "device %s %q %s %s %s\n", fp.Short(), d.Label, d.Protection, who, entry)
			}
			for _, r := range l.Revoked {
				fmt.Fprintf(out, "revoked %s at %s: %s\n", r.Fingerprint, ts(r.RevokedAt), r.Reason)
			}
			return nil
		},
	}
}
