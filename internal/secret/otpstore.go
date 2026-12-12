package secret

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// OTPService is the service name for OTP accounts managed by autoflow. Each account is one
// item with service=OTPService and account=<name> whose value is the otpauth:// URI; the
// non-secret parameters are kept next to it (macOS: the item comment, Linux: the "meta"
// attribute) so accounts can be listed without reading secrets.
const OTPService = "autoflow-otp"

// ErrOTPNotFound means no OTP account has the given name.
var ErrOTPNotFound = errors.New("OTP account not found")

// Errors of a store protected by a master key (see MasterKey). Once a store is protected,
// every operation on it needs the key: reading a seed proves it by decrypting, everything
// else by matching the key id recorded in the store.
var (
	// ErrOTPLocked means the store is protected and no master key was given.
	ErrOTPLocked = errors.New("the OTP accounts and passwords are protected by a master key: set " + MasterKeyEnv + " or " + MasterKeyFileEnv)
	// ErrOTPKeyMismatch means the master key is not the one the store was protected with.
	ErrOTPKeyMismatch = errors.New("the OTP master key does not match the stored accounts")
	// ErrOTPUnprotected means a master key was given for accounts that are not encrypted yet.
	ErrOTPUnprotected = errors.New("a master key is set, but the OTP accounts are not encrypted yet: run `autoflow otp key migrate`")
)

// keyMarkAccount is the item that records the id of the store's master key. It is not a
// valid account name, so it can never clash with an account.
const keyMarkAccount = ".master-key-id"

var otpNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// ValidOTPName reports whether name can be used for an OTP account.
func ValidOTPName(name string) bool { return otpNameRe.MatchString(name) }

// OTPStore keeps OTP accounts in the platform secret store (see Keyring).
type OTPStore struct {
	Run  Runner
	GOOS string // defaults to runtime.GOOS
	// Keychain optionally names a macOS keychain file; empty means the default keychain.
	Keychain string
	// File, when set, is a store file that takes the place of the platform store (see
	// filestore.go): it only holds encrypted entries, so writing to it needs Key.
	File string
	// RunStderr runs a command with stdout discarded and returns its stderr; used for
	// secret-tool search, which prints attributes on stderr and secrets on stdout.
	// Defaults to ExecStderr.
	RunStderr func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Key is the master key, or nil. A store that was protected with one cannot be used
	// without it.
	Key *MasterKey
}

func (s OTPStore) ring() Keyring {
	return Keyring{Run: s.Run, GOOS: s.GOOS, Keychain: s.Keychain, File: s.File}
}

// items is where the accounts live in the secret store.
func (s OTPStore) items() items {
	return items{Run: s.Run, GOOS: s.GOOS, Keychain: s.Keychain, File: s.File, RunStderr: s.RunStderr, service: OTPService}
}

// initFile makes a store file that has no master key yet a protected one, with the key at
// hand: the first write decides which key the file belongs to. It does nothing for a
// platform store, where that is what `otp key migrate` is for.
func (s OTPStore) initFile(ctx context.Context) error {
	if s.File == "" || s.Key == nil {
		return nil
	}
	mark, err := s.KeyID(ctx)
	if err != nil || mark != "" {
		return err
	}
	return s.setKeyID(ctx, s.Key.ID())
}

// pass is the password entries that share this store's master key.
func (s OTPStore) pass() PassStore {
	return PassStore(s)
}

// KeyID returns the id of the master key the store is protected with, or "" for a store
// that holds plain otpauth:// links.
func (s OTPStore) KeyID(ctx context.Context) (string, error) {
	v, err := s.ring().Get(ctx, OTPService, keyMarkAccount)
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	id, ok := strings.CutPrefix(strings.TrimSpace(string(v)), "v1:")
	if !ok || id == "" {
		return "", errors.New("the master key record in the secret store is damaged")
	}
	return id, nil
}

// guard checks that the store may be used with the key at hand: none for a plain store,
// the matching one for a protected store.
func (s OTPStore) guard(ctx context.Context) error {
	mark, err := s.KeyID(ctx)
	if err != nil {
		return err
	}
	switch {
	case s.Key == nil && mark == "":
		return nil
	case s.Key == nil:
		return ErrOTPLocked
	case mark == "" && s.File != "":
		return nil // a new store file: nothing in it yet, and the first write records the key
	case mark == "":
		return ErrOTPUnprotected
	case mark != s.Key.ID():
		return fmt.Errorf("%w (key id %s, stored accounts use %s)", ErrOTPKeyMismatch, s.Key.ID(), mark)
	}
	return nil
}

// Add stores the key under name, encrypted when the store has a master key. An existing
// account is replaced only with overwrite. The value is passed on stdin (security -i /
// secret-tool store), never in argv.
func (s OTPStore) Add(ctx context.Context, name string, k OTPKey, overwrite bool) error {
	if !ValidOTPName(name) {
		return fmt.Errorf("invalid name %q: start with a letter; use letters, digits, '.', '_' and '-'", name)
	}
	if err := s.ring().check(); err != nil {
		return err
	}
	if err := s.initFile(ctx); err != nil {
		return err
	}
	if err := s.guard(ctx); err != nil {
		return err
	}
	exists, err := s.exists(ctx, name)
	if err != nil {
		return err
	}
	if exists && !overwrite {
		return fmt.Errorf("OTP account %q already exists (use --force to replace it)", name)
	}
	return s.put(ctx, name, k, s.Key, exists)
}

// put writes the account, sealed with key when there is one, without checking the store's
// key: Add, Migrate and Rotate do that in their own way.
func (s OTPStore) put(ctx context.Context, name string, k OTPKey, key *MasterKey, exists bool) error {
	if s.File != "" && key == nil {
		return ErrFileNeedsKey
	}
	m := k.Meta()
	m.Name = name
	m.Sealed = key != nil
	uri := []byte(k.URI())
	defer Wipe(uri)
	value := uri
	if key != nil {
		sealed, err := key.Seal(name, uri)
		if err != nil {
			return fmt.Errorf("encrypt %q: %w", name, err)
		}
		value = sealed
	}
	// Never echo the secret back, even if the tool repeats its input in an error.
	scrub := func(msg string) string {
		msg = strings.ReplaceAll(msg, string(uri), "******")
		return strings.ReplaceAll(msg, string(k.Secret), "******")
	}
	if err := s.write(ctx, name, "autoflow OTP: "+name, m.encode(), value, exists, scrub); err != nil {
		return err
	}
	if ok, err := s.exists(ctx, name); err != nil || !ok {
		return fmt.Errorf("%q not found in the secret store after writing it (%v)", name, err)
	}
	return nil
}

// write stores value as the item of account, with meta next to it (see items).
func (s OTPStore) write(ctx context.Context, account, label, meta string, value []byte, exists bool, scrub func(string) string) error {
	return s.items().write(ctx, account, label, meta, value, exists, scrub)
}

// setKeyID records id as the store's master key.
func (s OTPStore) setKeyID(ctx context.Context, id string) error {
	prev, err := s.KeyID(ctx)
	if err != nil {
		return err
	}
	return s.write(ctx, keyMarkAccount, "autoflow OTP master key id", "key-id", []byte("v1:"+id), prev != "", func(m string) string { return m })
}

// Get returns the key stored under name. In a protected store this is where the master key
// is verified: the account only decrypts with it. Callers must Wipe the returned Secret.
func (s OTPStore) Get(ctx context.Context, name string) (OTPKey, error) {
	out, err := s.ring().Get(ctx, OTPService, name)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return OTPKey{}, fmt.Errorf("%w: %s", ErrOTPNotFound, name)
		}
		return OTPKey{}, err
	}
	defer Wipe(out)
	plain := out
	switch {
	case IsSealed(out):
		if s.Key == nil {
			return OTPKey{}, fmt.Errorf("OTP account %q: %w", name, ErrOTPLocked)
		}
		if plain, err = s.Key.Open(name, out); err != nil {
			return OTPKey{}, s.openError(ctx, name)
		}
		defer Wipe(plain)
	case s.Key != nil:
		return OTPKey{}, fmt.Errorf("OTP account %q: %w", name, ErrOTPUnprotected)
	default:
		// A plain account, no key: fine in a plain store. In a protected one (a migration or
		// rotation that did not finish) it is as locked as the encrypted accounts.
		if mark, err := s.KeyID(ctx); err != nil {
			return OTPKey{}, err
		} else if mark != "" {
			return OTPKey{}, fmt.Errorf("OTP account %q: %w", name, ErrOTPLocked)
		}
	}
	k, err := ParseOTPURI(string(plain))
	if err != nil {
		return OTPKey{}, fmt.Errorf("OTP account %q holds invalid data: %w", name, err)
	}
	return k, nil
}

// openError explains why an account did not decrypt: the wrong key, or changed data.
func (s OTPStore) openError(ctx context.Context, name string) error {
	if mark, err := s.KeyID(ctx); err == nil && mark != "" && mark != s.Key.ID() {
		return fmt.Errorf("OTP account %q: %w (key id %s, stored accounts use %s)", name, ErrOTPKeyMismatch, s.Key.ID(), mark)
	}
	return fmt.Errorf("OTP account %q cannot be decrypted: its data was changed, or it was encrypted with another key", name)
}

// exists checks for the account (see items.exists).
func (s OTPStore) exists(ctx context.Context, name string) (bool, error) {
	return s.items().exists(ctx, name)
}

// Delete removes the account.
func (s OTPStore) Delete(ctx context.Context, name string) error {
	if err := s.ring().check(); err != nil {
		return err
	}
	if err := s.guard(ctx); err != nil {
		return err
	}
	exists, err := s.exists(ctx, name)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: %s", ErrOTPNotFound, name)
	}
	return s.items().remove(ctx, name)
}

// List returns the non-secret metadata of every account, sorted by name.
func (s OTPStore) List(ctx context.Context) ([]OTPMeta, error) {
	if err := s.ring().check(); err != nil {
		return nil, err
	}
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	return s.list(ctx)
}

// list is List without the master key check.
func (s OTPStore) list(ctx context.Context) ([]OTPMeta, error) {
	its, err := s.items().list(ctx, ValidOTPName)
	if err != nil {
		return nil, err
	}
	var res []OTPMeta
	for _, it := range its {
		res = append(res, decodeMeta(it.Name, it.Meta))
	}
	return res, nil
}

// Code computes the current code for name and the seconds left in its period.
func (s OTPStore) Code(ctx context.Context, name string, now time.Time) (string, int, error) {
	k, err := s.Get(ctx, name)
	if err != nil {
		return "", 0, err
	}
	defer Wipe(k.Secret)
	return k.CodeAt(now)
}

// CodeAt computes the key's code at now and the seconds it stays valid.
func (k OTPKey) CodeAt(now time.Time) (string, int, error) {
	code, err := TOTP(k.Secret, now, k.Period, k.Digits, k.Algorithm)
	if err != nil {
		return "", 0, err
	}
	left := k.Period - int(now.Unix()%int64(k.Period))
	return string(code), left, nil
}

// blobValue extracts the value of `"acct"<blob>="name"` lines; <NULL> and hex forms give "".
func blobValue(line string) string {
	_, v, _ := strings.Cut(line, "=")
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return ""
}

// quoteSec quotes a word for the security -i command line: double quotes, with \ and " escaped.
func quoteSec(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func firstLineStr(s string) string {
	if before, _, ok := strings.Cut(s, "\n"); ok {
		return before
	}
	return s
}

// parseSecretToolAttrs reads the "attribute.KEY = VALUE" lines secret-tool search prints for
// each item (on stderr). The order of attributes within an item is not fixed, so an item ends
// when a key repeats.
func parseSecretToolAttrs(out []byte) []map[string]string {
	var res []map[string]string
	cur := map[string]string{}
	flush := func() {
		if len(cur) > 0 {
			res = append(res, cur)
		}
		cur = map[string]string{}
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok || !strings.HasPrefix(k, "attribute.") {
			continue
		}
		k = strings.TrimPrefix(k, "attribute.")
		if _, dup := cur[k]; dup {
			flush()
		}
		cur[k] = v
	}
	flush()
	return res
}
