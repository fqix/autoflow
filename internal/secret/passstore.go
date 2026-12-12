package secret

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PassService is the service name for the password entries managed by `autoflow pass`. Each
// entry is one item with service=PassService and account=<name> whose value is the password
// sealed with the master key; the user name and URL are kept next to it (see items).
const PassService = "autoflow-pass"

// maxPassLen bounds a stored password. The value travels on one `security -i` command line.
const maxPassLen = 1024

var (
	// ErrPassNotFound means no password entry has the given name.
	ErrPassNotFound = errors.New("password entry not found")
	// ErrPassNeedsKey means the store has no master key yet. Unlike OTP accounts, passwords
	// are never stored in the clear.
	ErrPassNeedsKey = errors.New("passwords are only stored encrypted with a master key: create one with `autoflow otp key new`, then run `autoflow otp key migrate`")
)

// ValidPassName reports whether name can be used for a password entry. The rule is the one
// for OTP accounts: an entry and an account with the same name belong to one login.
func ValidPassName(name string) bool { return ValidOTPName(name) }

// PassMeta is the non-secret part of a password entry, safe to show. It is stored in the
// clear and is not covered by the master key.
type PassMeta struct {
	Name string `json:"name"`
	User string `json:"user,omitempty"`
	URL  string `json:"url,omitempty"`
}

// encode never returns "": secret-tool does not take an empty attribute value.
func (m PassMeta) encode() string {
	v := url.Values{}
	v.Set("user", m.User)
	v.Set("url", m.URL)
	return v.Encode()
}

func decodePassMeta(name, s string) PassMeta {
	m := PassMeta{Name: name}
	if v, err := url.ParseQuery(s); err == nil {
		m.User, m.URL = v.Get("user"), v.Get("url")
	}
	return m
}

// Fields returns what templates may read of the entry ({{.pass.<name>.user}}): only the
// fields that are set, so that reading a missing one is an error and not an empty string.
func (m PassMeta) Fields() map[string]string {
	f := map[string]string{}
	if m.User != "" {
		f["user"] = m.User
	}
	if m.URL != "" {
		f["url"] = m.URL
	}
	return f
}

// Check validates the user name and URL.
func (m PassMeta) Check() error {
	for what, v := range map[string]string{"user name": m.User, "URL": m.URL} {
		if len(v) > 512 {
			return fmt.Errorf("the %s is longer than 512 bytes", what)
		}
		if strings.ContainsFunc(v, unicode.IsControl) {
			return fmt.Errorf("the %s must not contain control characters", what)
		}
	}
	return nil
}

// CheckPassword validates a password before it is stored. The message never contains it.
func CheckPassword(pw []byte) error {
	switch {
	case len(pw) == 0:
		return errors.New("the password is empty")
	case len(pw) > maxPassLen:
		return fmt.Errorf("the password is longer than %d bytes", maxPassLen)
	case !utf8.Valid(pw):
		// An export is JSON, which cannot carry other bytes unchanged.
		return errors.New("the password is not valid UTF-8 text")
	}
	for _, c := range pw {
		if c == '\n' || c == '\r' || c == 0 {
			return errors.New("the password must be a single line")
		}
	}
	return nil
}

// PassStore keeps password entries in the platform secret store (see Keyring), always
// encrypted with the master key that protects the OTP accounts of the same store.
type PassStore struct {
	Run  Runner
	GOOS string // defaults to runtime.GOOS
	// Keychain optionally names a macOS keychain file; empty means the default keychain.
	Keychain string
	// File is as in OTPStore.
	File string
	// RunStderr is as in OTPStore.
	RunStderr func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Key is the master key. Reading a password and every change need it.
	Key *MasterKey
} // the same fields as OTPStore: the two convert into each other

func (s PassStore) items() items {
	return items{Run: s.Run, GOOS: s.GOOS, Keychain: s.Keychain, File: s.File, RunStderr: s.RunStderr, service: PassService}
}

// otp is the OTP accounts of the same store. The record of the store's master key lives
// with them.
func (s PassStore) otp() OTPStore {
	return OTPStore(s)
}

// guardWrite checks that an entry may be written: the store is protected, and with the key
// at hand.
func (s PassStore) guardWrite(ctx context.Context) error {
	mark, err := s.otp().KeyID(ctx)
	if err != nil {
		return err
	}
	switch {
	case mark == "" && s.File != "":
		// A new store file: the write that follows records the key (see OTPStore.initFile).
		if s.Key == nil {
			return ErrFileNeedsKey
		}
		return nil
	case mark == "":
		return ErrPassNeedsKey
	case s.Key == nil:
		return ErrOTPLocked
	case mark != s.Key.ID():
		return fmt.Errorf("%w (key id %s, stored accounts use %s)", ErrOTPKeyMismatch, s.Key.ID(), mark)
	}
	return nil
}

// Add stores the password under name with its metadata. An existing entry is replaced only
// with overwrite.
func (s PassStore) Add(ctx context.Context, name string, password []byte, m PassMeta, overwrite bool) error {
	if !ValidPassName(name) {
		return fmt.Errorf("invalid name %q: start with a letter; use letters, digits, '.', '_' and '-'", name)
	}
	if err := CheckPassword(password); err != nil {
		return err
	}
	if err := m.Check(); err != nil {
		return err
	}
	if err := s.items().ring().check(); err != nil {
		return err
	}
	if err := s.otp().initFile(ctx); err != nil {
		return err
	}
	if err := s.guardWrite(ctx); err != nil {
		return err
	}
	exists, err := s.items().exists(ctx, name)
	if err != nil {
		return err
	}
	if exists && !overwrite {
		return fmt.Errorf("password entry %q already exists (use --force to replace it)", name)
	}
	return s.put(ctx, name, password, m, s.Key, exists)
}

// put seals the password with key and writes the entry, without checking the store's key.
func (s PassStore) put(ctx context.Context, name string, password []byte, m PassMeta, key *MasterKey, exists bool) error {
	sealed, err := key.SealPass(name, password)
	if err != nil {
		return fmt.Errorf("encrypt %q: %w", name, err)
	}
	// Never echo the secret back, even if the tool repeats its input in an error.
	scrub := func(msg string) string { return strings.ReplaceAll(msg, string(password), "******") }
	it := s.items()
	if err := it.write(ctx, name, "autoflow password: "+name, m.encode(), sealed, exists, scrub); err != nil {
		return err
	}
	if ok, err := it.exists(ctx, name); err != nil || !ok {
		return fmt.Errorf("%q not found in the secret store after writing it (%v)", name, err)
	}
	return nil
}

// sealed returns the stored value of name, which is always ciphertext.
func (s PassStore) sealed(ctx context.Context, name string) ([]byte, error) {
	out, err := s.items().get(ctx, name)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrPassNotFound, name)
		}
		return nil, err
	}
	if !IsSealedPass(out) {
		Wipe(out)
		return nil, fmt.Errorf("password entry %q holds data that `autoflow pass` did not write", name)
	}
	return out, nil
}

// Get returns the password stored under name. Callers must Wipe it.
func (s PassStore) Get(ctx context.Context, name string) ([]byte, error) {
	out, err := s.sealed(ctx, name)
	if err != nil {
		return nil, err
	}
	if s.Key == nil {
		return nil, fmt.Errorf("password entry %q: %w", name, ErrOTPLocked)
	}
	plain, err := s.Key.OpenPass(name, out)
	if err != nil {
		if mark, err := s.otp().KeyID(ctx); err == nil && mark != "" && mark != s.Key.ID() {
			return nil, fmt.Errorf("password entry %q: %w (key id %s, stored accounts use %s)", name, ErrOTPKeyMismatch, s.Key.ID(), mark)
		}
		return nil, fmt.Errorf("password entry %q cannot be decrypted: its data was changed, or it was encrypted with another key", name)
	}
	return plain, nil
}

// Meta returns the user name and URL of an entry. They are stored in the clear, so this
// reads no secret and needs no master key: a flow's plan (--dry-run) can show them.
func (s PassStore) Meta(ctx context.Context, name string) (PassMeta, error) {
	if !ValidPassName(name) {
		return PassMeta{}, fmt.Errorf("%w: %s", ErrPassNotFound, name)
	}
	meta, ok, err := s.items().meta(ctx, name)
	if err != nil {
		return PassMeta{}, err
	}
	if !ok {
		return PassMeta{}, fmt.Errorf("%w: %s", ErrPassNotFound, name)
	}
	return decodePassMeta(name, meta), nil
}

// SetMeta replaces the user name and URL of an entry and keeps its password.
func (s PassStore) SetMeta(ctx context.Context, name string, m PassMeta) error {
	if err := m.Check(); err != nil {
		return err
	}
	if err := s.items().ring().check(); err != nil {
		return err
	}
	if err := s.guardWrite(ctx); err != nil {
		return err
	}
	// The password is read and sealed again rather than copied: an entry that does not open
	// with this key is not touched.
	pw, err := s.Get(ctx, name)
	if err != nil {
		return err
	}
	defer Wipe(pw)
	return s.put(ctx, name, pw, m, s.Key, true)
}

// Delete removes the entry.
func (s PassStore) Delete(ctx context.Context, name string) error {
	it := s.items()
	if err := it.ring().check(); err != nil {
		return err
	}
	if err := s.otp().guard(ctx); err != nil {
		return err
	}
	exists, err := it.exists(ctx, name)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: %s", ErrPassNotFound, name)
	}
	return it.remove(ctx, name)
}

// List returns the non-secret part of every entry, sorted by name.
func (s PassStore) List(ctx context.Context) ([]PassMeta, error) {
	if err := s.items().ring().check(); err != nil {
		return nil, err
	}
	if err := s.otp().guard(ctx); err != nil {
		return nil, err
	}
	return s.list(ctx)
}

// list is List without the master key check.
func (s PassStore) list(ctx context.Context) ([]PassMeta, error) {
	its, err := s.items().list(ctx, ValidPassName)
	if err != nil {
		return nil, err
	}
	var res []PassMeta
	for _, it := range its {
		res = append(res, decodePassMeta(it.Name, it.Meta))
	}
	return res, nil
}

// verifyOne is the password part of Migrate: an entry is encrypted already, so it is only
// checked against the key.
func (s PassStore) verifyOne(ctx context.Context, name string) OTPChange {
	pw, err := s.Get(ctx, name)
	Wipe(pw)
	if err != nil {
		return OTPChange{Name: name, Kind: KindPassword, Action: OTPFailed, Err: errors.New("is encrypted with another key, or its data was changed")}
	}
	return OTPChange{Name: name, Kind: KindPassword, Action: OTPUnchanged}
}

// rotateOne is the password part of Rotate.
func (s PassStore) rotateOne(ctx context.Context, name string, next *MasterKey) OTPChange {
	fail := func(err error) OTPChange {
		return OTPChange{Name: name, Kind: KindPassword, Action: OTPFailed, Err: err}
	}
	raw, err := s.sealed(ctx, name)
	if err != nil {
		return fail(err)
	}
	plain, err := s.Key.OpenPass(name, raw)
	if err != nil {
		done, err := next.OpenPass(name, raw)
		Wipe(done)
		if err == nil {
			return OTPChange{Name: name, Kind: KindPassword, Action: OTPUnchanged}
		}
		return fail(errors.New("opens with neither the current nor the new key"))
	}
	defer Wipe(plain)
	m, err := s.Meta(ctx, name)
	if err != nil {
		return fail(err)
	}
	if err := s.put(ctx, name, plain, m, next, true); err != nil {
		return fail(err)
	}
	return OTPChange{Name: name, Kind: KindPassword, Action: OTPRotated}
}
