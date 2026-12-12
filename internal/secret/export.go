package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
)

// ExportFormat identifies the file that Export writes and Import reads.
const ExportFormat = "autoflow-export-v1"

// ErrExport means an export file cannot be imported as it is: not an export, or encrypted
// with a key that is not at hand.
var ErrExport = errors.New("the export cannot be used")

// Export is the content of a store: its password entries and OTP accounts. Every secret is
// either sealed (the value as it is stored, which only the master key KeyID opens, and only
// under the same entry name) or in the clear.
type Export struct {
	Format    string       `json:"format"`
	KeyID     string       `json:"key_id,omitempty"` // master key of the sealed values
	Passwords []ExportPass `json:"passwords"`
	OTP       []ExportOTP  `json:"otp"`
}

// ExportPass is one password entry; exactly one of Sealed and Password is set.
type ExportPass struct {
	Name     string `json:"name"`
	User     string `json:"user,omitempty"`
	URL      string `json:"url,omitempty"`
	Sealed   string `json:"sealed,omitempty"`
	Password string `json:"password,omitempty"`
}

// ExportOTP is one OTP account; exactly one of Sealed and URI (an otpauth:// link) is set.
// Issuer and Account repeat what the link holds, for reading the file.
type ExportOTP struct {
	Name    string `json:"name"`
	Issuer  string `json:"issuer,omitempty"`
	Account string `json:"account,omitempty"`
	Sealed  string `json:"sealed,omitempty"`
	URI     string `json:"uri,omitempty"`
}

// Export reads the store's password entries and OTP accounts, all of them or those called
// names. Without plain the secrets stay encrypted: the store must be protected, and every
// value is checked against the key before it is written out, so that a file that cannot be
// imported again is never produced. With plain they are decrypted.
func (s OTPStore) Export(ctx context.Context, names []string, plain bool) (*Export, error) {
	if err := s.ring().check(); err != nil {
		return nil, err
	}
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	if !plain && s.Key == nil {
		return nil, errors.New("the store is not protected by a master key, so it has nothing encrypted to export: protect it first (`autoflow otp key migrate`), or export in the clear with --plain")
	}
	accounts, err := s.list(ctx)
	if err != nil {
		return nil, err
	}
	entries, err := s.pass().list(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if !slices.ContainsFunc(accounts, func(m OTPMeta) bool { return m.Name == n }) &&
			!slices.ContainsFunc(entries, func(m PassMeta) bool { return m.Name == n }) {
			return nil, fmt.Errorf("nothing is stored under the name %q (see autoflow pass list)", n)
		}
	}
	want := func(n string) bool { return len(names) == 0 || slices.Contains(names, n) }
	e := &Export{Format: ExportFormat, Passwords: []ExportPass{}, OTP: []ExportOTP{}}
	if !plain {
		e.KeyID = s.Key.ID()
	}
	for _, m := range entries {
		if !want(m.Name) {
			continue
		}
		pw, err := s.pass().Get(ctx, m.Name) // decrypts: proves the entry opens with this key
		if err != nil {
			return nil, err
		}
		p := ExportPass{Name: m.Name, User: m.User, URL: m.URL}
		if plain {
			p.Password = string(pw)
		} else {
			raw, err := s.pass().sealed(ctx, m.Name)
			if err != nil {
				Wipe(pw)
				return nil, err
			}
			p.Sealed = string(bytes.TrimSpace(raw))
		}
		Wipe(pw)
		e.Passwords = append(e.Passwords, p)
	}
	for _, m := range accounts {
		if !want(m.Name) {
			continue
		}
		k, err := s.Get(ctx, m.Name)
		if err != nil {
			return nil, err
		}
		o := ExportOTP{Name: m.Name, Issuer: k.Issuer, Account: k.Account}
		if plain {
			o.URI = k.URI()
		} else {
			raw, err := s.items().get(ctx, m.Name)
			if err != nil {
				Wipe(k.Secret)
				return nil, err
			}
			o.Sealed = string(bytes.TrimSpace(raw))
		}
		Wipe(k.Secret)
		e.OTP = append(e.OTP, o)
	}
	return e, nil
}

// What Import did with an entry.
const (
	ImportAdded    = "imported"
	ImportReplaced = "replaced"
	ImportKept     = "kept"    // already stored, and not overwritten
	ImportPlanned  = "planned" // dry-run: would be imported
	ImportFailed   = "failed"  // see Err
)

// ImportChange reports one entry of an Import.
type ImportChange struct {
	Name   string
	Kind   string // "" for an OTP account, KindPassword for a password entry
	Action string
	Exists bool  // the name was already stored
	Err    error // set when Action is ImportFailed; never contains a secret
}

// Import writes the entries of e into the store under their names. What is stored already
// is kept unless overwrite is set. Sealed values need the master key they were exported
// with; whatever form they came in, they are stored under the store's own rules (passwords
// always encrypted, OTP accounts encrypted when the store is protected). With dryRun every
// entry is read and checked, and nothing is written.
func (s OTPStore) Import(ctx context.Context, e *Export, overwrite, dryRun bool) ([]ImportChange, error) {
	if e == nil || e.Format != ExportFormat {
		return nil, fmt.Errorf("%w: it is not an autoflow export (expected \"format\": %q)", ErrExport, ExportFormat)
	}
	if err := s.ring().check(); err != nil {
		return nil, err
	}
	if !dryRun {
		if err := s.initFile(ctx); err != nil {
			return nil, err
		}
	}
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	if len(e.Passwords) > 0 {
		if err := s.pass().guardWrite(ctx); err != nil {
			return nil, err
		}
	}
	sealed := slices.ContainsFunc(e.Passwords, func(p ExportPass) bool { return p.Sealed != "" }) ||
		slices.ContainsFunc(e.OTP, func(o ExportOTP) bool { return o.Sealed != "" })
	if sealed {
		switch {
		case s.Key == nil:
			return nil, fmt.Errorf("%w: it is encrypted with master key %s; set %s or %s to that key", ErrExport, orUnknown(e.KeyID), MasterKeyEnv, MasterKeyFileEnv)
		case e.KeyID != "" && e.KeyID != s.Key.ID():
			return nil, fmt.Errorf("%w: it is encrypted with master key %s, but the key at hand is %s", ErrExport, e.KeyID, s.Key.ID())
		}
	}
	accounts, err := s.list(ctx)
	if err != nil {
		return nil, err
	}
	entries, err := s.pass().list(ctx)
	if err != nil {
		return nil, err
	}
	var res []ImportChange
	done := func(c ImportChange, err error) {
		switch {
		case err != nil:
			c.Action, c.Err = ImportFailed, err
		case c.Exists && !overwrite:
			c.Action = ImportKept
		case dryRun:
			c.Action = ImportPlanned
		case c.Exists:
			c.Action = ImportReplaced
		default:
			c.Action = ImportAdded
		}
		res = append(res, c)
	}
	seen := map[string]bool{}
	for _, p := range e.Passwords {
		c := ImportChange{Name: p.Name, Kind: KindPassword,
			Exists: slices.ContainsFunc(entries, func(m PassMeta) bool { return m.Name == p.Name })}
		done(c, s.importPass(ctx, p, seen, c.Exists, overwrite, dryRun))
	}
	seen = map[string]bool{}
	for _, o := range e.OTP {
		c := ImportChange{Name: o.Name,
			Exists: slices.ContainsFunc(accounts, func(m OTPMeta) bool { return m.Name == o.Name })}
		done(c, s.importOTP(ctx, o, seen, c.Exists, overwrite, dryRun))
	}
	return res, nil
}

func (s OTPStore) importPass(ctx context.Context, p ExportPass, seen map[string]bool, exists, overwrite, dryRun bool) error {
	if !ValidPassName(p.Name) {
		return errors.New("the name is not valid")
	}
	if seen[p.Name] {
		return errors.New("the name appears twice in the export")
	}
	seen[p.Name] = true
	if (p.Sealed == "") == (p.Password == "") {
		return errors.New("needs exactly one of sealed and password")
	}
	pw := []byte(p.Password)
	if p.Sealed != "" {
		var err error
		if pw, err = s.Key.OpenPass(p.Name, []byte(p.Sealed)); err != nil {
			return errors.New("does not open with this master key, or its data was changed")
		}
	}
	defer Wipe(pw)
	m := PassMeta{Name: p.Name, User: p.User, URL: p.URL}
	if err := CheckPassword(pw); err != nil {
		return err
	}
	if err := m.Check(); err != nil {
		return err
	}
	if dryRun || (exists && !overwrite) {
		return nil
	}
	return s.pass().put(ctx, p.Name, pw, m, s.Key, exists)
}

func (s OTPStore) importOTP(ctx context.Context, o ExportOTP, seen map[string]bool, exists, overwrite, dryRun bool) error {
	if !ValidOTPName(o.Name) {
		return errors.New("the name is not valid")
	}
	if seen[o.Name] {
		return errors.New("the name appears twice in the export")
	}
	seen[o.Name] = true
	if (o.Sealed == "") == (o.URI == "") {
		return errors.New("needs exactly one of sealed and uri")
	}
	uri := []byte(o.URI)
	if o.Sealed != "" {
		var err error
		if uri, err = s.Key.Open(o.Name, []byte(o.Sealed)); err != nil {
			return errors.New("does not open with this master key, or its data was changed")
		}
	}
	defer Wipe(uri)
	k, err := ParseOTPURI(string(uri))
	if err != nil {
		return fmt.Errorf("holds invalid data: %w", err)
	}
	defer Wipe(k.Secret)
	if dryRun || (exists && !overwrite) {
		return nil
	}
	return s.put(ctx, o.Name, k, s.Key, exists)
}

func orUnknown(s string) string {
	if s == "" {
		return "(not recorded)"
	}
	return s
}
