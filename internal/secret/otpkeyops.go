package secret

import (
	"context"
	"errors"
	"fmt"
)

// What Migrate and Rotate did with an account.
const (
	OTPEncrypted = "encrypted" // was a plain link, now sealed with the master key
	OTPRotated   = "rotated"   // re-sealed with the new master key
	OTPUnchanged = "unchanged" // already sealed with the right key
	OTPPlanned   = "planned"   // dry-run: would be encrypted
	OTPFailed    = "failed"    // see Err
)

// KindPassword is OTPChange.Kind for a password entry.
const KindPassword = "password"

// OTPChange reports one account or password entry of a Migrate or Rotate.
type OTPChange struct {
	Name   string
	Kind   string // "" for an OTP account, KindPassword for a password entry
	Action string
	Err    error // set when Action is OTPFailed; never contains a secret
}

// OTPKeyStatus describes how a store is protected.
type OTPKeyStatus struct {
	StoreKeyID string   // id of the master key the store is protected with; "" when unprotected
	Sealed     []string // accounts marked as encrypted
	Plain      []string // accounts still stored as plain links
	Passwords  []string // password entries, which are always encrypted
}

// KeyStatus reads the protection state. It reads no secret, so it needs no master key; the
// per-account state comes from the metadata kept next to each value.
func (s OTPStore) KeyStatus(ctx context.Context) (OTPKeyStatus, error) {
	var st OTPKeyStatus
	if err := s.ring().check(); err != nil {
		return st, err
	}
	var err error
	if st.StoreKeyID, err = s.KeyID(ctx); err != nil {
		return st, err
	}
	list, err := s.list(ctx)
	if err != nil {
		return st, err
	}
	for _, m := range list {
		if m.Sealed {
			st.Sealed = append(st.Sealed, m.Name)
		} else {
			st.Plain = append(st.Plain, m.Name)
		}
	}
	pws, err := s.pass().list(ctx)
	if err != nil {
		return st, err
	}
	for _, m := range pws {
		st.Passwords = append(st.Passwords, m.Name)
	}
	return st, nil
}

// errNeedKey is ErrOTPLocked for operations that are about the key itself.
var errNeedKey = errors.New("no master key: set " + MasterKeyEnv + " or " + MasterKeyFileEnv)

// Migrate protects the store with s.Key: it records the key's id and encrypts every account
// that is still a plain otpauth:// link. It can be repeated; accounts that are already
// encrypted, and password entries, which always are, are only checked. With dryRun nothing
// is written.
func (s OTPStore) Migrate(ctx context.Context, dryRun bool) ([]OTPChange, error) {
	if s.Key == nil {
		return nil, errNeedKey
	}
	if err := s.ring().check(); err != nil {
		return nil, err
	}
	mark, err := s.KeyID(ctx)
	if err != nil {
		return nil, err
	}
	if mark != "" && mark != s.Key.ID() {
		return nil, fmt.Errorf("%w (key id %s, stored accounts use %s)", ErrOTPKeyMismatch, s.Key.ID(), mark)
	}
	list, err := s.list(ctx)
	if err != nil {
		return nil, err
	}
	// The id goes in first: from here on the store counts as protected, so an interrupted
	// run leaves plain accounts that are refused until Migrate is run again, never the
	// reverse (encrypted accounts in a store that looks unprotected).
	if mark == "" && !dryRun {
		if err := s.setKeyID(ctx, s.Key.ID()); err != nil {
			return nil, err
		}
	}
	pws, err := s.pass().list(ctx)
	if err != nil {
		return nil, err
	}
	var res []OTPChange
	for _, m := range list {
		res = append(res, s.migrateOne(ctx, m.Name, dryRun))
	}
	for _, m := range pws {
		res = append(res, s.pass().verifyOne(ctx, m.Name))
	}
	return res, nil
}

func (s OTPStore) migrateOne(ctx context.Context, name string, dryRun bool) OTPChange {
	fail := func(err error) OTPChange { return OTPChange{Name: name, Action: OTPFailed, Err: err} }
	raw, err := s.ring().Get(ctx, OTPService, name)
	if err != nil {
		return fail(err)
	}
	defer Wipe(raw)
	if IsSealed(raw) {
		plain, err := s.Key.Open(name, raw)
		Wipe(plain)
		if err != nil {
			return fail(errors.New("is encrypted with another key, or its data was changed"))
		}
		return OTPChange{Name: name, Action: OTPUnchanged}
	}
	k, err := ParseOTPURI(string(raw))
	if err != nil {
		return fail(fmt.Errorf("holds invalid data: %w", err))
	}
	defer Wipe(k.Secret)
	if dryRun {
		return OTPChange{Name: name, Action: OTPPlanned}
	}
	if err := s.put(ctx, name, k, s.Key, true); err != nil {
		return fail(err)
	}
	return OTPChange{Name: name, Action: OTPEncrypted}
}

// Rotate re-encrypts every account and every password entry from s.Key to next and then
// records next as the store's key. It can be repeated after an interruption: what already
// opens with next is left alone, and the recorded key only changes once everything does.
func (s OTPStore) Rotate(ctx context.Context, next *MasterKey) ([]OTPChange, error) {
	if s.Key == nil || next == nil {
		return nil, errors.New("rotation needs the current key in " + MasterKeyEnv + " (or " + MasterKeyFileEnv + ") and the new one in " + MasterKeyNewEnv + " (or " + MasterKeyNewFileEnv + ")")
	}
	if err := s.ring().check(); err != nil {
		return nil, err
	}
	if s.Key.ID() == next.ID() {
		return nil, errors.New("the new master key is the same as the current one")
	}
	mark, err := s.KeyID(ctx)
	if err != nil {
		return nil, err
	}
	switch mark {
	case "":
		return nil, errors.New("the OTP accounts are not protected by a master key, so there is nothing to rotate: run `autoflow otp key migrate`")
	case s.Key.ID(), next.ID(): // next: an earlier rotation got as far as recording the key
	default:
		return nil, fmt.Errorf("%w (key id %s, stored accounts use %s)", ErrOTPKeyMismatch, s.Key.ID(), mark)
	}
	list, err := s.list(ctx)
	if err != nil {
		return nil, err
	}
	pws, err := s.pass().list(ctx)
	if err != nil {
		return nil, err
	}
	var res []OTPChange
	failed := false
	for _, m := range list {
		c := s.rotateOne(ctx, m.Name, next)
		failed = failed || c.Action == OTPFailed
		res = append(res, c)
	}
	for _, m := range pws {
		c := s.pass().rotateOne(ctx, m.Name, next)
		failed = failed || c.Action == OTPFailed
		res = append(res, c)
	}
	if !failed && mark != next.ID() {
		if err := s.setKeyID(ctx, next.ID()); err != nil {
			return res, err
		}
	}
	return res, nil
}

func (s OTPStore) rotateOne(ctx context.Context, name string, next *MasterKey) OTPChange {
	fail := func(err error) OTPChange { return OTPChange{Name: name, Action: OTPFailed, Err: err} }
	raw, err := s.ring().Get(ctx, OTPService, name)
	if err != nil {
		return fail(err)
	}
	defer Wipe(raw)
	if !IsSealed(raw) {
		return fail(errors.New("is not encrypted yet: run `autoflow otp key migrate` first"))
	}
	plain, err := s.Key.Open(name, raw)
	if err != nil {
		done, err := next.Open(name, raw)
		Wipe(done)
		if err == nil {
			return OTPChange{Name: name, Action: OTPUnchanged}
		}
		return fail(errors.New("opens with neither the current nor the new key"))
	}
	defer Wipe(plain)
	k, err := ParseOTPURI(string(plain))
	if err != nil {
		return fail(fmt.Errorf("holds invalid data: %w", err))
	}
	defer Wipe(k.Secret)
	if err := s.put(ctx, name, k, next, true); err != nil {
		return fail(err)
	}
	return OTPChange{Name: name, Action: OTPRotated}
}
