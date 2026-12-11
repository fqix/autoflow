package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

func mustKey(t *testing.T) *MasterKey {
	t.Helper()
	k, err := NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestMasterKeyText(t *testing.T) {
	k := mustKey(t)
	text := k.Text()
	if !regexp.MustCompile(`^afk1_[A-Za-z0-9_-]{43}$`).Match(text) {
		t.Fatalf("text form: %q", text)
	}
	back, err := ParseMasterKey(append([]byte("  "), append(text, '\n')...))
	if err != nil || back.ID() != k.ID() || !bytes.Equal(back.raw, k.raw) {
		t.Fatalf("round trip: %v", err)
	}
	if id := k.ID(); !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id) || id == mustKey(t).ID() {
		t.Fatalf("id: %q", id)
	}
	// Printing the key by accident shows the id, never the key.
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%v %s", k, k)} {
		if strings.Contains(s, string(text[5:])) || !strings.Contains(s, k.ID()) {
			t.Fatalf("printed form leaks or lacks the id: %q", s)
		}
	}
	for name, bad := range map[string]string{
		"empty":      "",
		"no prefix":  string(text[5:]),
		"old prefix": "afk0_" + string(text[5:]),
		"short":      string(text[:20]),
		"long":       string(text) + "AAAA",
		"not base64": "afk1_" + strings.Repeat("*", 43),
	} {
		_, err := ParseMasterKey([]byte(bad))
		if !errors.Is(err, ErrBadMasterKey) {
			t.Errorf("%s: want ErrBadMasterKey, got %v", name, err)
		} else if len(bad) > 8 && strings.Contains(err.Error(), bad[5:]) {
			t.Errorf("%s: the error must not repeat the input", name)
		}
	}
	k.Wipe()
	if !bytes.Equal(k.raw, make([]byte, masterKeyLen)) {
		t.Fatal("Wipe must zero the key")
	}
}

func TestMasterKeySealOpen(t *testing.T) {
	k, other := mustKey(t), mustKey(t)
	plain := []byte("otpauth://totp/A:a?" + "secret=" + demoSeed)
	sealed, err := k.Seal("acct", plain)
	if err != nil || !IsSealed(sealed) || bytes.Contains(sealed, []byte(demoSeed)) {
		t.Fatalf("seal: %q %v", sealed, err)
	}
	again, _ := k.Seal("acct", plain)
	if bytes.Equal(sealed, again) {
		t.Fatal("two seals of the same value must differ (random nonce)")
	}
	got, err := k.Open("acct", append(sealed, '\n'))
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %q %v", got, err)
	}
	flipped := append([]byte(nil), sealed...)
	flipped[len(flipped)-3] ^= 1
	for name, c := range map[string]struct {
		key  *MasterKey
		acct string
		data []byte
	}{
		"another key":     {other, "acct", sealed},
		"another account": {k, "acct2", sealed},
		"changed data":    {k, "acct", flipped},
		"truncated":       {k, "acct", sealed[:len(sealedPrefix)+10]},
		"not sealed":      {k, "acct", plain},
		"only the prefix": {k, "acct", []byte(sealedPrefix)},
	} {
		if out, err := c.key.Open(c.acct, c.data); err == nil {
			t.Errorf("%s: opened to %q", name, out)
		}
	}
	if IsSealed(plain) || IsSealed(nil) || !IsSealed([]byte("  "+sealedPrefix+"x")) {
		t.Fatal("IsSealed")
	}
}

// protectedStoreScenario walks one store through the whole life of a master key: plain
// accounts, migration, use with and without the key, a wrong key, a moved value, rotation
// and a rotation that was interrupted. mk returns the store under test with the given key.
func protectedStoreScenario(t *testing.T, mk func(key *MasterKey) OTPStore) {
	t.Helper()
	ctx := context.Background()
	k1, k2 := mustKey(t), mustKey(t)
	plain, with1, with2 := mk(nil), mk(k1), mk(k2)
	acct := func(issuer string) OTPKey {
		k, err := ParseOTPInput([]byte(demoSeed), OTPKey{Issuer: issuer, Account: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	raw := func(name string) []byte {
		t.Helper()
		v, err := plain.ring().Get(ctx, OTPService, name)
		if err != nil {
			t.Fatalf("raw %s: %v", name, err)
		}
		return v
	}
	actions := func(cs []OTPChange) string {
		var b []string
		for _, c := range cs {
			b = append(b, c.Name+":"+c.Action)
		}
		return strings.Join(b, " ")
	}
	wantErr := func(what string, err, target error) {
		t.Helper()
		if !errors.Is(err, target) {
			t.Fatalf("%s: want %v, got %v", what, target, err)
		}
	}

	// A plain store works without a key and refuses to be used with one until it is migrated.
	for _, n := range []string{"a", "b"} {
		if err := plain.Add(ctx, n, acct("Iss-"+n), false); err != nil {
			t.Fatal(err)
		}
	}
	st, err := plain.KeyStatus(ctx)
	if err != nil || st.StoreKeyID != "" || strings.Join(st.Plain, ",") != "a,b" || len(st.Sealed) != 0 {
		t.Fatalf("status of a plain store: %+v %v", st, err)
	}
	_, err = with1.List(ctx)
	wantErr("list with a key before migrating", err, ErrOTPUnprotected)
	_, err = with1.Get(ctx, "a")
	wantErr("get with a key before migrating", err, ErrOTPUnprotected)
	wantErr("add with a key before migrating", with1.Add(ctx, "c", acct("C"), false), ErrOTPUnprotected)
	if _, err := plain.Migrate(ctx, false); err == nil {
		t.Fatal("migrate needs a key")
	}

	// Migration: a dry run writes nothing, the real one encrypts everything and can be repeated.
	cs, err := with1.Migrate(ctx, true)
	if id, _ := plain.KeyID(ctx); err != nil || actions(cs) != "a:planned b:planned" || id != "" || IsSealed(raw("a")) {
		t.Fatalf("dry run: %s %v id=%q", actions(cs), err, id)
	}
	cs, err = with1.Migrate(ctx, false)
	if id, _ := plain.KeyID(ctx); err != nil || actions(cs) != "a:encrypted b:encrypted" || id != k1.ID() {
		t.Fatalf("migrate: %s %v id=%q", actions(cs), err, id)
	}
	if v := raw("a"); !IsSealed(v) || bytes.Contains(v, []byte(demoSeed)) {
		t.Fatalf("the stored value must be ciphertext: %q", v)
	}
	if cs, err = with1.Migrate(ctx, false); err != nil || actions(cs) != "a:unchanged b:unchanged" {
		t.Fatalf("migrate again: %s %v", actions(cs), err)
	}

	// Without the key nothing works, except asking how the store is protected.
	_, err = plain.List(ctx)
	wantErr("list without the key", err, ErrOTPLocked)
	_, err = plain.Get(ctx, "a")
	wantErr("get without the key", err, ErrOTPLocked)
	_, _, err = plain.Code(ctx, "a", time.Unix(59, 0))
	wantErr("code without the key", err, ErrOTPLocked)
	wantErr("add without the key", plain.Add(ctx, "c", acct("C"), false), ErrOTPLocked)
	wantErr("delete without the key", plain.Delete(ctx, "a"), ErrOTPLocked)
	st, err = plain.KeyStatus(ctx)
	if err != nil || st.StoreKeyID != k1.ID() || strings.Join(st.Sealed, ",") != "a,b" || len(st.Plain) != 0 {
		t.Fatalf("status of a protected store: %+v %v", st, err)
	}

	// With the key everything works as before, and new accounts are stored encrypted.
	got, err := with1.Get(ctx, "a")
	if err != nil || string(got.Secret) != demoSeed || got.Issuer != "Iss-a" {
		t.Fatalf("get with the key: %+v %v", got, err)
	}
	code, _, err := with1.Code(ctx, "b", time.Unix(59, 0))
	if want, _ := TOTP([]byte(demoSeed), time.Unix(59, 0), 30, 6, "SHA1"); err != nil || code != string(want) {
		t.Fatalf("code with the key: %s %v", code, err)
	}
	if err := with1.Add(ctx, "c", acct("C"), false); err != nil || !IsSealed(raw("c")) {
		t.Fatalf("add with the key: %v", err)
	}
	list, err := with1.List(ctx)
	if err != nil || len(list) != 3 || list[0].Name != "a" || !list[2].Sealed || list[2].Issuer != "C" {
		t.Fatalf("list with the key (the key record is not an account): %+v %v", list, err)
	}

	// Another key is told apart from a missing one.
	_, err = with2.List(ctx)
	wantErr("list with another key", err, ErrOTPKeyMismatch)
	_, err = with2.Get(ctx, "a")
	wantErr("get with another key", err, ErrOTPKeyMismatch)
	_, err = with2.Migrate(ctx, false)
	wantErr("migrate with another key", err, ErrOTPKeyMismatch)

	// A value moved to another account does not open, even with the right key.
	keep := func(m string) string { return m }
	if err := plain.write(ctx, "b", "autoflow OTP: b", OTPMeta{Sealed: true}.encode(), raw("a"), true, keep); err != nil {
		t.Fatal(err)
	}
	if _, err := with1.Get(ctx, "b"); err == nil || errors.Is(err, ErrOTPKeyMismatch) || !strings.Contains(err.Error(), "cannot be decrypted") {
		t.Fatalf("a moved value: %v", err)
	}
	if err := with1.Add(ctx, "b", acct("Iss-b"), true); err != nil {
		t.Fatal(err)
	}

	// Rotation needs both keys, re-encrypts every account and then switches the store over.
	if _, err := with1.Rotate(ctx, nil); err == nil {
		t.Fatal("rotate needs the new key")
	}
	if _, err := with1.Rotate(ctx, k1); err == nil {
		t.Fatal("rotating to the same key should be refused")
	}
	cs, err = with1.Rotate(ctx, k2)
	if id, _ := plain.KeyID(ctx); err != nil || actions(cs) != "a:rotated b:rotated c:rotated" || id != k2.ID() {
		t.Fatalf("rotate: %s %v id=%q", actions(cs), err, id)
	}
	if got, err := with2.Get(ctx, "c"); err != nil || string(got.Secret) != demoSeed {
		t.Fatalf("get with the new key: %v", err)
	}
	_, err = with1.Get(ctx, "c")
	wantErr("get with the old key after rotating", err, ErrOTPKeyMismatch)
	if cs, err = with1.Rotate(ctx, k2); err != nil || actions(cs) != "a:unchanged b:unchanged c:unchanged" {
		t.Fatalf("rotate again: %s %v", actions(cs), err)
	}

	// An interrupted rotation (some accounts on the new key, the store still on the old one)
	// is finished by running it again.
	if err := plain.put(ctx, "a", acct("Iss-a"), k1, true); err != nil {
		t.Fatal(err)
	}
	if err := plain.setKeyID(ctx, k1.ID()); err != nil {
		t.Fatal(err)
	}
	cs, err = with1.Rotate(ctx, k2)
	if id, _ := plain.KeyID(ctx); err != nil || actions(cs) != "a:rotated b:unchanged c:unchanged" || id != k2.ID() {
		t.Fatalf("finish an interrupted rotation: %s %v id=%q", actions(cs), err, id)
	}

	// An account that is not encrypted stops a rotation before the store is switched over.
	if err := plain.put(ctx, "b", acct("Iss-b"), nil, true); err != nil {
		t.Fatal(err)
	}
	cs, err = with2.Rotate(ctx, k1)
	if id, _ := plain.KeyID(ctx); err != nil || actions(cs) != "a:rotated b:failed c:rotated" || id != k2.ID() {
		t.Fatalf("rotate with a plain account: %s %v id=%q", actions(cs), err, id)
	}
	// ... and that account is refused, with the key at hand (until it is migrated) and without.
	_, err = with2.Get(ctx, "b")
	wantErr("a plain account in a protected store", err, ErrOTPUnprotected)
	_, err = plain.Get(ctx, "b")
	wantErr("a plain account in a protected store, without the key", err, ErrOTPLocked)

	// Deleting works with the key.
	if err := with2.Delete(ctx, "b"); err != nil {
		t.Fatalf("delete with the key: %v", err)
	}
}

func TestProtectedStoreLinux(t *testing.T) {
	f := newFakeSecretTool()
	protectedStoreScenario(t, func(key *MasterKey) OTPStore {
		return OTPStore{Run: f.run, RunStderr: f.runStderr, GOOS: "linux", Key: key}
	})
	for _, argv := range f.argv {
		if line := strings.Join(argv, " "); strings.Contains(line, demoSeed) || strings.Contains(line, masterKeyPrefix) || strings.Contains(line, sealedPrefix) {
			t.Fatalf("a secret, a key or a ciphertext appeared in argv: %s", line)
		}
	}
}

func TestProtectedStoreKeychain(t *testing.T) {
	kc := newTestKeychain(t)
	rec := &recordingRunner{}
	protectedStoreScenario(t, func(key *MasterKey) OTPStore {
		return OTPStore{Run: rec.run, Keychain: kc, Key: key}
	})
	for _, line := range rec.argv {
		if strings.Contains(line, demoSeed) || strings.Contains(line, masterKeyPrefix) || strings.Contains(line, sealedPrefix) {
			t.Fatalf("a secret, a key or a ciphertext appeared in argv: %s", line)
		}
	}
}

// A flow's otp source uses the resolver's master key.
func TestResolveOTPSourceWithMasterKey(t *testing.T) {
	f := newFakeSecretTool()
	key := mustKey(t)
	st := OTPStore{Run: f.run, RunStderr: f.runStderr, GOOS: "linux", Key: key}
	ctx := context.Background()
	k, _ := ParseOTPInput([]byte(demoSeed), OTPKey{Issuer: "X"})
	if _, err := st.Migrate(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := st.Add(ctx, "mfa", k, false); err != nil {
		t.Fatal(err)
	}
	r := resolverWithOTP(f, "mfa")
	if _, err := r.Resolve(ctx, "code"); !errors.Is(err, ErrOTPLocked) {
		t.Fatalf("without the key: %v", err)
	}
	r = resolverWithOTP(f, "mfa")
	r.OTPKey = key
	code, err := r.Resolve(ctx, "code")
	if want, _ := TOTP([]byte(demoSeed), time.Unix(59, 0), 30, 6, "SHA1"); err != nil || string(code) != string(want) {
		t.Fatalf("with the key: %q %v", code, err)
	}
}

// resolverWithOTP resolves the secret "code" from the OTP account name in the fake store.
func resolverWithOTP(f *fakeSecretTool, name string) *Resolver {
	return &Resolver{
		GOOS:    "linux",
		Secrets: map[string]config.Secret{"code": {OTP: &config.OTPRef{Name: name}}},
		Now:     func() time.Time { return time.Unix(59, 0) },
		Sleep:   func(context.Context, time.Duration) error { return nil },
		Run:     f.run,
	}
}
