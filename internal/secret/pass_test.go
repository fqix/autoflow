package secret

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/config"
)

const demoPassword = `p@ss "w\ord 密码 'x'`

// A password and an OTP account are sealed in separate domains: neither opens as the other,
// even under the same name and key, and a value does not open under another name.
func TestMasterKeySealDomains(t *testing.T) {
	k := mustKey(t)
	pw, err := k.SealPass("teleport", []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	otp, err := k.Seal("teleport", []byte("otpauth://totp/x?secret="+demoSeed))
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealedPass(pw) || IsSealed(pw) || !IsSealed(otp) || IsSealedPass(otp) {
		t.Fatalf("prefixes: %q %q", pw, otp)
	}
	if got, err := k.OpenPass("teleport", pw); err != nil || string(got) != "hunter2" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := k.OpenPass("other", pw); err == nil {
		t.Fatal("a password opened under another name")
	}
	// The same ciphertext presented as the other kind: swap the prefixes.
	asOTP := append([]byte(sealedPrefix), pw[len(passSealedPrefix):]...)
	asPass := append([]byte(passSealedPrefix), otp[len(sealedPrefix):]...)
	if _, err := k.Open("teleport", asOTP); err == nil {
		t.Fatal("a password opened as an OTP account")
	}
	if _, err := k.OpenPass("teleport", asPass); err == nil {
		t.Fatal("an OTP account opened as a password")
	}
	if _, err := mustKey(t).OpenPass("teleport", pw); err == nil {
		t.Fatal("a password opened with another key")
	}
}

func TestCheckPassword(t *testing.T) {
	for _, bad := range []string{"", "a\nb", "a\rb", "a\x00b", "caf\xe9", strings.Repeat("x", maxPassLen+1)} {
		if err := CheckPassword([]byte(bad)); err == nil {
			t.Errorf("CheckPassword(%q) passed", bad)
		} else if bad != "" && len(bad) < 20 && strings.Contains(err.Error(), bad) {
			t.Errorf("the error repeats the password: %v", err)
		}
	}
	if err := CheckPassword([]byte(demoPassword)); err != nil {
		t.Fatal(err)
	}
}

// protect records k as the master key of the store, as `otp key migrate` does.
func protect(t *testing.T, st OTPStore, k *MasterKey) {
	t.Helper()
	st.Key = k
	if _, err := st.Migrate(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}

// passLifecycle is the behaviour every platform must have.
func passLifecycle(t *testing.T, otp OTPStore, argv func() string) {
	t.Helper()
	ctx := context.Background()
	k := mustKey(t)
	st := otp.pass()

	// No master key yet: nothing is stored, with or without a key at hand.
	if err := st.Add(ctx, "teleport", []byte(demoPassword), PassMeta{}, false); !errors.Is(err, ErrPassNeedsKey) {
		t.Fatalf("add to an unprotected store: %v", err)
	}
	st.Key = k
	if err := st.Add(ctx, "teleport", []byte(demoPassword), PassMeta{}, false); !errors.Is(err, ErrPassNeedsKey) {
		t.Fatalf("add to an unprotected store with a key: %v", err)
	}
	if l, err := otp.pass().List(ctx); err != nil || len(l) != 0 {
		t.Fatalf("empty list: %v %v", l, err)
	}

	protect(t, otp, k)
	otp.Key = k
	if err := otp.pass().Add(ctx, "teleport", []byte(demoPassword), PassMeta{User: "alice"}, false); err != nil {
		t.Fatal(err)
	}
	locked := OTPStore{Run: otp.Run, RunStderr: otp.RunStderr, GOOS: otp.GOOS, Keychain: otp.Keychain}.pass()
	if err := locked.Add(ctx, "x", []byte("pw"), PassMeta{}, false); !errors.Is(err, ErrOTPLocked) {
		t.Fatalf("add without the key: %v", err)
	}
	if _, err := locked.Get(ctx, "teleport"); !errors.Is(err, ErrOTPLocked) {
		t.Fatalf("get without the key: %v", err)
	}
	if _, err := locked.List(ctx); !errors.Is(err, ErrOTPLocked) {
		t.Fatalf("list without the key: %v", err)
	}
	// The user name and URL are not secret: a plan can read them without the key.
	if m, err := locked.Meta(ctx, "teleport"); err != nil || m.User != "alice" || m.URL != "" || m.Name != "teleport" {
		t.Fatalf("meta without the key: %+v %v", m, err)
	}
	if _, err := locked.Meta(ctx, "nope"); !errors.Is(err, ErrPassNotFound) {
		t.Fatalf("meta of a missing entry: %v", err)
	}

	st = otp.pass()
	if err := st.Add(ctx, "teleport", []byte("other"), PassMeta{}, false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("adding twice should require --force: %v", err)
	}
	if pw, err := st.Get(ctx, "teleport"); err != nil || string(pw) != demoPassword {
		t.Fatalf("get: %q %v", pw, err)
	}
	if _, err := st.Get(ctx, "nope"); !errors.Is(err, ErrPassNotFound) {
		t.Fatalf("get of a missing entry: %v", err)
	}
	other := OTPStore{Run: otp.Run, RunStderr: otp.RunStderr, GOOS: otp.GOOS, Keychain: otp.Keychain, Key: mustKey(t)}.pass()
	if _, err := other.Get(ctx, "teleport"); !errors.Is(err, ErrOTPKeyMismatch) {
		t.Fatalf("get with another key: %v", err)
	}

	if err := st.SetMeta(ctx, "teleport", PassMeta{User: "bob", URL: "https://tp.example.com/a?b=c&d=é"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(ctx, "nope", PassMeta{User: "bob"}); !errors.Is(err, ErrPassNotFound) {
		t.Fatalf("edit a missing entry: %v", err)
	}
	if err := st.Add(ctx, "vpn", []byte("second"), PassMeta{URL: "vpn.example.com"}, false); err != nil {
		t.Fatal(err)
	}
	l, err := st.List(ctx)
	if err != nil || len(l) != 2 || l[0] != (PassMeta{Name: "teleport", User: "bob", URL: "https://tp.example.com/a?b=c&d=é"}) || l[1] != (PassMeta{Name: "vpn", URL: "vpn.example.com"}) {
		t.Fatalf("list: %+v %v", l, err)
	}
	if pw, err := st.Get(ctx, "teleport"); err != nil || string(pw) != demoPassword {
		t.Fatalf("the password changed with the metadata: %q %v", pw, err)
	}
	if f := l[1].Fields(); len(f) != 1 || f["url"] != "vpn.example.com" {
		t.Fatalf("fields leave out what is not set: %v", f)
	}
	// The OTP accounts are a separate list.
	if a, err := otp.List(ctx); err != nil || len(a) != 0 {
		t.Fatalf("otp list: %v %v", a, err)
	}

	// Rotation takes the passwords along; the old key no longer opens them.
	next := mustKey(t)
	changes, err := otp.Rotate(ctx, next)
	if err != nil || len(changes) != 2 || changes[0].Kind != KindPassword || changes[0].Action != OTPRotated || changes[1].Action != OTPRotated {
		t.Fatalf("rotate: %+v %v", changes, err)
	}
	if _, err := st.Get(ctx, "teleport"); !errors.Is(err, ErrOTPKeyMismatch) {
		t.Fatalf("get with the old key after rotation: %v", err)
	}
	otp.Key = next
	st = otp.pass()
	if pw, err := st.Get(ctx, "teleport"); err != nil || string(pw) != demoPassword {
		t.Fatalf("get after rotation: %q %v", pw, err)
	}
	if m, err := st.Meta(ctx, "teleport"); err != nil || m.User != "bob" {
		t.Fatalf("rotation keeps the metadata: %+v %v", m, err)
	}
	if changes, err := otp.Migrate(ctx, false); err != nil || len(changes) != 2 || changes[0].Action != OTPUnchanged {
		t.Fatalf("migrate only checks passwords: %+v %v", changes, err)
	}
	if s, err := otp.KeyStatus(ctx); err != nil || len(s.Passwords) != 2 || s.StoreKeyID != next.ID() {
		t.Fatalf("status: %+v %v", s, err)
	}

	if err := st.Delete(ctx, "vpn"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, "vpn"); !errors.Is(err, ErrPassNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	if l, err := st.List(ctx); err != nil || len(l) != 1 {
		t.Fatalf("list after delete: %v %v", l, err)
	}
	for _, secret := range []string{demoPassword, "second"} {
		if strings.Contains(argv(), secret) {
			t.Fatalf("a password reached a command line:\n%s", argv())
		}
	}
}

func TestPassStoreLinuxSecretTool(t *testing.T) {
	f := newFakeSecretTool()
	passLifecycle(t, OTPStore{Run: f.run, RunStderr: f.runStderr, GOOS: "linux"}, func() string {
		f.mu.Lock()
		defer f.mu.Unlock()
		var b strings.Builder
		for _, a := range f.argv {
			b.WriteString(strings.Join(a, " ") + "\n")
		}
		return b.String()
	})
	// What is stored is ciphertext.
	for _, it := range f.items {
		if it["service"] == PassService && !IsSealedPass([]byte(it["secret"])) {
			t.Fatalf("stored in the clear: %v", it)
		}
	}
}

func TestPassStoreKeychain(t *testing.T) {
	kc := newTestKeychain(t)
	rec := &recordingRunner{}
	passLifecycle(t, OTPStore{Run: rec.run, Keychain: kc}, func() string {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return strings.Join(rec.argv, "\n")
	})
}

// An export carries passwords and OTP accounts to another store, encrypted or in the clear.
func TestExportImport(t *testing.T) {
	ctx := context.Background()
	k := mustKey(t)
	newStore := func(key *MasterKey) (OTPStore, *fakeSecretTool) {
		f := newFakeSecretTool()
		st := OTPStore{Run: f.run, RunStderr: f.runStderr, GOOS: "linux"}
		if key != nil {
			protect(t, st, key)
			st.Key = key
		}
		return st, f
	}
	account, err := ParseOTPURI("otpauth://totp/ACME:alice?" + "secret=" + demoSeed + "&issuer=ACME&digits=8")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := newStore(k)
	if err := src.pass().Add(ctx, "teleport", []byte(demoPassword), PassMeta{User: "alice", URL: "tp.example.com"}, false); err != nil {
		t.Fatal(err)
	}
	if err := src.pass().Add(ctx, "vpn", []byte("second"), PassMeta{}, false); err != nil {
		t.Fatal(err)
	}
	if err := src.Add(ctx, "teleport", account, false); err != nil {
		t.Fatal(err)
	}

	sealed, err := src.Export(ctx, nil, false)
	if err != nil || len(sealed.Passwords) != 2 || len(sealed.OTP) != 1 || sealed.KeyID != k.ID() {
		t.Fatalf("export: %+v %v", sealed, err)
	}
	for _, p := range sealed.Passwords {
		if p.Password != "" || !IsSealedPass([]byte(p.Sealed)) {
			t.Fatalf("an encrypted export holds a password in the clear: %+v", p)
		}
	}
	if o := sealed.OTP[0]; o.URI != "" || !IsSealed([]byte(o.Sealed)) || o.Issuer != "ACME" {
		t.Fatalf("otp entry: %+v", o)
	}
	if e, err := src.Export(ctx, []string{"vpn"}, false); err != nil || len(e.Passwords) != 1 || len(e.OTP) != 0 {
		t.Fatalf("export by name: %+v %v", e, err)
	}
	if _, err := src.Export(ctx, []string{"nope"}, false); err == nil {
		t.Fatal("exporting an unknown name passed")
	}

	// Same key: everything arrives, and a second import changes nothing.
	dst, _ := newStore(k)
	changes, err := dst.Import(ctx, sealed, false, true)
	if err != nil || len(changes) != 3 || changes[0].Action != ImportPlanned {
		t.Fatalf("dry-run: %+v %v", changes, err)
	}
	if l, _ := dst.pass().List(ctx); len(l) != 0 {
		t.Fatalf("a dry-run wrote: %v", l)
	}
	changes, err = dst.Import(ctx, sealed, false, false)
	if err != nil || len(changes) != 3 {
		t.Fatalf("import: %+v %v", changes, err)
	}
	for _, c := range changes {
		if c.Action != ImportAdded {
			t.Fatalf("import: %+v", c)
		}
	}
	if pw, err := dst.pass().Get(ctx, "teleport"); err != nil || string(pw) != demoPassword {
		t.Fatalf("imported password: %q %v", pw, err)
	}
	if m, err := dst.pass().Meta(ctx, "teleport"); err != nil || m.User != "alice" || m.URL != "tp.example.com" {
		t.Fatalf("imported metadata: %+v %v", m, err)
	}
	if got, err := dst.Get(ctx, "teleport"); err != nil || string(got.Secret) != demoSeed || got.Digits != 8 {
		t.Fatalf("imported account: %+v %v", got, err)
	}
	if err := dst.pass().SetMeta(ctx, "vpn", PassMeta{User: "kept"}); err != nil {
		t.Fatal(err)
	}
	changes, _ = dst.Import(ctx, sealed, false, false)
	for _, c := range changes {
		if c.Action != ImportKept {
			t.Fatalf("second import: %+v", c)
		}
	}
	if m, _ := dst.pass().Meta(ctx, "vpn"); m.User != "kept" {
		t.Fatalf("an existing entry was overwritten: %+v", m)
	}
	changes, _ = dst.Import(ctx, sealed, true, false)
	if m, _ := dst.pass().Meta(ctx, "vpn"); m.User != "" || changes[1].Action != ImportReplaced {
		t.Fatalf("--force did not replace: %+v %+v", m, changes)
	}

	// Another key, or none: the encrypted export is refused as a whole.
	if other, _ := newStore(mustKey(t)); true {
		if _, err := other.Import(ctx, sealed, false, false); !errors.Is(err, ErrExport) {
			t.Fatalf("import with another key: %v", err)
		}
	}
	if plainStore, _ := newStore(nil); true {
		if _, err := plainStore.Import(ctx, sealed, false, false); !errors.Is(err, ErrPassNeedsKey) {
			t.Fatalf("import passwords into an unprotected store: %v", err)
		}
		if _, err := plainStore.Export(ctx, nil, false); err == nil || !strings.Contains(err.Error(), "--plain") {
			t.Fatalf("encrypted export of an unprotected store: %v", err)
		}
	}
	if _, err := dst.Import(ctx, &Export{Format: "x"}, false, false); !errors.Is(err, ErrExport) {
		t.Fatalf("import of another format: %v", err)
	}

	// In the clear: readable anywhere, and stored under the target's own key.
	plain, err := src.Export(ctx, nil, true)
	if err != nil || plain.KeyID != "" || plain.Passwords[0].Password != demoPassword || plain.Passwords[0].Sealed != "" || !strings.Contains(plain.OTP[0].URI, demoSeed) {
		t.Fatalf("plain export: %+v %v", plain, err)
	}
	k2 := mustKey(t)
	dst2, f2 := newStore(k2)
	if changes, err := dst2.Import(ctx, plain, false, false); err != nil || len(changes) != 3 || changes[2].Action != ImportAdded {
		t.Fatalf("plain import: %+v %v", changes, err)
	}
	if pw, err := dst2.pass().Get(ctx, "teleport"); err != nil || string(pw) != demoPassword {
		t.Fatalf("plain import, password: %q %v", pw, err)
	}
	for _, it := range f2.items {
		if strings.Contains(it["secret"], demoPassword) || strings.Contains(it["secret"], demoSeed) {
			t.Fatalf("a plain import was stored in the clear: %v", it)
		}
	}
	// A damaged entry fails alone.
	bad := *sealed
	bad.Passwords = append([]ExportPass{}, sealed.Passwords...)
	bad.Passwords[0].Name = "renamed" // the name is part of what is authenticated
	dst3, _ := newStore(k)
	changes, err = dst3.Import(ctx, &bad, false, false)
	if err != nil || changes[0].Action != ImportFailed || changes[1].Action != ImportAdded {
		t.Fatalf("import of a damaged entry: %+v %v", changes, err)
	}
}

func TestResolvePassSource(t *testing.T) {
	ctx := context.Background()
	f := newFakeSecretTool()
	k := mustKey(t)
	st := OTPStore{Run: f.run, RunStderr: f.runStderr, GOOS: "linux"}
	protect(t, st, k)
	st.Key = k
	if err := st.pass().Add(ctx, "teleport", []byte(demoPassword), PassMeta{User: "alice"}, false); err != nil {
		t.Fatal(err)
	}
	r := NewResolver(map[string]config.Secret{"pw": {Pass: &config.PassRef{Name: "teleport"}}, "gone": {Pass: &config.PassRef{Name: "nope"}}})
	r.Run, r.RunStderr, r.GOOS = f.run, f.runStderr, "linux"
	if _, err := r.Resolve(ctx, "pw"); !errors.Is(err, ErrOTPLocked) {
		t.Fatalf("resolve without the key: %v", err)
	}
	r.OTPKey = k
	if v, err := r.Resolve(ctx, "pw"); err != nil || string(v) != demoPassword {
		t.Fatalf("resolve: %q %v", v, err)
	}
	if _, err := r.Resolve(ctx, "gone"); !errors.Is(err, ErrPassNotFound) {
		t.Fatalf("resolve a missing entry: %v", err)
	}
	// Templates read the user name, without the key, and the entry is looked up once.
	r.OTPKey = nil
	for range 2 {
		if fields, err := r.PassFields(ctx, "teleport"); err != nil || fields["user"] != "alice" || len(fields) != 1 {
			t.Fatalf("fields: %v %v", fields, err)
		}
	}
	searches := 0
	for _, a := range f.argv {
		if len(a) > 1 && a[1] == "search" && strings.Contains(strings.Join(a, " "), PassService+" account teleport") {
			searches++
		}
	}
	if _, err := r.PassFields(ctx, "nope"); !errors.Is(err, ErrPassNotFound) {
		t.Fatalf("fields of a missing entry: %v", err)
	}
	// Add reads the attributes once as well (it replaces a changed "meta"), hence the baseline.
	if searches != 1 {
		t.Fatalf("the entry was looked up %d times, want 1:\n%v", searches, f.argv)
	}
}
