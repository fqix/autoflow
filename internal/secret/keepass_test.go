package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kp "github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"

	"github.com/fqix/autoflow/internal/config"
)

// rfcSeed is the RFC 6238 SHA1 test seed ("12345678901234567890") in base32; at Unix time
// 59 its 8-digit code is 94287082.
const rfcSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func init() {
	// A fast key derivation: the tests open their databases many times.
	KeepassArgon2Memory, KeepassUnlockTime = 1<<20, 0
}

// newKeepass creates an empty database in a temp dir.
func newKeepass(t *testing.T) *Keepass {
	t.Helper()
	k := &Keepass{File: filepath.Join(t.TempDir(), "s.kdbx"), Passphrase: []byte("pw")}
	if err := k.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	return k
}

func set(t *testing.T, k *Keepass, path string, c KeepassChange, replace bool) {
	t.Helper()
	if err := k.Update(context.Background(), func(ed *KeepassEditor) error {
		_, err := ed.Set(path, c, replace)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func ptr(s string) *string { return &s }

// writeRaw writes a database built with gokeepasslib directly, for the shapes autoflow does
// not write itself.
func writeRaw(t *testing.T, path string, version kp.DatabaseOption, mutate func(*kp.Database)) {
	t.Helper()
	db := kp.NewDatabase(version)
	db.Credentials = kp.NewPasswordCredentials("pw")
	if db.Header.FileHeaders.KdfParameters != nil {
		db.Header.FileHeaders.KdfParameters.Memory = 1 << 20
	}
	root := kp.NewGroup()
	root.Name = "Root"
	db.Content.Root.Groups = []kp.Group{root}
	mutate(db)
	if err := db.LockProtectedEntries(); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := kp.NewEncoder(&buf).Encode(db); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func rawEntry(title, pw string) kp.Entry {
	e := kp.NewEntry()
	e.Values = []kp.ValueData{{Key: "Title", Value: kp.V{Content: title}},
		{Key: "Password", Value: kp.V{Content: pw, Protected: w.NewBoolWrapper(true)}}}
	return e
}

func TestKeepassCreateSetRead(t *testing.T) {
	k := newKeepass(t)
	if st, err := os.Stat(k.File); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("new file: %v %v", st, err)
	}
	if err := k.Create(context.Background()); err == nil || !strings.Contains(err.Error(), "already is a file") {
		t.Fatalf("Create over a file: %v", err)
	}
	set(t, k, "work/vpn", KeepassChange{Password: ptr("pw-1"), Fields: map[string]string{"UserName": "alice", "otp": "otpauth://totp/x?secret=" + rfcSeed}}, false)
	set(t, k, "top", KeepassChange{Password: ptr("top-pw")}, false)

	// A fresh handle reads what was written, from the file.
	r := &Keepass{File: k.File, Passphrase: []byte("pw")}
	names, err := r.Names()
	if err != nil || strings.Join(names, " ") != "top work/vpn" {
		t.Fatalf("Names = %v, %v", names, err)
	}
	f, err := r.Entry("work/vpn")
	if err != nil || f["Password"] != "pw-1" || f["UserName"] != "alice" || f["Title"] != "vpn" || f["URL"] != "" {
		t.Fatalf("Entry = %v, %v", f, err)
	}
	if _, err := r.Entry("work/nope"); err == nil || !strings.Contains(err.Error(), "no entry") {
		t.Fatalf("missing entry: %v", err)
	}

	// The header is what Create promised: KDBX 4, Argon2d over KeepassArgon2Memory.
	raw, _ := os.ReadFile(k.File)
	db, err := r.decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	p := db.Header.FileHeaders.KdfParameters
	if !db.Header.IsKdbx4() || !bytes.Equal(p.UUID, kp.KdfArgon2) || p.Memory != KeepassArgon2Memory || p.Iterations < 2 {
		t.Fatalf("header: kdbx4=%v kdf=%x mem=%d it=%d", db.Header.IsKdbx4(), p.UUID, p.Memory, p.Iterations)
	}
	// Password and custom fields are protected, KeePass's other fields are not.
	walkKeepass(db, func(path string, e *kp.Entry) {
		if path != "work/vpn" {
			return
		}
		for _, v := range e.Values {
			if want := v.Key == "Password" || v.Key == "otp"; v.Value.Protected.Bool != want {
				t.Errorf("%s protected = %v", v.Key, v.Value.Protected.Bool)
			}
		}
	})
}

func TestKeepassReplaceKeepsHistory(t *testing.T) {
	k := newKeepass(t)
	set(t, k, "vpn", KeepassChange{Password: ptr("pw-0"), Fields: map[string]string{"UserName": "alice"}}, false)
	err := k.Update(context.Background(), func(ed *KeepassEditor) error {
		_, err := ed.Set("vpn", KeepassChange{Password: ptr("x")}, false)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "already has an entry") {
		t.Fatalf("Set without replace: %v", err)
	}
	for i := 1; i <= 12; i++ {
		set(t, k, "vpn", KeepassChange{Password: ptr("pw-" + string(rune('0'+i%10)))}, true)
	}
	raw, _ := os.ReadFile(k.File)
	db, err := k.decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	e := &db.Content.Root.Groups[0].Entries[0]
	if len(e.Histories) != 1 {
		t.Fatalf("%d History elements, want 1", len(e.Histories))
	}
	h := e.Histories[0].Entries
	if len(h) != 10 { // HistoryMaxItems of a new database
		t.Fatalf("history has %d entries, want 10", len(h))
	}
	for _, old := range h {
		if len(old.Histories) != 0 {
			t.Fatal("a history entry has a history of its own")
		}
	}
	if h[len(h)-1].GetPassword() != "pw-1" || e.GetContent("UserName") != "alice" || e.GetPassword() != "pw-2" {
		t.Fatalf("latest history %q, UserName %q, password %q", h[len(h)-1].GetPassword(), e.GetContent("UserName"), e.GetPassword())
	}
}

func TestKeepassOpenErrors(t *testing.T) {
	k := newKeepass(t)
	dir := filepath.Dir(k.File)
	for name, c := range map[string]struct {
		k    *Keepass
		want string
	}{
		"no file":        {&Keepass{File: filepath.Join(dir, "nope.kdbx"), Passphrase: []byte("pw")}, "autoflow keepass init"},
		"wrong password": {&Keepass{File: k.File, Passphrase: []byte("no")}, "wrong passphrase or key file"},
		"no key file":    {&Keepass{File: k.File, Passphrase: []byte("pw"), KeyFile: filepath.Join(dir, "nope.key")}, "read the key file"},
	} {
		if err := c.k.Open(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Open = %v, want %q", name, err, c.want)
		}
	}
}

func TestKeepassKeyFile(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k.key")
	if err := os.WriteFile(key, []byte("some key file content"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := &Keepass{File: filepath.Join(dir, "s.kdbx"), Passphrase: []byte("pw"), KeyFile: key}
	if err := k.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	set(t, k, "a", KeepassChange{Password: ptr("x")}, false)
	if err := (&Keepass{File: k.File, Passphrase: []byte("pw")}).Open(); err == nil {
		t.Fatal("opened without the key file")
	}
	if f, err := (&Keepass{File: k.File, Passphrase: []byte("pw"), KeyFile: key}).Entry("a"); err != nil || f["Password"] != "x" {
		t.Fatalf("with the key file: %v %v", f, err)
	}
}

func TestKeepassKDBX3IsReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.kdbx")
	writeRaw(t, path, kp.WithDatabaseKDBXVersion3(), func(db *kp.Database) {
		db.Content.Root.Groups[0].Entries = []kp.Entry{rawEntry("a", "old-pw")}
	})
	k := &Keepass{File: path, Passphrase: []byte("pw")}
	if f, err := k.Entry("a"); err != nil || f["Password"] != "old-pw" {
		t.Fatalf("read KDBX 3: %v %v", f, err)
	}
	before, _ := os.ReadFile(path)
	err := k.Update(context.Background(), func(ed *KeepassEditor) error {
		_, err := ed.Set("b", KeepassChange{Password: ptr("x")}, false)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "KDBX 3") {
		t.Fatalf("Update of KDBX 3: %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the KDBX 3 file was changed")
	}
}

func TestKeepassArgon2id(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id.kdbx")
	writeRaw(t, path, kp.WithDatabaseKDBXVersion40(), func(db *kp.Database) {
		db.Header.FileHeaders.KdfParameters.UUID = kdfArgon2id
	})
	err := (&Keepass{File: path, Passphrase: []byte("pw")}).Open()
	if err == nil || !strings.Contains(err.Error(), "Argon2id") || !strings.Contains(err.Error(), "Argon2d") {
		t.Fatalf("Open of an Argon2id database: %v", err)
	}
}

func TestKeepassUpdateRefusesConcurrentChange(t *testing.T) {
	k := newKeepass(t)
	set(t, k, "a", KeepassChange{Password: ptr("x")}, false)
	defer func() { keepassBeforeRename = func() {} }()
	keepassBeforeRename = func() { // KeePassXC saves meanwhile
		later := time.Now().Add(time.Hour)
		_ = os.Chtimes(k.File, later, later)
	}
	before, _ := os.ReadFile(k.File)
	err := k.Update(context.Background(), func(ed *KeepassEditor) error {
		_, err := ed.Set("b", KeepassChange{Password: ptr("y")}, false)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "changed by another program") {
		t.Fatalf("Update: %v", err)
	}
	if after, _ := os.ReadFile(k.File); !bytes.Equal(before, after) {
		t.Fatal("the file was replaced")
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(k.File), ".s.kdbx.*")); len(m) != 0 {
		t.Fatalf("temp files left: %v", m)
	}
}

// A save of the same size that a coarse mtime hides is still noticed, by content.
func TestKeepassUpdateNoticesSameSizeChange(t *testing.T) {
	k := newKeepass(t)
	set(t, k, "a", KeepassChange{Password: ptr("x")}, false)
	defer func() { keepassBeforeRename = func() {} }()
	keepassBeforeRename = func() {
		st, _ := os.Stat(k.File)
		raw, _ := os.ReadFile(k.File)
		raw[len(raw)-1] ^= 0xff
		_ = os.WriteFile(k.File, raw, 0o600)
		_ = os.Chtimes(k.File, st.ModTime(), st.ModTime())
	}
	err := k.Update(context.Background(), func(ed *KeepassEditor) error {
		_, err := ed.Set("b", KeepassChange{Password: ptr("y")}, false)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "changed by another program") {
		t.Fatalf("Update: %v", err)
	}
}

// Set finds an entry where reads find it, also under a second top-level group.
func TestKeepassSetInSecondTopGroup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "two.kdbx")
	writeRaw(t, path, kp.WithDatabaseKDBXVersion40(), func(db *kp.Database) {
		second := kp.NewGroup()
		second.Name = "Second"
		work := kp.NewGroup()
		work.Name = "work"
		work.Entries = []kp.Entry{rawEntry("vpn", "old")}
		second.Groups = []kp.Group{work}
		db.Content.Root.Groups = append(db.Content.Root.Groups, second)
	})
	k := &Keepass{File: path, Passphrase: []byte("pw")}
	set(t, k, "work/vpn", KeepassChange{Password: ptr("new")}, true)
	f, err := (&Keepass{File: path, Passphrase: []byte("pw")}).Entry("work/vpn")
	if err != nil || f["Password"] != "new" {
		t.Fatalf("Entry after Set = %v, %v", f, err)
	}
}

func TestKeepassOnlyAndDuplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.kdbx")
	writeRaw(t, path, kp.WithDatabaseKDBXVersion40(), func(db *kp.Database) {
		db.Content.Root.Groups[0].Entries = []kp.Entry{rawEntry("a", "1"), rawEntry("b", "2"), rawEntry("b", "3")}
	})
	only := &Keepass{File: path, Passphrase: []byte("pw"), Only: map[string]bool{"a": true}}
	if names, err := only.Names(); err != nil || strings.Join(names, " ") != "a" {
		t.Fatalf("Names with Only = %v, %v", names, err)
	}
	all := &Keepass{File: path, Passphrase: []byte("pw")}
	if _, err := all.Entry("b"); err == nil || !strings.Contains(err.Error(), "more than one entry") {
		t.Fatalf("duplicate: %v", err)
	}
	err := all.Update(context.Background(), func(ed *KeepassEditor) error {
		_, err := ed.Set("b", KeepassChange{Password: ptr("x")}, true)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "more than one entry") {
		t.Fatalf("Set on a duplicate: %v", err)
	}
}

func TestKeepassSource(t *testing.T) {
	k := newKeepass(t)
	set(t, k, "work/vpn", KeepassChange{Password: ptr("vpn-pw"), Fields: map[string]string{
		"UserName": "alice", "otp": "otpauth://totp/x?secret=" + rfcSeed + "&digits=8", "seed2": rfcSeed}}, false)
	now := time.Unix(59, 0)
	r := &Resolver{
		Secrets: map[string]config.Secret{
			"pw":    {Keepass: &config.KeepassRef{Entry: "work/vpn"}},
			"user":  {Keepass: &config.KeepassRef{Entry: "work/vpn", Field: "UserName"}},
			"code":  {Keepass: &config.KeepassRef{Entry: "work/vpn", OTP: true}},
			"code2": {Keepass: &config.KeepassRef{Entry: "work/vpn", Field: "seed2", OTP: true}},
			"code3": {Keepass: &config.KeepassRef{Entry: "work/vpn", Field: "otp", OTP: true}},
			"nof":   {Keepass: &config.KeepassRef{Entry: "work/vpn", Field: "nope"}},
		},
		Keepass: &Keepass{File: k.File, Passphrase: []byte("pw")},
		Now:     func() time.Time { return now },
		Sleep:   func(context.Context, time.Duration) error { now = now.Add(30 * time.Second); return nil },
	}
	ctx := context.Background()
	for name, want := range map[string]string{"pw": "vpn-pw", "user": "alice", "code": "94287082"} {
		if v, err := r.Resolve(ctx, name); err != nil || string(v) != want {
			t.Errorf("%s = %q, %v; want %q", name, v, err, want)
		}
	}
	// The code was sent: the same account (another secret, same entry and field) waits for
	// the next one; code2 reads another field, a 6-digit code.
	if v, err := r.Resolve(ctx, "code"); err != nil || string(v) == "94287082" {
		t.Errorf("code again = %q, %v", v, err)
	}
	// field: otp is the same account as no field: one more wait, not the code just sent.
	last := string(must(r.Resolve(ctx, "code")))
	if v, err := r.Resolve(ctx, "code3"); err != nil || string(v) == last {
		t.Errorf("code3 = %q, %v; the code just sent was %q", v, err, last)
	}
	if v, err := r.Resolve(ctx, "code2"); err != nil || len(v) != 6 {
		t.Errorf("code2 = %q, %v", v, err)
	}
	if _, err := r.Resolve(ctx, "nof"); err == nil || !strings.Contains(err.Error(), `no field "nope"`) {
		t.Errorf("missing field: %v", err)
	}
	r.Keepass = nil
	if _, err := r.Resolve(ctx, "pw"); err == nil || !strings.Contains(err.Error(), "keepass.key") {
		t.Errorf("locked: %v", err)
	}
}

func must(v []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return v
}

func TestKeepassSeed(t *testing.T) {
	f := map[string]string{"otp": "otpauth://x", "other": "SEED", "empty": ""}
	for field, want := range map[string]string{"": "otpauth://x", "other": "SEED", "empty": "", "nope": ""} {
		v, err := KeepassSeed(f, field)
		if string(v) != want || (want == "") != (err != nil) {
			t.Errorf("KeepassSeed(%q) = %q, %v", field, v, err)
		}
	}
}

// Export writes what `autoflow pass import` reads: sealed for the store's master key, a
// round trip gives the same password, user, URL and OTP seed back.
func TestKeepassExport(t *testing.T) {
	k := newKeepass(t)
	set(t, k, "teleport", KeepassChange{Password: ptr("tp-pw"), Fields: map[string]string{
		"UserName": "alice", "URL": "https://tp", "otp": "otpauth://totp/Teleport:alice?secret=" + rfcSeed + "&issuer=Teleport",
		"Notes": "a note", "extra": "x"}}, false)
	set(t, k, "jumpserver", KeepassChange{Fields: map[string]string{"otp": rfcSeed}}, false)
	set(t, k, "empty", KeepassChange{}, false)
	set(t, k, "af/a", KeepassChange{Password: ptr("a-pw")}, false)
	set(t, k, "work/vpn", KeepassChange{Password: ptr("v")}, false)
	r := &Keepass{File: k.File, Passphrase: []byte("pw")}

	// A path with / cannot be a name in autoflow's stores: nothing is exported.
	if _, _, err := r.Export(nil, true, "", nil); err == nil || !strings.Contains(err.Error(), "af/a, work/vpn") {
		t.Fatalf("--all with paths: %v", err)
	}
	// --prefix strips the group, the reverse of keepass import --prefix.
	e, _, err := r.Export(nil, true, "af/", nil)
	if err != nil || len(e.Passwords) != 1 || e.Passwords[0].Name != "a" || e.Passwords[0].Password != "a-pw" {
		t.Fatalf("--prefix af/: %+v, %v", e, err)
	}
	if e, _, err := r.Export([]string{"a", "a"}, false, "af/", nil); err != nil || len(e.Passwords) != 1 {
		t.Fatalf("a name given twice: %+v, %v", e, err)
	}
	if _, _, err := r.Export([]string{"nope"}, false, "", nil); err == nil || !strings.Contains(err.Error(), "no entry") {
		t.Fatalf("missing entry: %v", err)
	}

	// In the clear: fields, a bare seed made a link, notes for what is left out.
	e, notes, err := r.Export([]string{"teleport", "jumpserver", "empty"}, false, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Passwords) != 1 || e.Passwords[0] != (ExportPass{Name: "teleport", User: "alice", URL: "https://tp", Password: "tp-pw"}) {
		t.Fatalf("passwords: %+v", e.Passwords)
	}
	if len(e.OTP) != 2 || e.OTP[0].Name != "teleport" || e.OTP[0].Issuer != "Teleport" || e.OTP[1].Name != "jumpserver" ||
		!strings.HasPrefix(e.OTP[1].URI, "otpauth://totp/") || !strings.Contains(e.OTP[1].URI, rfcSeed) || e.KeyID != "" {
		t.Fatalf("otp: %+v key %q", e.OTP, e.KeyID)
	}
	got := fmt.Sprint(notes)
	if !strings.Contains(got, "{teleport left out: Notes, extra}") || !strings.Contains(got, "{empty skipped") || strings.Contains(got, "a note") {
		t.Fatalf("notes: %s", got)
	}

	// Sealed, then imported into a store file with the same key.
	key, err := NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	e, _, err = r.Export([]string{"teleport", "jumpserver"}, false, "", key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(e)
	if bytes.Contains(raw, []byte("tp-pw")) || bytes.Contains(raw, []byte(rfcSeed)) || e.KeyID != key.ID() {
		t.Fatalf("a sealed export holds a secret in the clear: %s", raw)
	}
	store := OTPStore{File: filepath.Join(t.TempDir(), "store.json"), GOOS: "linux", Key: key}
	ctx := context.Background()
	if _, err := store.Import(ctx, e, false, false); err != nil {
		t.Fatal(err)
	}
	pw, err := store.pass().Get(ctx, "teleport")
	if err != nil || string(pw) != "tp-pw" {
		t.Fatalf("imported password %q, %v", pw, err)
	}
	for _, n := range []string{"teleport", "jumpserver"} {
		if otp, err := store.Get(ctx, n); err != nil || string(otp.Secret) != rfcSeed {
			t.Fatalf("imported OTP %s: %v", n, err)
		}
	}
	// Another key cannot import it.
	other, _ := NewMasterKey()
	if _, err := (OTPStore{File: filepath.Join(t.TempDir(), "s.json"), GOOS: "linux", Key: other}).Import(ctx, e, false, false); err == nil {
		t.Fatal("imported with another master key")
	}
}
