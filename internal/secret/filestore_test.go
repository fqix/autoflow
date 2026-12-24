package secret

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

const fileSeed = "JBSWY3DPEHPK3PXP"

// fileStore is a store on a file in a temp dir. It has no command runner: a store file must
// never reach for the platform store, and would panic here if it did.
func fileStore(t *testing.T, key *MasterKey) OTPStore {
	t.Helper()
	return OTPStore{File: filepath.Join(t.TempDir(), "store.json"), GOOS: "linux", Key: key}
}

func newKey(t *testing.T) *MasterKey {
	t.Helper()
	k, err := NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func seedKey(t *testing.T) OTPKey {
	t.Helper()
	k, err := ParseOTPInput([]byte(fileSeed), OTPKey{})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestFileStoreOTP(t *testing.T) {
	ctx := context.Background()
	key := newKey(t)
	s := fileStore(t, key)
	bare := s
	bare.Key = nil

	// Nothing is written without a master key, not even the file.
	if err := bare.Add(ctx, "demo", seedKey(t), false); !errors.Is(err, ErrFileNeedsKey) {
		t.Fatalf("add without a key: want ErrFileNeedsKey, got %v", err)
	}
	if _, err := os.Stat(s.File); !os.IsNotExist(err) {
		t.Fatalf("the file must not exist yet: %v", err)
	}
	// Reading an empty store needs no key.
	if l, err := bare.List(ctx); err != nil || len(l) != 0 {
		t.Fatalf("list of an empty store: %v %v", l, err)
	}

	// The first write records the key.
	if err := s.Add(ctx, "demo", seedKey(t), false); err != nil {
		t.Fatalf("add: %v", err)
	}
	if id, err := s.KeyID(ctx); err != nil || id != key.ID() {
		t.Fatalf("key id %q %v, want %q", id, err, key.ID())
	}
	if err := s.Add(ctx, "demo", seedKey(t), false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("a second add must be refused: %v", err)
	}
	got, err := s.Get(ctx, "demo")
	if err != nil || string(got.Secret) != fileSeed {
		t.Fatalf("get: %q %v", got.Secret, err)
	}
	l, err := s.List(ctx)
	if err != nil || len(l) != 1 || l[0].Name != "demo" || !l[0].Sealed {
		t.Fatalf("list: %+v %v", l, err)
	}

	// The file is private and holds no seed in the clear.
	info, err := os.Stat(s.File)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", info, err)
	}
	if b, _ := os.ReadFile(s.File); strings.Contains(string(b), fileSeed) || !strings.Contains(string(b), `"autoflow-otp"`) {
		t.Fatalf("file content: %s", b)
	}

	// Without the key, or with another one, the account does not open.
	if _, err := bare.Get(ctx, "demo"); !errors.Is(err, ErrOTPLocked) {
		t.Fatalf("get without the key: want ErrOTPLocked, got %v", err)
	}
	other := s
	other.Key = newKey(t)
	if _, err := other.Get(ctx, "demo"); !errors.Is(err, ErrOTPKeyMismatch) {
		t.Fatalf("get with another key: want ErrOTPKeyMismatch, got %v", err)
	}
	if err := other.Add(ctx, "two", seedKey(t), false); !errors.Is(err, ErrOTPKeyMismatch) {
		t.Fatalf("add with another key: want ErrOTPKeyMismatch, got %v", err)
	}

	if err := s.Delete(ctx, "demo"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if l, err := s.List(ctx); err != nil || len(l) != 0 {
		t.Fatalf("list after delete: %v %v", l, err)
	}
	if err := s.Delete(ctx, "demo"); err == nil {
		t.Fatal("deleting what is not there must fail")
	}
}

func TestFileStorePass(t *testing.T) {
	ctx := context.Background()
	key := newKey(t)
	p := PassStore(fileStore(t, key))
	bare := p
	bare.Key = nil

	if err := bare.Add(ctx, "vpn", []byte("pw12"), PassMeta{User: "alice"}, false); !errors.Is(err, ErrFileNeedsKey) {
		t.Fatalf("add without a key: want ErrFileNeedsKey, got %v", err)
	}
	if err := p.Add(ctx, "vpn", []byte("pw12"), PassMeta{User: "alice", URL: "https://vpn.example.com"}, false); err != nil {
		t.Fatalf("add: %v", err)
	}
	if got, err := p.Get(ctx, "vpn"); err != nil || string(got) != "pw12" {
		t.Fatalf("get: %q %v", got, err)
	}
	// The user name and URL need no key; the password does.
	if m, err := bare.Meta(ctx, "vpn"); err != nil || m.User != "alice" || m.URL != "https://vpn.example.com" {
		t.Fatalf("meta without the key: %+v %v", m, err)
	}
	if _, err := bare.Get(ctx, "vpn"); !errors.Is(err, ErrOTPLocked) {
		t.Fatalf("get without the key: want ErrOTPLocked, got %v", err)
	}
	if err := p.SetMeta(ctx, "vpn", PassMeta{User: "bob"}); err != nil {
		t.Fatalf("set meta: %v", err)
	}
	if got, err := p.Get(ctx, "vpn"); err != nil || string(got) != "pw12" {
		t.Fatalf("the password must survive a change of its user name: %q %v", got, err)
	}
	l, err := p.List(ctx)
	if err != nil || len(l) != 1 || l[0].Name != "vpn" || l[0].User != "bob" {
		t.Fatalf("list: %+v %v", l, err)
	}
	if b, _ := os.ReadFile(p.File); strings.Contains(string(b), "pw12") {
		t.Fatalf("the password is in the file in the clear: %s", b)
	}
	if err := p.Delete(ctx, "vpn"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := p.Get(ctx, "vpn"); !errors.Is(err, ErrPassNotFound) {
		t.Fatalf("get after delete: want ErrPassNotFound, got %v", err)
	}
}

// An export of one store file imports into another, and a resolver reads otp and pass
// sources from the file it is given.
func TestFileStoreExportImportAndResolver(t *testing.T) {
	ctx := context.Background()
	key := newKey(t)
	a := fileStore(t, key)
	if err := a.Add(ctx, "demo", seedKey(t), false); err != nil {
		t.Fatal(err)
	}
	if err := PassStore(a).Add(ctx, "vpn", []byte("pw12"), PassMeta{User: "alice"}, false); err != nil {
		t.Fatal(err)
	}
	e, err := a.Export(ctx, nil, false)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	b := fileStore(t, key)
	// A dry run writes nothing, not even the key record.
	if _, err := b.Import(ctx, e, false, true); err != nil {
		t.Fatalf("import --dry-run: %v", err)
	}
	if _, err := os.Stat(b.File); !os.IsNotExist(err) {
		t.Fatalf("a dry run must not create the file: %v", err)
	}
	if _, err := b.Import(ctx, e, false, false); err != nil {
		t.Fatalf("import: %v", err)
	}

	r := NewResolver(map[string]config.Secret{
		"code": {OTP: &config.OTPRef{Name: "demo"}},
		"pw":   {Pass: &config.PassRef{Name: "vpn"}},
	})
	r.Run = nil // the platform store must not be asked
	r.StoreFile, r.OTPKey = b.File, key
	if v, err := r.Resolve(ctx, "pw"); err != nil || string(v) != "pw12" {
		t.Fatalf("pass source: %q %v", v, err)
	}
	if v, err := r.Resolve(ctx, "code"); err != nil || len(v) != 6 {
		t.Fatalf("otp source: %q %v", v, err)
	}
	if f, err := r.PassFields(ctx, "vpn"); err != nil || f["user"] != "alice" {
		t.Fatalf("pass fields: %v %v", f, err)
	}
}

func TestFileStoreConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	p := PassStore(fileStore(t, newKey(t)))
	if err := p.Add(ctx, "first", []byte("x"), PassMeta{}, false); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- p.Add(ctx, fmt.Sprintf("entry%d", i), []byte("x"), PassMeta{}, false)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent add: %v", err)
		}
	}
	if l, err := p.List(ctx); err != nil || len(l) != 13 {
		t.Fatalf("every entry must be there: %d %v", len(l), err)
	}
}

func TestStoreFileDamagedOrNewer(t *testing.T) {
	ctx := context.Background()
	s := fileStore(t, newKey(t))
	if err := os.WriteFile(s.File, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx); err == nil || !strings.Contains(err.Error(), "is damaged") {
		t.Fatalf("damaged file: %v", err)
	}
	if err := os.WriteFile(s.File, []byte(`{"version": 2, "items": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, "demo", seedKey(t), false); err == nil || !strings.Contains(err.Error(), "has version 2") {
		t.Fatalf("newer file: %v", err)
	}
}

// A write replaces the file whole: it ends up private even when the old one was not, and
// nothing is left next to it but the lock. The temporary file never leaves the directory.
func TestPrivateFilesAreReplaced(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	s := fileStore(t, newKey(t))
	l := OTPLedger{Path: filepath.Join(t.TempDir(), "otp-ledger.json")}
	for path, write := range map[string]func(name string) error{
		s.File: func(name string) error { return s.Add(ctx, name, seedKey(t), false) },
		l.Path: func(name string) error { _, err := l.Claim(ctx, name, []byte("123456"), time.Now()); return err },
	} {
		if err := write("one"); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := write("two"); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v %v, want 0600", filepath.Base(path), info.Mode().Perm(), err)
		}
		// A target that cannot be replaced: the write fails and cleans up.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := writePrivate(path+"/x", nil); err == nil {
			t.Error("writing below a missing directory must fail")
		}
		if err := os.MkdirAll(filepath.Join(path, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := writePrivate(path, []byte("x")); err == nil {
			t.Error("replacing a directory must fail")
		}
		left, err := os.ReadDir(filepath.Dir(path))
		if err != nil || len(left) != 2 { // the directory made above and the .lock file
			t.Errorf("left behind next to %s: %v %v", filepath.Base(path), left, err)
		}
	}
	if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
		t.Errorf("left behind in TMPDIR: %v %v", left, err)
	}
}
