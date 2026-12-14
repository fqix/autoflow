package secret

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/config"
)

const testGopassPass = "correct horse battery"

// newTestGopassStore isolates gopass and sets up an age store with autoflow, with a cheap
// scrypt work factor.
func newTestGopassStore(t *testing.T) (GopassStore, GopassSetup) {
	t.Helper()
	isolateGopass(t)
	old := GopassScryptWorkFactor
	GopassScryptWorkFactor = 10
	t.Cleanup(func() { GopassScryptWorkFactor = old })
	s := GopassStore{Passphrase: []byte(testGopassPass)}
	var res GopassSetup
	out := captureStdout(t, func() {
		var err error
		if res, err = s.Init(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	if out != "" {
		t.Fatalf("init wrote %q to stdout", out)
	}
	return s, res
}

// autoflow sets up a store that gopass's own code (the reader of gopass sources) opens:
// the identities file encrypted with the passphrase, the store's recipients, and an entry
// written through the API reads back, with fields, through a Resolver.
func TestGopassStoreInitWriteRead(t *testing.T) {
	s, res := newTestGopassStore(t)
	if !res.NewIdentity || !strings.HasPrefix(res.Recipient, "age1") {
		t.Fatalf("setup %+v", res)
	}
	for path, mode := range map[string]os.FileMode{
		res.Identities: 0o600,
		filepath.Join(res.Store, GopassAgeRecipientsFile): 0o600,
		filepath.Dir(res.Identities):                      0o700 | os.ModeDir,
	} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode() != mode {
			t.Errorf("%s: %v %v, want %v", path, fi.Mode(), err, mode)
		}
	}
	if b, _ := os.ReadFile(res.Identities); strings.Contains(string(b), "AGE-SECRET-KEY") || !strings.HasPrefix(string(b), "age-encryption.org/v1") {
		t.Fatal("the identities file must be age-encrypted")
	}
	if !GopassUsesAge() {
		t.Fatal("an age store without an agent needs the passphrase")
	}
	if err := s.CheckPassphrase(); err != nil {
		t.Fatal(err)
	}
	if err := (GopassStore{Passphrase: []byte("wrong")}).CheckPassphrase(); err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Fatalf("a wrong passphrase: %v", err)
	}

	pw := "s3cret pw"
	ctx := context.Background()
	if created, err := s.Set(ctx, "work/vpn", GopassChange{Password: &pw, Fields: map[string]string{"user": "alice", "otpauth": "otpauth://totp/x?secret=" + rfcSeed}}, false); err != nil || !created {
		t.Fatalf("set: %v %v", created, err)
	}
	if _, err := s.Set(ctx, "work/vpn", GopassChange{Password: &pw}, false); err == nil || !strings.Contains(err.Error(), "already has an entry") {
		t.Fatalf("an existing entry is not replaced without replace: %v", err)
	}
	if created, err := s.Set(ctx, "work/vpn", GopassChange{Fields: map[string]string{"user": "bob"}}, true); err != nil || created {
		t.Fatalf("update: %v %v", created, err)
	}
	if names, err := s.List(ctx); err != nil || !reflect.DeepEqual(names, []string{"work/vpn"}) {
		t.Fatalf("list %v %v", names, err)
	}

	// The reader of gopass sources, with the passphrase as gopass_key gives it.
	r := NewResolver(map[string]config.Secret{
		"pw":   {Gopass: &config.GopassRef{Name: "work/vpn"}},
		"user": {Gopass: &config.GopassRef{Name: "work/vpn", Field: "user"}},
		"code": {Gopass: &config.GopassRef{Name: "work/vpn", OTP: true}},
	})
	r.GopassKey = []byte(testGopassPass)
	for name, want := range map[string]string{"pw": pw, "user": "bob"} {
		got, err := r.Resolve(ctx, name)
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	if code, err := r.Resolve(ctx, "code"); err != nil || len(code) != 6 {
		t.Errorf("code %q %v (the otpauth field the first write set must survive the update)", code, err)
	}

	// A wrong passphrase opens nothing.
	bad := NewResolver(map[string]config.Secret{"pw": {Gopass: &config.GopassRef{Name: "work/vpn"}}})
	bad.GopassKey = []byte("wrong")
	if v, err := bad.Resolve(ctx, "pw"); err == nil {
		t.Fatalf("a wrong passphrase read %q", v)
	}

	// Setting up again changes nothing.
	if _, err := s.Init(ctx); err == nil || !strings.Contains(err.Error(), "already is a gopass store") {
		t.Fatalf("second init: %v", err)
	}
}

// An identities file that is already there is reused when the passphrase opens it, and
// refused when it does not.
func TestGopassStoreInitReusesIdentities(t *testing.T) {
	s, first := newTestGopassStore(t)
	// Take the store away, keep the identities.
	if err := os.RemoveAll(first.Store); err != nil {
		t.Fatal(err)
	}
	if _, err := (GopassStore{Passphrase: []byte("other")}).Init(context.Background()); err == nil || !strings.Contains(err.Error(), "the passphrase does not open") {
		t.Fatalf("another passphrase: %v", err)
	}
	res, err := s.Init(context.Background())
	if err != nil || res.NewIdentity || res.Recipient != first.Recipient {
		t.Fatalf("reuse: %+v %v (first %s)", res, err, first.Recipient)
	}
}

// gopass's configuration decides whether its agent unlocks the store.
func TestGopassUsesAgeAgentOn(t *testing.T) {
	newTestGopassStore(t)
	cfg := filepath.Join(os.Getenv("GOPASS_HOMEDIR"), ".config", "gopass", "config")
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, append(b, []byte("[age]\n\tagent-enabled = true\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if GopassUsesAge() {
		t.Fatal("with the agent on, gopass unlocks the store itself")
	}
}
