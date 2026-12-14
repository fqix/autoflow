package secret

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

// rfcSeed is the RFC 6238 SHA1 test seed ("12345678901234567890") in base32; at Unix time
// 59 its 8-digit code is 94287082.
const rfcSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

type fakeEntry struct {
	pw   string
	kv   map[string]string
	body string
}

func (e fakeEntry) Password() string { return e.pw }
func (e fakeEntry) Body() string     { return e.body }
func (e fakeEntry) Get(k string) (string, bool) {
	v, ok := e.kv[k]
	return v, ok
}

type fakeGopass struct {
	mu      sync.Mutex
	entries map[string]fakeEntry
	reads   int
}

func (f *fakeGopass) Get(_ context.Context, name string) (GopassEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	e, ok := f.entries[name]
	if !ok {
		return nil, errors.New("gopass has no entry " + name)
	}
	return e, nil
}

func gopassResolver(secrets map[string]config.Secret, entries map[string]fakeEntry, now *time.Time) (*Resolver, *fakeGopass) {
	g := &fakeGopass{entries: entries}
	return &Resolver{
		Secrets: secrets,
		Gopass:  g,
		Now:     func() time.Time { return *now },
		Sleep:   func(context.Context, time.Duration) error { *now = now.Add(30 * time.Second); return nil },
	}, g
}

func TestGopassSourceValues(t *testing.T) {
	now := time.Unix(59, 0)
	r, _ := gopassResolver(map[string]config.Secret{
		"pw":      {Gopass: &config.GopassRef{Name: "work/vpn"}},
		"user":    {Gopass: &config.GopassRef{Name: "work/vpn", Field: "user"}},
		"nofield": {Gopass: &config.GopassRef{Name: "work/vpn", Field: "token"}},
		"missing": {Gopass: &config.GopassRef{Name: "work/nope"}},
		"empty":   {Gopass: &config.GopassRef{Name: "work/empty"}},
	}, map[string]fakeEntry{
		"work/vpn":   {pw: "s3cret-pw", kv: map[string]string{"user": "alice"}},
		"work/empty": {},
	}, &now)
	for name, want := range map[string]string{"pw": "s3cret-pw", "user": "alice"} {
		if got, err := r.Resolve(context.Background(), name); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	for name, want := range map[string]string{
		"nofield": `has no field "token"`,
		"missing": "gopass has no entry work/nope",
		"empty":   "the value is empty",
	} {
		_, err := r.Resolve(context.Background(), name)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "(gopass)") {
			t.Errorf("%s: %v; want an error with %q", name, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret-pw") {
			t.Errorf("%s: the error shows the password: %v", name, err)
		}
	}
}

func TestGopassOTPSeedLocations(t *testing.T) {
	link := "otpauth://totp/Example:alice?secret=" + rfcSeed + "&digits=8"
	entries := map[string]fakeEntry{
		// "otpauth: //totp/..." is how a "key: value" line holds a link in gopass.
		"field":   {pw: "pw", kv: map[string]string{"otpauth": strings.TrimPrefix(link, "otpauth:")}},
		"body":    {pw: "pw", body: "notes\n" + link + "\n"},
		"totp":    {pw: "pw", kv: map[string]string{"totp": rfcSeed}},
		"bare":    {pw: rfcSeed},
		"named":   {pw: "pw", kv: map[string]string{"seed": strings.ToLower(rfcSeed)}},
		"hotp":    {pw: "pw", kv: map[string]string{"hotp": rfcSeed}},
		"hotpURI": {pw: "otpauth://hotp/x?secret=" + rfcSeed + "&counter=1"},
		"broken":  {pw: "not base32!"},
	}
	secrets := map[string]config.Secret{}
	for name := range entries {
		secrets[name] = config.Secret{Gopass: &config.GopassRef{Name: name, OTP: true}}
	}
	secrets["named"] = config.Secret{Gopass: &config.GopassRef{Name: "named", Field: "seed", OTP: true}}
	for name, want := range map[string]string{"field": "94287082", "body": "94287082", "totp": "287082", "bare": "287082", "named": "287082"} {
		now := time.Unix(59, 0)
		r, _ := gopassResolver(secrets, entries, &now)
		if got, err := r.Resolve(context.Background(), name); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	for name, want := range map[string]string{"hotp": "only totp is supported", "hotpURI": "only totp is supported", "broken": "base32"} {
		now := time.Unix(59, 0)
		r, _ := gopassResolver(secrets, entries, &now)
		_, err := r.Resolve(context.Background(), name)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), rfcSeed) {
			t.Errorf("%s: %v; want an error with %q and without the seed", name, err, want)
		}
	}
}

// A gopass source with otp: true is guarded like the other code sources: the same code is
// never handed out twice, so the second call waits for the next period.
func TestGopassOTPNotReused(t *testing.T) {
	now := time.Unix(59, 0)
	r, g := gopassResolver(map[string]config.Secret{
		"code": {Gopass: &config.GopassRef{Name: "vpn", OTP: true}},
		"pw":   {Gopass: &config.GopassRef{Name: "vpn"}},
	}, map[string]fakeEntry{"vpn": {pw: rfcSeed}}, &now)
	a, err := r.Resolve(context.Background(), "code")
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Resolve(context.Background(), "code")
	if err != nil || string(a) == string(b) || !now.Equal(time.Unix(89, 0)) {
		t.Fatalf("a=%s b=%s err=%v now=%v: the second code should come from the next period", a, b, err, now.Unix())
	}
	// Without otp the value is a stored one and may be returned again.
	reads := g.reads
	x, _ := r.Resolve(context.Background(), "pw")
	y, _ := r.Resolve(context.Background(), "pw")
	if string(x) != rfcSeed || string(y) != rfcSeed || g.reads != reads+2 {
		t.Fatalf("x=%s y=%s reads=%d", x, y, g.reads-reads)
	}
}

// The real reader, against a store of gopass's plain (unencrypted) backend in a temporary
// GOPASS_HOMEDIR: it finds the entry the way the gopass command would, reads the password and
// a field, tells a missing entry apart, and prints nothing on stdout.
func TestGopassAPIPlainStore(t *testing.T) {
	home := isolateGopass(t)
	root := filepath.Join(home, ".local", "share", "gopass", "stores", "root")
	for path, content := range map[string]string{
		".plain-id":       "",
		"work/vpn.txt":    "s3cret-pw\nuser: alice\n",
		"work/seed.txt":   "pw\ntotp: " + rfcSeed + "\n",
		"other/notes.txt": "x\n",
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stdout := captureStdout(t, func() {
		g := newGopassAPI(nil)
		e, err := g.Get(context.Background(), "work/vpn")
		if err != nil {
			t.Fatal(err)
		}
		if user, ok := e.Get("user"); e.Password() != "s3cret-pw" || !ok || user != "alice" {
			t.Errorf("password %q, user %q %v", e.Password(), user, ok)
		}
		if _, err := g.Get(context.Background(), "work/nope"); err == nil || !strings.Contains(err.Error(), `gopass has no entry "work/nope"`) {
			t.Errorf("a missing entry: %v", err)
		}
		now := time.Unix(59, 0)
		r := &Resolver{Secrets: map[string]config.Secret{"code": {Gopass: &config.GopassRef{Name: "work/seed", OTP: true}}}, Gopass: g, Now: func() time.Time { return now }}
		if code, err := r.Resolve(context.Background(), "code"); err != nil || string(code) != "287082" {
			t.Errorf("code = %q, %v", code, err)
		}
	})
	if stdout != "" {
		t.Errorf("gopass wrote to stdout: %q", stdout)
	}
}

func TestGopassAPINoStore(t *testing.T) {
	isolateGopass(t)
	_, err := newGopassAPI(nil).Get(context.Background(), "x")
	if err == nil || !strings.Contains(err.Error(), "autoflow gopass init") {
		t.Fatalf("without a store: %v", err)
	}
}

// A read that waits on something that ignores the context (a passphrase prompt) is given up
// when the context ends; the next read waits until the first one is done.
func TestGopassReadGivesUpWithContext(t *testing.T) {
	sem := make(chan struct{}, 1)
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := untilDone(ctx, sem, func() (string, error) { <-release; return "late", nil })
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("err = %v after %v; want a deadline error right away", err, time.Since(start))
	}
	// The first read still holds the slot: a second one gives up too, then gets it once freed.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if _, err := untilDone(ctx2, sem, func() (string, error) { return "x", nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("while the first read runs: %v", err)
	}
	close(release)
	v, err := untilDone(context.Background(), sem, func() (string, error) { return "next", nil })
	if err != nil || v != "next" {
		t.Fatalf("after the first read ended: %q %v", v, err)
	}
}

// isolateGopass points gopass at a new temp dir and away from anything of the developer's:
// their config file, a PASSWORD_STORE_DIR, /etc/gopass/config and config overrides.
func isolateGopass(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("GOPASS_HOMEDIR", home)
	t.Setenv("GOPASS_CONFIG", "")
	t.Setenv("PASSWORD_STORE_DIR", "")
	t.Setenv("GOPASS_CONFIG_COUNT", "")
	t.Setenv("GOPASS_CONFIG_NOSYSTEM", "true")
	return home
}

// captureStdout runs fn with os.Stdout sent to a pipe and returns what was written.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() { os.Stdout = orig }()
	fn()
	_ = w.Close()
	return <-done
}
