package secret

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSecretTool emulates secret-tool (libsecret) with an in-memory store. Like the real
// Secret Service, store replaces an item only when every attribute matches.
type fakeSecretTool struct {
	mu        sync.Mutex
	items     map[string]map[string]string // sorted attributes -> attributes + "secret"
	argv      [][]string
	failStore bool
}

func attrKey(a map[string]string) string {
	keys := make([]string, 0, len(a))
	for k := range a {
		if k != "secret" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(a[k])
		b.WriteByte(0)
	}
	return b.String()
}

func newFakeSecretTool() *fakeSecretTool {
	return &fakeSecretTool{items: map[string]map[string]string{}}
}

func notFound() error {
	return &ExecError{Name: "secret-tool", Code: 1, Err: errors.New("exit status 1")}
}

func attrs(args []string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		m[args[i]] = args[i+1]
	}
	return m
}

func (f *fakeSecretTool) match(want map[string]string) []string {
	var keys []string
	for k, it := range f.items {
		ok := true
		for a, v := range want {
			if it[a] != v {
				ok = false
			}
		}
		if ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (f *fakeSecretTool) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.argv = append(f.argv, append([]string{name}, args...))
	if name != "secret-tool" || len(args) == 0 {
		return nil, fmt.Errorf("unexpected %s %v", name, args)
	}
	switch args[0] {
	case "store":
		if args[1] != "--label" {
			return nil, errors.New("store without --label")
		}
		if f.failStore {
			return nil, &ExecError{Name: "secret-tool", Code: 1, Stderr: "Cannot create an item in a locked collection", Err: errors.New("exit status 1")}
		}
		a := attrs(args[3:])
		a["secret"] = string(stdin)
		f.items[attrKey(a)] = a
		return nil, nil
	case "lookup":
		keys := f.match(attrs(args[1:]))
		if len(keys) == 0 {
			return nil, notFound()
		}
		return []byte(f.items[keys[0]]["secret"]), nil
	case "clear":
		for _, k := range f.match(attrs(args[1:])) {
			delete(f.items, k)
		}
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected secret-tool %v", args)
}

// runStderr emulates `secret-tool search --all ...` as observed with libsecret-tools 0.21.7:
// labels and secrets go to stdout (discarded here), attribute lines to stderr in no fixed
// order, and no match is exit 0 with no output.
func (f *fakeSecretTool) runStderr(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.argv = append(f.argv, append([]string{name}, args...))
	if name != "secret-tool" || len(args) < 2 || args[0] != "search" || args[1] != "--all" {
		return nil, fmt.Errorf("unexpected %s %v", name, args)
	}
	var b strings.Builder
	for _, k := range f.match(attrs(args[2:])) {
		it := f.items[k]
		for _, a := range []string{"meta", "account", "service"} {
			if v, ok := it[a]; ok {
				fmt.Fprintf(&b, "attribute.%s = %s\n", a, v)
			}
		}
	}
	return []byte(b.String()), nil
}

func TestParseSecretToolAttrs(t *testing.T) {
	// stderr of a real `secret-tool search --all service autoflow-otp` with two items.
	out := "attribute.meta = v=2\nattribute.account = two\nattribute.service = autoflow-otp\n" +
		"attribute.account = demo\nattribute.service = autoflow-otp\nattribute.meta = v=1\n" +
		"attribute.service = other\nattribute.account = x\n"
	got := parseSecretToolAttrs([]byte(out))
	if len(got) != 3 || got[0]["account"] != "two" || got[0]["meta"] != "v=2" || got[1]["account"] != "demo" || got[2]["service"] != "other" {
		t.Fatalf("%+v", got)
	}
}

func TestOTPStoreLinuxSecretTool(t *testing.T) {
	ctx := context.Background()
	f := newFakeSecretTool()
	st := OTPStore{Run: f.run, RunStderr: f.runStderr, GOOS: "linux"}
	k, err := ParseOTPURI("otpauth://totp/ACME:alice?" + "secret=" + demoSeed + "&issuer=ACME&digits=8")
	if err != nil {
		t.Fatal(err)
	}
	if l, err := st.List(ctx); err != nil || len(l) != 0 {
		t.Fatalf("empty list: %v %v", l, err)
	}
	if err := st.Add(ctx, "demo", k, false); err != nil {
		t.Fatal(err)
	}
	if err := st.Add(ctx, "demo", k, false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("adding twice should require --force: %v", err)
	}
	k2 := k
	k2.Digits = 6
	if err := st.Add(ctx, "demo", k2, true); err != nil {
		t.Fatalf("--force replace: %v", err)
	}
	if len(f.items) != 1 {
		t.Fatalf("replacing with changed parameters must not leave a duplicate item: %d items", len(f.items))
	}
	// A failed store must keep the account that was there.
	f.failStore = true
	k3 := k
	k3.Digits = 7
	if err := st.Add(ctx, "demo", k3, true); err == nil || !strings.Contains(err.Error(), "locked collection") {
		t.Fatalf("failing store: %v", err)
	}
	f.failStore = false
	if got, err := st.Get(ctx, "demo"); err != nil || got.Digits != 6 {
		t.Fatalf("the old account must survive a failed replace: %+v %v", got, err)
	}
	got, err := st.Get(ctx, "demo")
	if err != nil || string(got.Secret) != demoSeed || got.Digits != 6 || got.Issuer != "ACME" {
		t.Fatalf("read back: %+v %v", got, err)
	}
	if err := st.Add(ctx, "other", k, false); err != nil {
		t.Fatal(err)
	}
	list, err := st.List(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "demo" || list[0].Digits != 6 || list[1].Name != "other" || list[1].Issuer != "ACME" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if code, left, err := st.Code(ctx, "demo", time.Unix(59, 0)); err != nil || len(code) != 6 || left != 1 {
		t.Fatalf("code: %q %d %v", code, left, err)
	}
	if err := st.Delete(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "demo"); !errors.Is(err, ErrOTPNotFound) {
		t.Fatalf("should be gone after delete: %v", err)
	}
	if err := st.Delete(ctx, "demo"); err == nil {
		t.Fatal("deleting a missing account should fail")
	}
	for _, a := range f.argv {
		if strings.Contains(strings.Join(a, " "), demoSeed) {
			t.Fatalf("the seed appeared in argv: %v", a)
		}
	}
	if err := (OTPStore{Run: f.run, GOOS: "linux", Keychain: "/x.keychain"}).Add(ctx, "z", k, false); err == nil {
		t.Fatal("--keychain should be rejected on Linux")
	}
	if _, err := (OTPStore{Run: f.run, GOOS: "windows"}).List(ctx); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("windows: %v", err)
	}
}

func TestKeyringSourceOnLinux(t *testing.T) {
	ctx := context.Background()
	f := newFakeSecretTool()
	it := map[string]string{"service": "vpn", "secret": "pw\n"}
	f.items[attrKey(it)] = it
	kr := Keyring{Run: f.run, GOOS: "linux"}
	v, err := kr.Get(ctx, "vpn", "")
	if err != nil || string(v) != "pw" {
		t.Fatalf("get: %q %v", v, err)
	}
	if _, err := kr.Get(ctx, "nope", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	// A secret-tool failure with a message is a real error, not "not found".
	failing := func(context.Context, []byte, string, ...string) ([]byte, error) {
		return nil, &ExecError{Name: "secret-tool", Code: 1, Stderr: "Cannot autolaunch D-Bus", Err: errors.New("exit status 1")}
	}
	if _, err := (Keyring{Run: failing, GOOS: "linux"}).Get(ctx, "vpn", ""); err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "D-Bus") {
		t.Fatalf("dbus failure: %v", err)
	}
}
