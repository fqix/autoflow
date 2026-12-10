package secret

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

const demoSeed = "JBSWY3DPEHPK3PXP"

func TestParseOTPURI(t *testing.T) {
	k, err := ParseOTPURI("otpauth://totp/ACME%20Co:alice@example.com?secret=jbsw%20y3dp-ehpk3pxp&issuer=ACME&algorithm=sha256&digits=8&period=60")
	if err != nil {
		t.Fatal(err)
	}
	if string(k.Secret) != demoSeed || k.Issuer != "ACME" || k.Account != "alice@example.com" ||
		k.Algorithm != "SHA256" || k.Digits != 8 || k.Period != 60 {
		t.Fatalf("parsed %+v", k)
	}
	k, err = ParseOTPURI("otpauth://totp/bob?secret=" + demoSeed)
	if err != nil || k.Issuer != "" || k.Account != "bob" || k.Algorithm != "SHA1" || k.Digits != 6 || k.Period != 30 {
		t.Fatalf("defaults: %+v %v", k, err)
	}
	k, err = ParseOTPURI("otpauth://totp/Label:bob?secret=" + demoSeed)
	if err != nil || k.Issuer != "Label" {
		t.Fatalf("issuer from label: %+v %v", k, err)
	}
	back, err := ParseOTPURI(k.URI())
	if err != nil || string(back.Secret) != demoSeed || back.Issuer != "Label" || back.Account != "bob" {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	for name, bad := range map[string]string{
		"hotp":     "otpauth://hotp/x?secret=" + demoSeed + "&counter=1",
		"scheme":   "https://totp/x?secret=" + demoSeed,
		"nosecret": "otpauth://totp/x",
		"base32":   "otpauth://totp/x?secret=NOT*BASE32!",
		"digits":   "otpauth://totp/x?secret=" + demoSeed + "&digits=4",
		"alg":      "otpauth://totp/x?secret=" + demoSeed + "&algorithm=md5",
		"period":   "otpauth://totp/x?secret=" + demoSeed + "&period=-5",
	} {
		_, err := ParseOTPURI(bad)
		if err == nil {
			t.Errorf("%s: 应报错", name)
		} else if strings.Contains(err.Error(), demoSeed) {
			t.Errorf("%s: 错误信息不应包含密钥: %v", name, err)
		}
	}
	k, err = ParseOTPInput([]byte(" jbsw y3dp ehpk 3pxp \n"), OTPKey{Issuer: "VPN", Digits: 8})
	if err != nil || string(k.Secret) != demoSeed || k.Issuer != "VPN" || k.Digits != 8 {
		t.Fatalf("bare seed: %+v %v", k, err)
	}
}

// newTestKeychain creates a throwaway keychain file; it is never added to the search list.
func newTestKeychain(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("keychain tests need macOS")
	}
	kc := filepath.Join(t.TempDir(), "test.keychain-db")
	for _, args := range [][]string{{"create-keychain", "-p", "pw", kc}, {"set-keychain-settings", kc}, {"unlock-keychain", "-p", "pw", kc}} {
		if out, err := exec.Command("security", args...).CombinedOutput(); err != nil {
			t.Fatalf("security %v: %v\n%s", args, err, out)
		}
	}
	t.Cleanup(func() { _ = exec.Command("security", "delete-keychain", kc).Run() })
	return kc
}

// recordingRunner wraps ExecRunner and records every argv, to prove secrets never reach it.
type recordingRunner struct {
	mu   sync.Mutex
	argv []string
}

func (r *recordingRunner) run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.argv = append(r.argv, name+" "+strings.Join(args, " "))
	r.mu.Unlock()
	return ExecRunner(ctx, stdin, name, args...)
}

func TestOTPStoreKeychain(t *testing.T) {
	kc := newTestKeychain(t)
	rec := &recordingRunner{}
	st := OTPStore{Run: rec.run, Keychain: kc}
	ctx := context.Background()
	k, err := ParseOTPURI(`otpauth://totp/Te%22st:al%20ice?secret=` + demoSeed + `&issuer=Te"st`)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Add(ctx, "demo", k, false); err != nil {
		t.Fatal(err)
	}
	if err := st.Add(ctx, "demo", k, false); err == nil || !strings.Contains(err.Error(), "已存在") {
		t.Fatalf("重复添加应要求 --force: %v", err)
	}
	k2, _ := ParseOTPInput([]byte("GEZDGNBVGY3TQOJQ"), OTPKey{Issuer: "Other", Digits: 8})
	if err := st.Add(ctx, "demo", k2, true); err != nil {
		t.Fatalf("--force 覆盖: %v", err)
	}
	got, err := st.Get(ctx, "demo")
	if err != nil || string(got.Secret) != "GEZDGNBVGY3TQOJQ" || got.Issuer != "Other" || got.Digits != 8 {
		t.Fatalf("读回: %+v %v", got, err)
	}
	if err := st.Add(ctx, "second", k, false); err != nil {
		t.Fatal(err)
	}
	list, err := st.List(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "demo" || list[1].Name != "second" || list[1].Issuer != `Te"st` || list[1].Account != "al ice" {
		t.Fatalf("list: %+v %v", list, err)
	}
	now := time.Unix(59, 0)
	code, left, err := st.Code(ctx, "second", now)
	want, _ := TOTP([]byte(demoSeed), now, 30, 6, "SHA1")
	if err != nil || code != string(want) || left != 1 {
		t.Fatalf("code=%s left=%d err=%v want=%s", code, left, err, want)
	}
	if err := st.Delete(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "demo"); err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("删除后应不存在: %v", err)
	}
	if err := st.Delete(ctx, "demo"); err == nil {
		t.Fatal("删除不存在的账号应报错")
	}
	for _, a := range rec.argv {
		if strings.Contains(a, demoSeed) || strings.Contains(a, "GEZDGNBVGY3TQOJQ") {
			t.Fatalf("密钥出现在命令行参数里: %s", a)
		}
	}
}

func TestResolveOTPSource(t *testing.T) {
	kc := newTestKeychain(t)
	st := OTPStore{Run: ExecRunner, Keychain: kc}
	k, _ := ParseOTPInput([]byte(demoSeed), OTPKey{Issuer: "X"})
	if err := st.Add(context.Background(), "vpn", k, false); err != nil {
		t.Fatal(err)
	}
	r := NewResolver(map[string]config.Secret{
		"vpn_otp": {OTP: &config.OTPRef{Name: "vpn", Keychain: kc}},
		"missing": {OTP: &config.OTPRef{Name: "nope", Keychain: kc}},
	})
	r.Now = func() time.Time { return time.Unix(59, 0) }
	got, err := r.Resolve(context.Background(), "vpn_otp")
	want, _ := TOTP([]byte(demoSeed), time.Unix(59, 0), 30, 6, "")
	if err != nil || string(got) != string(want) {
		t.Fatalf("got %s err %v want %s", got, err, want)
	}
	if _, err := r.Resolve(context.Background(), "missing"); err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("不存在的账号应报错: %v", err)
	}
}

func TestReplayGuardSharedAcrossSecretsForSameAccount(t *testing.T) {
	codes := []string{"111111", "111111", "222222"}
	calls := 0
	r := &Resolver{
		Secrets: map[string]config.Secret{"a": {Cotp: &config.CotpRef{Issuer: "Teleport"}}, "b": {Cotp: &config.CotpRef{Issuer: "teleport"}}},
		Now:     func() time.Time { return time.Unix(0, 0) },
		Sleep:   func(context.Context, time.Duration) error { return nil },
		Run: func(_ context.Context, _ []byte, name string, _ ...string) ([]byte, error) {
			if name == "security" {
				return []byte("m\n"), nil
			}
			c := codes[min(calls, len(codes)-1)]
			calls++
			return []byte(c), nil
		},
	}
	a, _ := r.Resolve(context.Background(), "a")
	b, err := r.Resolve(context.Background(), "b")
	if err != nil || string(a) == string(b) {
		t.Fatalf("指向同一账号的两个 secret 不应拿到同一个验证码: %s %s %v", a, b, err)
	}
}

func TestOTPStoreAddScrubsErrors(t *testing.T) {
	k, _ := ParseOTPInput([]byte(demoSeed), OTPKey{})
	st := OTPStore{Run: func(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-i" {
			return []byte("security: bad command: " + string(stdin)), nil // pretend security echoed the command
		}
		return nil, errors.New("exit status 44: could not be found")
	}}
	err := st.Add(context.Background(), "x", k, false)
	if err == nil || strings.Contains(err.Error(), demoSeed) || !strings.Contains(err.Error(), "******") {
		t.Fatalf("错误信息应屏蔽密钥: %v", err)
	}
}
