package secret

import (
	"bytes"
	"context"
	"encoding/base32"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

// Test vectors from RFC 6238 appendix B (8 digits).
func TestTOTPRFC6238(t *testing.T) {
	seeds := map[string]string{
		"sha1":   "12345678901234567890",
		"sha256": "12345678901234567890123456789012",
		"sha512": "1234567890123456789012345678901234567890123456789012345678901234",
	}
	cases := []struct {
		unix int64
		want map[string]string
	}{
		{59, map[string]string{"sha1": "94287082", "sha256": "46119246", "sha512": "90693936"}},
		{1111111109, map[string]string{"sha1": "07081804", "sha256": "68084774", "sha512": "25091201"}},
		{1111111111, map[string]string{"sha1": "14050471", "sha256": "67062674", "sha512": "99943326"}},
		{1234567890, map[string]string{"sha1": "89005924", "sha256": "91819424", "sha512": "93441116"}},
		{2000000000, map[string]string{"sha1": "69279037", "sha256": "90698825", "sha512": "38618901"}},
		{20000000000, map[string]string{"sha1": "65353130", "sha256": "77737706", "sha512": "47863826"}},
	}
	for alg, raw := range seeds {
		seed := []byte(base32.StdEncoding.EncodeToString([]byte(raw)))
		for _, c := range cases {
			got, err := TOTP(seed, time.Unix(c.unix, 0), 30, 8, alg)
			if err != nil {
				t.Fatalf("%s@%d: %v", alg, c.unix, err)
			}
			if string(got) != c.want[alg] {
				t.Errorf("%s@%d = %s, want %s", alg, c.unix, got, c.want[alg])
			}
		}
	}
}

func TestTOTPSeedNormalization(t *testing.T) {
	raw := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	want, _ := TOTP([]byte(raw), time.Unix(59, 0), 30, 6, "")
	messy := strings.ToLower(strings.TrimRight(raw, "="))
	messy = messy[:8] + " " + messy[8:16] + "-" + messy[16:]
	got, err := TOTP([]byte(messy), time.Unix(59, 0), 0, 0, "SHA1")
	if err != nil || !bytes.Equal(got, want) || len(got) != 6 {
		t.Fatalf("got %s err %v, want %s", got, err, want)
	}
	if _, err := TOTP([]byte("not base32 !!"), time.Now(), 30, 6, ""); err == nil || strings.Contains(err.Error(), "!!") {
		t.Fatalf("an invalid seed should fail without echoing it: %v", err)
	}
}

type call struct {
	stdin string
	argv  []string
}

func fakeResolver(secrets map[string]config.Secret, outputs map[string]string) (*Resolver, *[]call) {
	var calls []call
	r := &Resolver{
		GOOS:    "darwin", // these fakes emulate security(1)
		Secrets: secrets,
		Now:     func() time.Time { return time.Unix(59, 0) },
		Getenv: func(k string) string {
			return map[string]string{"TOKEN": "env-value", "SEED": base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))}[k]
		},
		Run: func(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
			argv := append([]string{name}, args...)
			calls = append(calls, call{string(stdin), argv})
			key := strings.Join(argv, " ")
			if v, ok := outputs[key]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("not found: " + key)
		},
	}
	return r, &calls
}

func TestResolveSources(t *testing.T) {
	secrets := map[string]config.Secret{
		"kc":      {Keychain: &config.KeychainRef{Service: "teleport", Account: "alice"}},
		"otp":     {Cotp: &config.CotpRef{Issuer: "Teleport"}},
		"otpLbl":  {Cotp: &config.CotpRef{Issuer: "JMS", Label: "bob", Master: "master"}},
		"master":  {Env: "TOKEN"},
		"cmd":     {Command: "echo hi"},
		"env":     {Env: "TOKEN"},
		"seed":    {Env: "SEED"},
		"totp":    {TOTP: &config.TOTPRef{Seed: "seed", Digits: 8}},
		"missing": {Env: "NOPE"},
	}
	outputs := map[string]string{
		"security find-generic-password -s teleport -a alice -w": "kc-pass\n",
		"security find-generic-password -s cotp-master -w":       "master-pw\n",
		"cotp --password-stdin extract --issuer Teleport":        "123456\n",
		"cotp --password-stdin extract --issuer JMS --label bob": "654321\n",
		"/bin/sh -c echo hi": "hi\r\n",
	}
	r, calls := fakeResolver(secrets, outputs)
	want := map[string]string{"kc": "kc-pass", "otp": "123456", "otpLbl": "654321", "cmd": "hi", "env": "env-value", "totp": "94287082"}
	for name, w := range want {
		got, err := r.Resolve(context.Background(), name)
		if err != nil || string(got) != w {
			t.Errorf("%s = %q, %v; want %q", name, got, err, w)
		}
	}
	// The cotp master password must go through stdin (with a newline), never argv.
	for _, c := range *calls {
		if c.argv[0] == "cotp" {
			joined := strings.Join(c.argv, " ")
			if strings.Contains(joined, "master-pw") || strings.Contains(joined, "env-value") {
				t.Fatalf("the master password appeared in argv: %v", c.argv)
			}
			if c.stdin != "master-pw\n" && c.stdin != "env-value\n" {
				t.Fatalf("cotp stdin = %q", c.stdin)
			}
		}
	}
	if _, err := r.Resolve(context.Background(), "missing"); err == nil {
		t.Fatal("an unset environment variable should fail")
	}
	if _, err := r.Resolve(context.Background(), "nope"); err == nil {
		t.Fatal("an undefined secret should fail")
	}
}

func TestCotpNonDigitOutputRejected(t *testing.T) {
	secrets := map[string]config.Secret{"otp": {Cotp: &config.CotpRef{Issuer: "X"}}}
	r, _ := fakeResolver(secrets, map[string]string{
		"security find-generic-password -s cotp-master -w": "m\n",
		"cotp --password-stdin extract --issuer X":         "Error: multiple matches SECRETVALUE\n",
	})
	_, err := r.Resolve(context.Background(), "otp")
	if err == nil || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Fatalf("non-numeric output should fail without echoing it: %v", err)
	}
}

func TestExecRunnerErrorOmitsStdout(t *testing.T) {
	_, err := ExecRunner(context.Background(), nil, "/bin/sh", "-c", "echo TOPSECRET; echo oops >&2; exit 3")
	if err == nil || strings.Contains(err.Error(), "TOPSECRET") || !strings.Contains(err.Error(), "oops") {
		t.Fatalf("the error should carry only stderr: %v", err)
	}
	if exitCode(err) != 3 {
		t.Fatalf("exit code: %d", exitCode(err))
	}
	out, err := ExecRunner(context.Background(), []byte("in"), "/bin/cat")
	if err != nil || string(out) != "in" {
		t.Fatalf("stdin passing: %q %v", out, err)
	}
}

func TestOTPNotReusedSequentially(t *testing.T) {
	codes := []string{"111111", "111111", "111111", "222222"}
	var mu sync.Mutex
	calls, sleeps := 0, 0
	r := &Resolver{
		GOOS:    "darwin", // these fakes emulate security(1)
		Secrets: map[string]config.Secret{"otp": {Cotp: &config.CotpRef{Issuer: "X"}}, "pw": {Env: "TOKEN"}},
		Now:     func() time.Time { return time.Unix(0, 0) },
		Getenv:  func(string) string { return "same" },
		Sleep:   func(context.Context, time.Duration) error { sleeps++; return nil },
		Run: func(_ context.Context, _ []byte, name string, _ ...string) ([]byte, error) {
			if name == "security" {
				return []byte("m\n"), nil
			}
			mu.Lock()
			defer mu.Unlock()
			c := codes[min(calls, len(codes)-1)]
			calls++
			return []byte(c + "\n"), nil
		},
	}
	a, _ := r.Resolve(context.Background(), "otp")
	b, err := r.Resolve(context.Background(), "otp")
	if err != nil || string(a) != "111111" || string(b) != "222222" || sleeps != 2 {
		t.Fatalf("a=%s b=%s err=%v sleeps=%d", a, b, err, sleeps)
	}
	// Non-OTP sources are unaffected: the same value may be returned again.
	x, _ := r.Resolve(context.Background(), "pw")
	y, _ := r.Resolve(context.Background(), "pw")
	if string(x) != "same" || string(y) != "same" {
		t.Fatal("non-OTP sources must not be deduplicated")
	}
}

func TestOTPConcurrentCallersGetDistinctCodes(t *testing.T) {
	// Built-in TOTP with a fake clock: each Sleep advances 30s into the next period.
	var mu sync.Mutex
	now := time.Unix(59, 0)
	seed := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	r := &Resolver{
		GOOS:    "darwin", // these fakes emulate security(1)
		Secrets: map[string]config.Secret{"seed": {Env: "SEED"}, "otp": {TOTP: &config.TOTPRef{Seed: "seed"}}},
		Getenv:  func(string) string { return seed },
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
		Sleep: func(context.Context, time.Duration) error {
			mu.Lock()
			now = now.Add(30 * time.Second)
			mu.Unlock()
			return nil
		},
	}
	var wg sync.WaitGroup
	got := make([]string, 4)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			v, err := r.Resolve(context.Background(), "otp")
			if err != nil {
				t.Error(err)
			}
			got[i] = string(v)
		}(i)
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, c := range got {
		if seen[c] {
			t.Fatalf("concurrent resolves got a duplicate code: %v", got)
		}
		seen[c] = true
	}
}

func TestOTPGivesUpAfterMaxWait(t *testing.T) {
	now := time.Unix(0, 0)
	r := &Resolver{
		GOOS:    "darwin", // these fakes emulate security(1)
		Secrets: map[string]config.Secret{"otp": {Command: "x"}, "c": {Cotp: &config.CotpRef{Issuer: "X"}}},
		Now:     func() time.Time { return now },
		Sleep:   func(context.Context, time.Duration) error { now = now.Add(10 * time.Second); return nil },
		Run: func(_ context.Context, _ []byte, name string, _ ...string) ([]byte, error) {
			if name == "security" {
				return []byte("m"), nil
			}
			return []byte("333333"), nil
		},
	}
	if _, err := r.Resolve(context.Background(), "c"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), "c"); err == nil || !strings.Contains(err.Error(), "timed out waiting for a new code") {
		t.Fatalf("should fail after the limit when the code never changes: %v", err)
	}
}
