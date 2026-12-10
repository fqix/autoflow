package secret

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

func TestOTPLedgerClaim(t *testing.T) {
	ctx := context.Background()
	l := OTPLedger{Path: filepath.Join(t.TempDir(), "state", "otp-ledger.json")}
	now := time.Unix(1000, 0)
	for _, c := range []struct {
		id, code string
		at       time.Time
		want     bool
	}{
		{"a", "123456", now, true},
		{"a", "123456", now.Add(time.Second), false}, // same code again: refused
		{"b", "123456", now, true},                   // another account is independent
		{"a", "654321", now, true},
		{"a", "654321", now.Add(ledgerTTL), true}, // expired entry
	} {
		got, err := l.Claim(ctx, c.id, []byte(c.code), c.at)
		if err != nil || got != c.want {
			t.Fatalf("%s/%s at %v: %v %v", c.id, c.code, c.at, got, err)
		}
	}
	b, _ := os.ReadFile(l.Path)
	if strings.Contains(string(b), "123456") || strings.Contains(string(b), "654321") || strings.Contains(string(b), `"a"`) {
		t.Fatalf("the ledger must hold hashes only: %s", b)
	}
	if info, err := os.Stat(l.Path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger mode: %v %v", info, err)
	}
}

// Two resolvers (as in two processes) sharing a ledger never return the same code: the
// second one waits for the next TOTP window.
func TestLedgerAcrossResolvers(t *testing.T) {
	ledger := &OTPLedger{Path: filepath.Join(t.TempDir(), "otp-ledger.json")}
	mk := func(sleeps *int) *Resolver {
		return &Resolver{
			GOOS:    "darwin",
			Secrets: map[string]config.Secret{"otp": {TOTP: &config.TOTPRef{Seed: "seed"}}, "seed": {Env: "SEED"}},
			// Each wait moves the clock to the next 30s window.
			Now:    func() time.Time { return time.Unix(int64(30**sleeps), 0) },
			Getenv: func(string) string { return "JBSWY3DPEHPK3PXP" },
			Sleep:  func(context.Context, time.Duration) error { *sleeps++; return nil },
			Ledger: ledger,
		}
	}
	var sa, sb int
	x, err := mk(&sa).Resolve(context.Background(), "otp")
	if err != nil || sa != 0 {
		t.Fatalf("first: %v sleeps=%d", err, sa)
	}
	y, err := mk(&sb).Resolve(context.Background(), "otp")
	if err != nil || string(x) == string(y) || sb != 1 {
		t.Fatalf("second resolver: same=%v sleeps=%d err=%v", string(x) == string(y), sb, err)
	}
}
