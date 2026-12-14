// Package secret fetches secrets from the keychain, cotp, TOTP, the stores behind
// `autoflow otp` and `autoflow pass`, a gopass store, a command or an env var.
//
// Values are returned as []byte; callers Wipe them after use. Error messages never contain secret values.
package secret

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

// DefaultCotpMasterService is the keychain service used when cotp.master is not set.
const DefaultCotpMasterService = "cotp-master"

// Runner runs an external command (stdin may be nil) and returns its stdout.
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// Resolver resolves secrets. Fields are replaceable for tests. Safe for concurrent use.
type Resolver struct {
	Secrets map[string]config.Secret
	Run     Runner
	Now     func() time.Time
	Getenv  func(string) string
	Sleep   func(context.Context, time.Duration) error
	GOOS    string // platform secret store to use; defaults to runtime.GOOS
	// RunStderr is as in OTPStore; PassFields needs it on Linux. Defaults to ExecStderr.
	RunStderr func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Ledger, if set, extends OTP replay protection across processes (see OTPLedger).
	// A ledger that cannot be read or written is skipped, leaving the in-process guard.
	Ledger *OTPLedger
	// StoreFile, when set, is the store file that otp and pass sources read instead of the
	// platform secret store (see filestore.go). A keychain source is not affected.
	StoreFile string
	// OTPKey is the master key of the accounts behind otp sources and of the entries behind
	// pass sources, or nil (see MasterKey).
	OTPKey *MasterKey
	// Gopass reads the entries behind gopass sources; nil means gopass itself (see gopassAPI).
	Gopass GopassReader
	// GopassKey is the passphrase of the age identities behind gopass sources (see
	// GopassStore.Passphrase); nil leaves unlocking to gopass.
	GopassKey []byte
	gopassMu  sync.Mutex

	// OTP replay protection: each OTP secret is resolved serially and never returns the previous code again.
	// Servers such as Teleport reject a reused code when parallel batch logins share one account.
	otpMu   sync.Mutex
	otpLock map[string]*sync.Mutex
	lastOTP map[string][32]byte // hashes only, never the codes

	passMu     sync.Mutex
	passFields map[string]map[string]string // PassFields results, by entry name
}

// NewResolver uses the real command runner, clock and environment.
func NewResolver(secrets map[string]config.Secret) *Resolver {
	return &Resolver{Secrets: secrets, Run: ExecRunner, Now: time.Now, Getenv: os.Getenv, Sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

const (
	otpPollInterval = 2 * time.Second
	otpMaxWait      = 40 * time.Second
)

// maxDepth bounds secret-to-secret references (lint already rejects self references; this is a backstop).
const maxDepth = 4

// Resolve returns the secret called name. Sources that produce codes (cotp, totp, otp, gopass
// with otp) wait for a code that was not sent yet.
func (r *Resolver) Resolve(ctx context.Context, name string) ([]byte, error) {
	s, ok := r.Secrets[name]
	if !ok || !s.ProducesCodes() {
		return r.resolve(ctx, name, 0)
	}
	id := otpIdentity(s) // two secrets pointing at the same account share one guard
	unlock := r.lockOTP(id)
	defer unlock()
	deadline := r.Now().Add(otpMaxWait)
	for {
		v, err := r.resolve(ctx, name, 0)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(v)
		r.otpMu.Lock()
		last, seen := r.lastOTP[id]
		r.otpMu.Unlock()
		fresh := !seen || last != h
		if fresh && r.Ledger != nil {
			if ok, err := r.Ledger.Claim(ctx, id, v, r.Now()); err == nil {
				fresh = ok
			}
		}
		if fresh {
			r.otpMu.Lock()
			r.lastOTP[id] = h
			r.otpMu.Unlock()
			return v, nil
		}
		Wipe(v)
		if r.Now().After(deadline) {
			return nil, fmt.Errorf("secret %q: timed out waiting for a new code (unchanged for %s)", name, otpMaxWait)
		}
		sleep := r.Sleep
		if sleep == nil {
			sleep = sleepCtx
		}
		if err := sleep(ctx, otpPollInterval); err != nil {
			return nil, err
		}
	}
}

// PassFields returns the non-secret fields (user, url) of the password entry called name,
// for templates ({{.pass.<name>.user}}). It reads no secret and needs no master key, and an
// entry is looked up once per Resolver. The entry is searched in the keychain of the pass
// secret that names it, if the config has one, else in the default keychain.
func (r *Resolver) PassFields(ctx context.Context, name string) (map[string]string, error) {
	r.passMu.Lock()
	defer r.passMu.Unlock()
	if f, ok := r.passFields[name]; ok {
		return f, nil
	}
	keychain := ""
	for _, n := range slices.Sorted(maps.Keys(r.Secrets)) { // sorted: the same choice on every run
		if s := r.Secrets[n]; s.Pass != nil && s.Pass.Name == name {
			keychain = s.Pass.Keychain
			break
		}
	}
	m, err := PassStore{Run: r.Run, RunStderr: r.RunStderr, GOOS: r.GOOS, Keychain: keychain, File: r.StoreFile}.Meta(ctx, name)
	if err != nil {
		return nil, err
	}
	if r.passFields == nil {
		r.passFields = map[string]map[string]string{}
	}
	r.passFields[name] = m.Fields()
	return r.passFields[name], nil
}

// otpIdentity identifies the OTP account behind a secret, independent of the secret's name.
func otpIdentity(s config.Secret) string {
	switch s.Source() {
	case "cotp":
		return "cotp:" + strings.ToLower(s.Cotp.Issuer) + "/" + strings.ToLower(s.Cotp.Label)
	case "otp":
		return "otp:" + s.OTP.Keychain + "/" + s.OTP.Name
	case "totp":
		return "totp:" + s.TOTP.Seed
	case "gopass":
		return "gopass:" + s.Gopass.Name + "#" + s.Gopass.Field
	}
	return ""
}

func (r *Resolver) lockOTP(name string) func() {
	r.otpMu.Lock()
	if r.otpLock == nil {
		r.otpLock = map[string]*sync.Mutex{}
		r.lastOTP = map[string][32]byte{}
	}
	l, ok := r.otpLock[name]
	if !ok {
		l = &sync.Mutex{}
		r.otpLock[name] = l
	}
	r.otpMu.Unlock()
	l.Lock()
	return l.Unlock
}

func (r *Resolver) resolve(ctx context.Context, name string, depth int) ([]byte, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("secret %q: references nested too deeply", name)
	}
	s, ok := r.Secrets[name]
	if !ok {
		return nil, fmt.Errorf("secret %q is not defined", name)
	}
	v, err := r.fetch(ctx, s, depth)
	if err != nil {
		return nil, fmt.Errorf("secret %q (%s): %w", name, s.Source(), err)
	}
	if len(v) == 0 {
		Wipe(v)
		return nil, fmt.Errorf("secret %q (%s): the value is empty", name, s.Source())
	}
	return v, nil
}

func (r *Resolver) fetch(ctx context.Context, s config.Secret, depth int) ([]byte, error) {
	switch s.Source() {
	case "keychain":
		return r.keychain(ctx, s.Keychain.Service, s.Keychain.Account)
	case "cotp":
		var master []byte
		var err error
		if s.Cotp.Master != "" {
			master, err = r.resolve(ctx, s.Cotp.Master, depth+1)
		} else {
			master, err = r.keychain(ctx, DefaultCotpMasterService, "")
		}
		if err != nil {
			return nil, fmt.Errorf("get the cotp master password: %w", err)
		}
		defer Wipe(master)
		stdin := append(append([]byte{}, master...), '\n')
		defer Wipe(stdin)
		args := []string{"--password-stdin", "extract", "--issuer", s.Cotp.Issuer}
		if s.Cotp.Label != "" {
			args = append(args, "--label", s.Cotp.Label)
		}
		out, err := r.Run(ctx, stdin, "cotp", args...)
		if err != nil {
			return nil, err
		}
		code := trimEOL(out)
		if !isDigits(code) {
			Wipe(out)
			return nil, errors.New("cotp did not print a numeric code (do issuer / label match exactly one account?)")
		}
		return code, nil
	case "totp":
		seed, err := r.resolve(ctx, s.TOTP.Seed, depth+1)
		if err != nil {
			return nil, fmt.Errorf("get the TOTP seed: %w", err)
		}
		defer Wipe(seed)
		return TOTP(seed, r.Now(), s.TOTP.Period, s.TOTP.Digits, s.TOTP.Algorithm)
	case "otp":
		k, err := OTPStore{Run: r.Run, GOOS: r.GOOS, Keychain: s.OTP.Keychain, File: r.StoreFile, Key: r.OTPKey}.Get(ctx, s.OTP.Name)
		if err != nil {
			return nil, err
		}
		defer Wipe(k.Secret)
		return TOTP(k.Secret, r.Now(), k.Period, k.Digits, k.Algorithm)
	case "pass":
		return PassStore{Run: r.Run, GOOS: r.GOOS, Keychain: s.Pass.Keychain, File: r.StoreFile, Key: r.OTPKey}.Get(ctx, s.Pass.Name)
	case "gopass":
		return r.fetchGopass(ctx, s.Gopass)
	case "command":
		out, err := r.Run(ctx, nil, "/bin/sh", "-c", s.Command)
		if err != nil {
			return nil, err
		}
		return trimEOL(out), nil
	case "env":
		v := r.Getenv(s.Env)
		if v == "" {
			return nil, fmt.Errorf("environment variable %s is unset or empty", s.Env)
		}
		return []byte(v), nil
	default:
		return nil, errors.New("invalid source config (set exactly one)")
	}
}

func (r *Resolver) keychain(ctx context.Context, service, account string) ([]byte, error) {
	return Keyring{Run: r.Run, GOOS: r.GOOS}.Get(ctx, service, account)
}

// ExecError is returned by ExecRunner when a command fails. It carries at most 200 bytes of
// stderr and never stdout (stdout may hold a secret).
type ExecError struct {
	Name   string
	Code   int // exit code, -1 when the command did not run or was killed
	Stderr string
	Err    error
}

func (e *ExecError) Error() string {
	if e.Stderr != "" {
		return fmt.Sprintf("%s failed: %v: %s", e.Name, e.Err, e.Stderr)
	}
	return fmt.Sprintf("%s failed: %v", e.Name, e.Err)
}

func (e *ExecError) Unwrap() error { return e.Err }

// exitCode returns the exit code of a failed ExecRunner call, or -1.
func exitCode(err error) int {
	if ee, ok := errors.AsType[*ExecError](err); ok {
		return ee.Code
	}
	return -1
}

// ExecStderr runs a command with stdout sent to /dev/null and returns its stderr. Errors
// are *ExecError without the stderr text.
func ExecStderr(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		code := -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		return nil, &ExecError{Name: name, Code: code, Err: err}
	}
	return stderr.Bytes(), nil
}

// ExecRunner is the real command runner. Errors are *ExecError.
func ExecRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		Wipe(stdout.Bytes())
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 200 {
			msg = msg[:200] + "…"
		}
		code := -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		return nil, &ExecError{Name: name, Code: code, Stderr: msg, Err: err}
	}
	return stdout.Bytes(), nil
}

// Wipe zeroes a secret in memory (best effort).
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func trimEOL(b []byte) []byte {
	return bytes.TrimRight(b, "\r\n")
}

func isDigits(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
