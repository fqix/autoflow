// Package secret fetches secrets from the keychain, cotp, TOTP, a command or an env var.
//
// Values are returned as []byte; callers Wipe them after use. Error messages never contain secret values.
package secret

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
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

	// OTP replay protection: each OTP secret is resolved serially and never returns the previous code again.
	// Servers such as Teleport reject a reused code when parallel batch logins share one account.
	otpMu   sync.Mutex
	otpLock map[string]*sync.Mutex
	lastOTP map[string][32]byte // hashes only, never the codes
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

// Resolve returns the secret called name. OTP sources (cotp / totp) wait for a code this process has not sent yet.
func (r *Resolver) Resolve(ctx context.Context, name string) ([]byte, error) {
	s, ok := r.Secrets[name]
	if src := s.Source(); !ok || (src != "cotp" && src != "totp" && src != "otp") {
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
		if !seen || last != h {
			r.lastOTP[id] = h
			r.otpMu.Unlock()
			return v, nil
		}
		r.otpMu.Unlock()
		Wipe(v)
		if r.Now().After(deadline) {
			return nil, fmt.Errorf("secret %q: 等待新的验证码超时（%s 内一直与上次相同）", name, otpMaxWait)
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

// otpIdentity identifies the OTP account behind a secret, independent of the secret's name.
func otpIdentity(s config.Secret) string {
	switch s.Source() {
	case "cotp":
		return "cotp:" + strings.ToLower(s.Cotp.Issuer) + "/" + strings.ToLower(s.Cotp.Label)
	case "otp":
		return "otp:" + s.OTP.Keychain + "/" + s.OTP.Name
	case "totp":
		return "totp:" + s.TOTP.Seed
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
		return nil, fmt.Errorf("secret %q: 引用层级过深", name)
	}
	s, ok := r.Secrets[name]
	if !ok {
		return nil, fmt.Errorf("secret %q 未定义", name)
	}
	v, err := r.fetch(ctx, name, s, depth)
	if err != nil {
		return nil, fmt.Errorf("secret %q（%s）: %w", name, s.Source(), err)
	}
	if len(v) == 0 {
		Wipe(v)
		return nil, fmt.Errorf("secret %q（%s）: 取到的值为空", name, s.Source())
	}
	return v, nil
}

func (r *Resolver) fetch(ctx context.Context, name string, s config.Secret, depth int) ([]byte, error) {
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
			return nil, fmt.Errorf("取 cotp 主密码: %w", err)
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
			return nil, errors.New("cotp 输出不是纯数字验证码（issuer / label 是否匹配到唯一账号？）")
		}
		return code, nil
	case "totp":
		seed, err := r.resolve(ctx, s.TOTP.Seed, depth+1)
		if err != nil {
			return nil, fmt.Errorf("取 TOTP 种子: %w", err)
		}
		defer Wipe(seed)
		return TOTP(seed, r.Now(), s.TOTP.Period, s.TOTP.Digits, s.TOTP.Algorithm)
	case "otp":
		k, err := OTPStore{Run: r.Run, Keychain: s.OTP.Keychain}.Get(ctx, s.OTP.Name)
		if err != nil {
			return nil, err
		}
		defer Wipe(k.Secret)
		return TOTP(k.Secret, r.Now(), k.Period, k.Digits, k.Algorithm)
	case "command":
		out, err := r.Run(ctx, nil, "/bin/sh", "-c", s.Command)
		if err != nil {
			return nil, err
		}
		return trimEOL(out), nil
	case "env":
		v := r.Getenv(s.Env)
		if v == "" {
			return nil, fmt.Errorf("环境变量 %s 未设置或为空", s.Env)
		}
		return []byte(v), nil
	default:
		return nil, errors.New("来源配置无效（应且只应有一种）")
	}
}

func (r *Resolver) keychain(ctx context.Context, service, account string) ([]byte, error) {
	args := []string{"find-generic-password", "-s", service}
	if account != "" {
		args = append(args, "-a", account)
	}
	args = append(args, "-w")
	out, err := r.Run(ctx, nil, "security", args...)
	if err != nil {
		return nil, fmt.Errorf("钥匙串 service=%s: %w", service, err)
	}
	return trimEOL(out), nil
}

// ExecRunner is the real command runner. Errors carry at most 200 bytes of stderr and never stdout.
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
		if msg != "" {
			return nil, fmt.Errorf("%s 失败: %w: %s", name, err, msg)
		}
		return nil, fmt.Errorf("%s 失败: %w", name, err)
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
