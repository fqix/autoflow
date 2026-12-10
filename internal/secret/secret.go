// Package secret 按配置从 keychain / cotp / TOTP / 命令 / 环境变量取秘密。
//
// 取到的值以 []byte 返回，调用方用完后调用 Wipe 清零；任何错误信息都不包含秘密的值。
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

// DefaultCotpMasterService 是 cotp.master 未配置时使用的钥匙串 service。
const DefaultCotpMasterService = "cotp-master"

// Runner 执行外部命令，stdin 可为 nil，返回 stdout。
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// Resolver 解析 secret。字段可替换，便于测试。并发安全。
type Resolver struct {
	Secrets map[string]config.Secret
	Run     Runner
	Now     func() time.Time
	Getenv  func(string) string
	Sleep   func(context.Context, time.Duration) error

	// OTP 防重放：同一个 OTP secret 串行取值，且不返回与上一次相同的验证码。
	// 批量并发登录同一账号时，服务端（如 Teleport）会拒绝重复使用的验证码。
	otpMu   sync.Mutex
	otpLock map[string]*sync.Mutex
	lastOTP map[string][32]byte // 只存哈希，不存验证码本身
}

// NewResolver 使用真实的命令执行、时钟和环境变量。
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

// maxDepth 限制 secret 之间的引用深度（lint 已禁止自引用，这里兜底）。
const maxDepth = 4

// Resolve 取名为 name 的秘密。OTP 类（cotp / totp）会等到出现一个本进程没发过的新验证码。
func (r *Resolver) Resolve(ctx context.Context, name string) ([]byte, error) {
	s, ok := r.Secrets[name]
	if !ok || (s.Source() != "cotp" && s.Source() != "totp") {
		return r.resolve(ctx, name, 0)
	}
	unlock := r.lockOTP(name)
	defer unlock()
	deadline := r.Now().Add(otpMaxWait)
	for {
		v, err := r.resolve(ctx, name, 0)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(v)
		r.otpMu.Lock()
		last, seen := r.lastOTP[name]
		if !seen || last != h {
			r.lastOTP[name] = h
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

// ExecRunner 是真实的命令执行实现。错误里只带 stderr 的前 200 字节，不带 stdout。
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

// Wipe 尽力清零内存中的秘密。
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
