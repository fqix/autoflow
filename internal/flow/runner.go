// Package flow 执行配置中的 flow：参数校验、guard、幂等 check、按序执行 step。
package flow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/guard"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
	"github.com/fqix/autoflow/internal/tmpl"
)

// Runner 执行 flow。
type Runner struct {
	Cfg     *config.Config
	Secrets *secret.Resolver
	Exec    guard.Runner     // guard 用的命令执行器
	Stdout  io.Writer        // 命令输出
	Stderr  io.Writer        // 进度与日志
	DryRun  bool             // 只展示计划：会执行 guard 和 check（只读），不取秘密、不执行 step
	Force   bool             // 顶层 flow 忽略 check，直接执行
	Now     func() time.Time // 解析 expires_in 用的时钟，nil 时为 time.Now

	// ensureMu 让同一个 ensure 目标（flow + 参数）同一时刻只执行一次。批量并发时，
	// 多个目标同时 ensure 同一个登录 flow，只有第一个真正执行，其余等它完成后 check 通过即跳过。
	ensureMu *keyedMutex
}

// Outcome 是一次 flow 执行的结果。
type Outcome struct {
	Skipped bool   // check 一开始就已满足，没有执行任何 step
	Reason  string // check 的判断依据
}

// ErrUsage 表示参数或配置使用错误。
var ErrUsage = errors.New("用法错误")

const (
	defaultCheckTimeout = 30 * time.Second
	maxCapture          = 1 << 20
	waitDelay           = 2 * time.Second
)

// Run 执行名为 name 的 flow。
func (r *Runner) Run(ctx context.Context, name string, params map[string]string) error {
	_, err := r.RunOutcome(ctx, name, params)
	return err
}

// RunOutcome 执行 flow 并返回是否因 check 已满足而跳过。可在同一个 Runner 上并发调用。
func (r *Runner) RunOutcome(ctx context.Context, name string, params map[string]string) (Outcome, error) {
	r.locks()
	return r.run(ctx, name, params, nil, r.Force)
}

var ensureInit sync.Mutex

// locks 返回（必要时创建）ensure 互斥表，并发安全。
func (r *Runner) locks() *keyedMutex {
	ensureInit.Lock()
	defer ensureInit.Unlock()
	if r.ensureMu == nil {
		r.ensureMu = newKeyedMutex()
	}
	return r.ensureMu
}

// fork 复制一个使用不同输出的 Runner，共享配置、秘密解析器和 ensure 互斥。
// 调用方必须在并发 fork 之前初始化 ensureMu（见 Batch），否则各副本会拿到不同的锁。
func (r *Runner) fork(stdout, stderr io.Writer) *Runner {
	c := *r
	c.Stdout, c.Stderr = stdout, stderr
	return &c
}

// State 是 check 观察到的会话状态。
type State struct {
	OK         bool      `json:"ok"`
	Reason     string    `json:"reason"`
	Expires    time.Time `json:"expires,omitzero"`
	HasExpires bool      `json:"has_expires"`
	// ExpiryErr 是配置了到期解析、但没解析出来的原因（check 本身仍可能 OK）。
	ExpiryErr string `json:"expiry_error,omitempty"`
}

// Inspect 执行 flow 的 check，并按 check.expires / expires_in 解析到期时间。
func (r *Runner) Inspect(ctx context.Context, name string, params map[string]string) (State, error) {
	f, ok := r.Cfg.Flows[name]
	if !ok {
		return State{}, fmt.Errorf("%w: flow %q 不存在", ErrUsage, name)
	}
	if f.Check == nil {
		return State{}, fmt.Errorf("%w: flow %q 没有 check", ErrUsage, name)
	}
	p, err := resolveParams(r.Cfg, f, params)
	if err != nil {
		return State{}, err
	}
	ok, why, out, err := r.checkRaw(ctx, f, r.data(p, nil))
	if err != nil {
		return State{}, err
	}
	st := State{OK: ok, Reason: why}
	if ok {
		now := time.Now
		if r.Now != nil {
			now = r.Now
		}
		exp, has, perr := parseExpiry(f.Check, out, now())
		st.HasExpires = has && perr == nil
		st.Expires = exp
		if perr != nil {
			st.ExpiryErr = perr.Error()
		}
	}
	return st, nil
}

// Check 只执行 flow 的 check，返回是否已满足。
func (r *Runner) Check(ctx context.Context, name string, params map[string]string) (bool, string, error) {
	f, ok := r.Cfg.Flows[name]
	if !ok {
		return false, "", fmt.Errorf("%w: flow %q 不存在", ErrUsage, name)
	}
	if f.Check == nil {
		return false, "", fmt.Errorf("%w: flow %q 没有 check", ErrUsage, name)
	}
	p, err := resolveParams(r.Cfg, f, params)
	if err != nil {
		return false, "", err
	}
	return r.check(ctx, f, r.data(p, nil))
}

func (r *Runner) data(params map[string]string, reg map[string]tmpl.Reg) tmpl.Data {
	return tmpl.Data{Vars: r.Cfg.Vars, Params: params, Reg: reg}
}

func (r *Runner) logf(depth int, format string, a ...any) {
	fmt.Fprintf(r.Stderr, strings.Repeat("  ", depth)+format+"\n", a...)
}

func (r *Runner) run(ctx context.Context, name string, given map[string]string, stack []string, force bool) (Outcome, error) {
	depth := len(stack)
	for _, s := range stack {
		if s == name {
			return Outcome{}, fmt.Errorf("%w: ensure 循环: %s -> %s", ErrUsage, strings.Join(stack, " -> "), name)
		}
	}
	f, ok := r.Cfg.Flows[name]
	if !ok {
		return Outcome{}, fmt.Errorf("%w: flow %q 不存在（autoflow list 查看）", ErrUsage, name)
	}
	params, err := resolveParams(r.Cfg, f, given)
	if err != nil {
		return Outcome{}, err
	}
	data := r.data(params, map[string]tmpl.Reg{})
	title := name
	if len(params) > 0 {
		title += " " + formatParams(params)
	}
	r.logf(depth, "▷ flow %s", title)

	for i, g := range f.Guards {
		target, err := tmpl.Render(g.SSHDirect, data)
		if err != nil {
			return Outcome{}, fmt.Errorf("guards[%d]: %w", i, err)
		}
		addr, err := guard.SSHDirect(ctx, r.Exec, target)
		if err != nil {
			return Outcome{}, err
		}
		r.logf(depth, "🔒 guard ssh_direct %s → %s 直连", target, addr)
	}

	if f.Check != nil && !force {
		okNow, why, err := r.check(ctx, f, data)
		if err != nil {
			return Outcome{}, err
		}
		if okNow {
			r.logf(depth, "✅ 已满足，跳过（%s）", why)
			return Outcome{Skipped: true, Reason: why}, nil
		}
		r.logf(depth, "⏳ 未满足（%s），开始执行", why)
	}

	total := len(f.Steps)
	for i, s := range f.Steps {
		label := fmt.Sprintf("%d/%d › %s", i+1, total, stepName(s, data))
		if s.When != "" {
			w, err := tmpl.Render(s.When, data)
			if err != nil {
				if r.DryRun {
					r.logf(depth, "❓ %s（when 依赖运行时结果，dry-run 无法判断）", label)
					continue
				}
				return Outcome{}, fmt.Errorf("%s: when: %w", label, err)
			}
			if !tmpl.Truthy(w) {
				r.logf(depth, "⏩ %s（when 为假）", label)
				continue
			}
		}
		start := time.Now()
		r.logf(depth, "⏳ %s ...", label)
		reg, err := r.step(ctx, s, data, stack, name, depth)
		dur := time.Since(start).Round(100 * time.Millisecond)
		if err != nil {
			if s.IgnoreError && !errors.Is(err, ErrUsage) {
				r.logf(depth, "🟡 %s  %s（失败已忽略：%v）", label, dur, err)
			} else {
				r.logf(depth, "❌ %s  %s", label, dur)
				return Outcome{}, loggedError{fmt.Errorf("flow %s %s: %w", name, label, err)}
			}
		} else {
			r.logf(depth, "✅ %s  %s", label, dur)
		}
		if s.Register != "" && reg != nil {
			data.Reg[s.Register] = *reg
		}
	}

	if f.Check != nil && !r.DryRun {
		okNow, why, err := r.check(ctx, f, data)
		if err != nil {
			return Outcome{}, err
		}
		if !okNow {
			return Outcome{}, fmt.Errorf("flow %s 执行完毕，但 check 仍未满足（%s）", name, why)
		}
		r.logf(depth, "✅ check 通过（%s）", why)
		return Outcome{Reason: why}, nil
	}
	return Outcome{}, nil
}

// step 执行一步（含重试），返回登记结果。
func (r *Runner) step(ctx context.Context, s config.Step, data tmpl.Data, stack []string, self string, depth int) (*tmpl.Reg, error) {
	attempts := 1
	var delay time.Duration
	if s.Retry != nil {
		attempts += s.Retry.Times
		delay = s.Retry.Delay.D()
	}
	var lastErr error
	for a := 1; a <= attempts; a++ {
		if a > 1 {
			r.logf(depth+1, "🔁 第 %d/%d 次尝试（%v 后）：上次失败：%v", a, attempts, delay, lastErr)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}
		reg, err := r.once(ctx, s, data, stack, self, depth)
		if err == nil {
			return reg, nil
		}
		lastErr = err
		// 用法错误、锁号保护、fail 规则命中、已经发送过秘密都不重试：
		// 认证失败时重试只会多消耗 OTP，增加锁号风险。
		var ns noRetry
		if errors.Is(err, ErrUsage) || errors.Is(err, term.ErrRepeated) || errors.Is(err, term.ErrFail) ||
			errors.As(err, &ns) || ctx.Err() != nil {
			if errors.As(err, &ns) && a < attempts {
				r.logf(depth+1, "⏩ 已发送过秘密，不再重试（防止锁号）")
			}
			return reg, err
		}
	}
	return nil, lastErr
}

func (r *Runner) once(ctx context.Context, s config.Step, data tmpl.Data, stack []string, self string, depth int) (*tmpl.Reg, error) {
	switch s.Kind() {
	case "run":
		argv, err := r.argv(s.Run, data)
		if err != nil {
			return nil, err
		}
		if r.DryRun {
			r.logf(depth+1, "dry-run: %s", strings.Join(argv, " "))
			return nil, nil
		}
		return r.runCmd(ctx, argv, s.Timeout.D())
	case "interact":
		return r.interact(ctx, s, data, depth)
	case "ensure":
		params := map[string]string{}
		for k, v := range s.Ensure.Params {
			rv, err := tmpl.Render(v, data)
			if err != nil {
				return nil, fmt.Errorf("ensure.params.%s: %w", k, err)
			}
			params[k] = rv
		}
		target := r.Cfg.Flows[s.Ensure.Flow]
		if target == nil || target.Check == nil {
			return nil, fmt.Errorf("%w: ensure 的目标 flow %q 不存在或没有 check", ErrUsage, s.Ensure.Flow)
		}
		// 同一 ensure 目标串行执行：后来者等前一个完成后再 check，通常直接跳过。
		unlock := r.locks().lock(s.Ensure.Flow + "\x00" + formatParams(params))
		defer unlock()
		_, err := r.run(ctx, s.Ensure.Flow, params, append(append([]string{}, stack...), self), false)
		return nil, err
	default:
		return nil, fmt.Errorf("%w: step 类型无效", ErrUsage)
	}
}

func (r *Runner) argv(c config.Command, data tmpl.Data) ([]string, error) {
	if c.Shell != "" {
		cmd, err := tmpl.Render(c.Shell, data)
		if err != nil {
			return nil, err
		}
		return []string{"/bin/sh", "-c", cmd}, nil
	}
	return tmpl.RenderAll(c.Argv, data)
}

// runCmd 执行非交互命令，输出同时转发和捕获。
func (r *Runner) runCmd(ctx context.Context, argv []string, timeout time.Duration) (*tmpl.Reg, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := groupCommand(ctx, argv)
	var buf limitedBuffer
	cmd.Stdout = io.MultiWriter(r.Stdout, &buf)
	cmd.Stderr = io.MultiWriter(r.Stderr, &buf)
	err := cmd.Run()
	reg := &tmpl.Reg{Out: strings.TrimRight(buf.String(), "\r\n")}
	if cmd.ProcessState != nil {
		reg.Rc = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		return reg, fmt.Errorf("%w（%s）", term.ErrTimeout, timeout)
	}
	if err != nil {
		return reg, fmt.Errorf("命令失败（rc=%d）: %w", reg.Rc, err)
	}
	return reg, nil
}

func (r *Runner) interact(ctx context.Context, s config.Step, data tmpl.Data, depth int) (*tmpl.Reg, error) {
	in := s.Interact
	argv, err := r.argv(in.Run, data)
	if err != nil {
		return nil, err
	}
	if r.DryRun {
		r.logf(depth+1, "dry-run: [pty] %s", strings.Join(argv, " "))
		for _, a := range in.Answers {
			what := "secret " + a.Send
			if a.Text != "" {
				what = fmt.Sprintf("文本 %q", a.Text)
			}
			r.logf(depth+1, "  遇到 /%s/ → 发送 %s（最多 %d 次）", a.Expect, what, a.MaxTimes())
		}
		return nil, nil
	}
	answers := make([]term.Answer, 0, len(in.Answers))
	for _, a := range in.Answers {
		re, err := regexp.Compile(a.Expect)
		if err != nil {
			return nil, fmt.Errorf("%w: expect 正则无效: %w", ErrUsage, err)
		}
		ta := term.Answer{Re: re, Max: a.MaxTimes()}
		if a.Send != "" {
			name := a.Send
			ta.Label, ta.Secret = "secret "+name, true
			ta.Value = func(ctx context.Context) ([]byte, error) { return r.Secrets.Resolve(ctx, name) }
		} else {
			text := a.Text
			ta.Label = fmt.Sprintf("文本 %q", text)
			ta.Value = func(context.Context) ([]byte, error) { return []byte(text), nil }
		}
		answers = append(answers, ta)
	}
	compile := func(list []string) ([]*regexp.Regexp, error) {
		out := make([]*regexp.Regexp, 0, len(list))
		for _, s := range list {
			re, err := regexp.Compile(s)
			if err != nil {
				return nil, fmt.Errorf("%w: 正则无效 %q: %w", ErrUsage, s, err)
			}
			out = append(out, re)
		}
		return out, nil
	}
	success, err := compile(in.Success)
	if err != nil {
		return nil, err
	}
	fail, err := compile(in.Fail)
	if err != nil {
		return nil, err
	}
	var out io.Writer
	if in.EchoEnabled() {
		out = r.Stdout
	}
	res, err := term.Run(ctx, term.Options{
		Argv:    argv,
		Answers: answers,
		Success: success,
		Fail:    fail,
		Timeout: s.Timeout.D(),
		Out:     out,
		Log:     func(format string, a ...any) { r.logf(depth+1, "↳ "+format, a...) },
	})
	reg := &tmpl.Reg{Out: strings.TrimRight(res.Tail, "\r\n"), Rc: res.ExitCode}
	if err != nil {
		if tail := lastLines(res.Tail, 8); tail != "" && !in.EchoEnabled() {
			r.logf(depth+1, "最后的输出（已屏蔽秘密）:\n%s", tail)
		}
		for i, n := range res.Answered {
			if n > 0 && answers[i].Secret {
				return reg, noRetry{err}
			}
		}
		return reg, err
	}
	return reg, nil
}

// check 运行 flow 的 check：退出码为 0、命中 ok（若配置）、不命中 not_ok（若配置）才算满足。
func (r *Runner) check(ctx context.Context, f *config.Flow, data tmpl.Data) (bool, string, error) {
	ok, why, _, err := r.checkRaw(ctx, f, data)
	return ok, why, err
}

// checkRaw 同 check，另外返回 check 的输出，供解析到期时间。
func (r *Runner) checkRaw(ctx context.Context, f *config.Flow, data tmpl.Data) (bool, string, []byte, error) {
	c := f.Check
	argv, err := r.argv(c.Run, data)
	if err != nil {
		return false, "", nil, fmt.Errorf("check: %w", err)
	}
	timeout := c.Timeout.D()
	if timeout <= 0 {
		timeout = defaultCheckTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := groupCommand(cctx, argv)
	var buf limitedBuffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	runErr := cmd.Run()
	out := buf.Bytes()
	if cctx.Err() == context.DeadlineExceeded {
		return false, fmt.Sprintf("check 超时 %s", timeout), out, nil
	}
	if runErr != nil {
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) {
			return false, "", nil, fmt.Errorf("check 无法执行: %w", runErr)
		}
		return false, fmt.Sprintf("check 退出码 %d", ee.ExitCode()), out, nil
	}
	if c.NotOK != "" {
		re, err := regexp.Compile(c.NotOK)
		if err != nil {
			return false, "", nil, fmt.Errorf("%w: check.not_ok 正则无效: %w", ErrUsage, err)
		}
		if m := re.Find(out); m != nil {
			return false, fmt.Sprintf("命中 not_ok：%s", firstLine(m)), out, nil
		}
	}
	if c.OK != "" {
		re, err := regexp.Compile(c.OK)
		if err != nil {
			return false, "", nil, fmt.Errorf("%w: check.ok 正则无效: %w", ErrUsage, err)
		}
		m := re.Find(out)
		if m == nil {
			return false, "未命中 ok", out, nil
		}
		return true, firstLine(m), out, nil
	}
	return true, "check 退出码 0", out, nil
}

// resolveParams 合并默认值并校验：未声明、缺少必填、不在 allow 列表都报错。
func resolveParams(cfg *config.Config, f *config.Flow, given map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range given {
		p, ok := f.Params[k]
		if !ok {
			return nil, fmt.Errorf("%w: flow %s 没有参数 %q", ErrUsage, f.Name, k)
		}
		if allowed := cfg.Allowed(p); p.Restricted() && !slices.Contains(allowed, v) {
			return nil, fmt.Errorf("%w: flow %s 参数 %s=%q 不在允许列表 %v 中", ErrUsage, f.Name, k, v, allowed)
		}
		out[k] = v
	}
	for k, p := range f.Params {
		if _, ok := out[k]; ok {
			continue
		}
		switch {
		case p.Default != "":
			out[k] = p.Default
		case p.Required:
			return nil, fmt.Errorf("%w: flow %s 缺少必填参数 %s（-p %s=...）", ErrUsage, f.Name, k, k)
		case len(cfg.Allowed(p)) == 1:
			out[k] = cfg.Allowed(p)[0]
		default:
			out[k] = ""
		}
	}
	return out, nil
}

func stepName(s config.Step, data tmpl.Data) string {
	if s.Name != "" {
		return s.Name
	}
	switch s.Kind() {
	case "run":
		return "run " + cmdSummary(s.Run, data)
	case "interact":
		return "interact " + cmdSummary(s.Interact.Run, data)
	case "ensure":
		return "ensure " + s.Ensure.Flow
	}
	return "step"
}

// cmdSummary 取渲染后命令的前两个词作为默认 step 名；渲染失败时用原文。
func cmdSummary(c config.Command, data tmpl.Data) string {
	words := c.Argv
	if c.Shell != "" {
		words = strings.Fields(c.Shell)
	}
	if len(words) > 2 {
		words = words[:2]
	}
	out := make([]string, len(words))
	for i, w := range words {
		if rw, err := tmpl.Render(w, data); err == nil {
			w = rw
		}
		out[i] = w
	}
	return truncate(strings.Join(out, " "), 40)
}

func formatParams(p map[string]string) string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+p[k])
	}
	return strings.Join(parts, " ")
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return truncate(s, 80)
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// loggedError 标记已经在进度日志里输出过 ❌ 行的错误，批量模式不再重复打印。
type loggedError struct{ err error }

func (e loggedError) Error() string { return e.err.Error() }
func (e loggedError) Unwrap() error { return e.err }

// noRetry 标记不应重试的错误（例如已经发送过秘密的交互会话失败）。
type noRetry struct{ err error }

func (n noRetry) Error() string { return n.err.Error() }
func (n noRetry) Unwrap() error { return n.err }

// groupCommand 让子进程自成进程组：ctx 取消或超时时杀掉整个组（包括 sh 派生的孙进程），
// 并且最多再等 waitDelay 就让 Wait 返回，不被仍持有输出管道的进程拖住。
func groupCommand(ctx context.Context, argv []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = waitDelay
	return cmd
}

// limitedBuffer 最多保留 maxCapture 字节，防止巨量输出撑爆内存。
// stdout 和 stderr 由 exec 的两个 goroutine 同时写入，所以要加锁。
type limitedBuffer struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxCapture - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}

// keyedMutex 按 key 互斥。
type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*sync.Mutex
}

func newKeyedMutex() *keyedMutex { return &keyedMutex{m: map[string]*sync.Mutex{}} }

func (k *keyedMutex) lock(key string) (unlock func()) {
	k.mu.Lock()
	l, ok := k.m[key]
	if !ok {
		l = &sync.Mutex{}
		k.m[key] = l
	}
	k.mu.Unlock()
	l.Lock()
	return l.Unlock
}
