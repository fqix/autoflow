// Package flow runs configured flows: parameter validation, guards, idempotent checks and ordered steps.
package flow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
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
	"github.com/fqix/autoflow/internal/when"
)

// Runner runs flows.
type Runner struct {
	Cfg     *config.Config
	Secrets *secret.Resolver
	Exec    guard.Runner     // command runner used by guards
	Stdout  io.Writer        // command output
	Stderr  io.Writer        // progress and logs
	DryRun  bool             // plan only: runs guards and checks (read-only), never fetches secrets or runs steps
	Force   bool             // run the top-level flow even when its check passes
	Now     func() time.Time // clock for expires_in; nil means time.Now
	Stdin   *os.File         // terminal handed to the user on handoff; nil disables handoff

	// Proxy steps (autoflow proxy): the stream ssh gives a ProxyCommand. ProxyOut nil means
	// proxy steps are refused. OnProxyConnect is called once the stream is up.
	ProxyIn        *os.File
	ProxyOut       io.Writer
	OnProxyConnect func()

	// StateDir holds browser sessions (<StateDir>/browser/<name>.json); default DefaultStateDir.
	StateDir string

	// ensureMu runs each ensure target (flow + params) at most once at a time. In parallel batches,
	// when many targets ensure the same login flow, only the first runs it; the rest wait and then skip on its check.
	ensureMu *keyedMutex
}

// Outcome is the result of one flow run.
type Outcome struct {
	Skipped bool   // the check already passed; no step ran
	Reason  string // what the check decided on
}

// ErrUsage marks invalid parameters or configuration.
var ErrUsage = errors.New("usage error")

const (
	defaultCheckTimeout = 30 * time.Second
	maxCapture          = 1 << 20
	waitDelay           = 2 * time.Second
)

// Run runs the flow called name.
func (r *Runner) Run(ctx context.Context, name string, params map[string]string) error {
	_, err := r.RunOutcome(ctx, name, params)
	return err
}

// RunOutcome runs a flow and reports whether it was skipped because its check passed. Safe to call concurrently on one Runner.
func (r *Runner) RunOutcome(ctx context.Context, name string, params map[string]string) (Outcome, error) {
	r.locks()
	return r.run(ctx, name, params, nil, r.Force)
}

var ensureInit sync.Mutex

// locks returns the ensure lock table, creating it if needed; safe for concurrent use.
func (r *Runner) locks() *keyedMutex {
	ensureInit.Lock()
	defer ensureInit.Unlock()
	if r.ensureMu == nil {
		r.ensureMu = newKeyedMutex()
	}
	return r.ensureMu
}

// fork copies the Runner with different outputs, sharing config, secret resolver and ensure locks.
// Callers must initialize ensureMu before forking concurrently (see Batch), or copies get different locks.
func (r *Runner) fork(stdout, stderr io.Writer) *Runner {
	c := *r
	c.Stdout, c.Stderr = stdout, stderr
	return &c
}

// State is the session state observed by a check.
type State struct {
	OK         bool      `json:"ok"`
	Reason     string    `json:"reason"`
	Expires    time.Time `json:"expires,omitzero"`
	HasExpires bool      `json:"has_expires"`
	// ExpiryErr explains why a configured expiry could not be parsed (the check itself may still be OK).
	ExpiryErr string `json:"expiry_error,omitempty"`
}

// Inspect runs the flow's check and parses the expiry using check.expires / expires_in.
func (r *Runner) Inspect(ctx context.Context, name string, params map[string]string) (State, error) {
	f, ok := r.Cfg.Flows[name]
	if !ok {
		return State{}, fmt.Errorf("%w: flow %q does not exist", ErrUsage, name)
	}
	if f.Check == nil {
		return State{}, fmt.Errorf("%w: flow %q has no check", ErrUsage, name)
	}
	p, err := resolveParams(r.Cfg, f, params)
	if err != nil {
		return State{}, err
	}
	ok, why, out, err := r.checkRaw(ctx, f, r.data(ctx, p, nil))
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

// Check runs only the flow's check and reports whether it passes.
func (r *Runner) Check(ctx context.Context, name string, params map[string]string) (bool, string, error) {
	f, ok := r.Cfg.Flows[name]
	if !ok {
		return false, "", fmt.Errorf("%w: flow %q does not exist", ErrUsage, name)
	}
	if f.Check == nil {
		return false, "", fmt.Errorf("%w: flow %q has no check", ErrUsage, name)
	}
	p, err := resolveParams(r.Cfg, f, params)
	if err != nil {
		return false, "", err
	}
	return r.check(ctx, f, r.data(ctx, p, nil))
}

func (r *Runner) data(ctx context.Context, params map[string]string, reg map[string]tmpl.Reg) tmpl.Data {
	return tmpl.Data{Vars: r.Cfg.Vars, Params: params, Reg: reg, Pass: func(name string) (map[string]string, error) {
		return r.passFields(ctx, name)
	}}
}

// passFields is what {{.pass.<name>...}} reads. An entry that does not exist is a mistake
// in the config, like a missing var.
func (r *Runner) passFields(ctx context.Context, name string) (map[string]string, error) {
	if r.Secrets == nil {
		return nil, fmt.Errorf("%w: password entry %q cannot be read here", ErrUsage, name)
	}
	f, err := r.Secrets.PassFields(ctx, name)
	if errors.Is(err, secret.ErrPassNotFound) {
		return nil, fmt.Errorf("%w: template reads .pass.%s, but no such password entry is stored (see autoflow pass list)", ErrUsage, name)
	}
	if err != nil {
		return nil, fmt.Errorf("password entry %q: %w", name, err)
	}
	return f, nil
}

func (r *Runner) logf(depth int, format string, a ...any) {
	fmt.Fprintf(r.Stderr, strings.Repeat("  ", depth)+format+"\n", a...)
}

func (r *Runner) run(ctx context.Context, name string, given map[string]string, stack []string, force bool) (Outcome, error) {
	depth := len(stack)
	if slices.Contains(stack, name) {
		return Outcome{}, fmt.Errorf("%w: ensure cycle: %s -> %s", ErrUsage, strings.Join(stack, " -> "), name)
	}
	f, ok := r.Cfg.Flows[name]
	if !ok {
		return Outcome{}, fmt.Errorf("%w: flow %q does not exist (see autoflow list)", ErrUsage, name)
	}
	params, err := resolveParams(r.Cfg, f, given)
	if err != nil {
		return Outcome{}, err
	}
	data := r.data(ctx, params, map[string]tmpl.Reg{})
	data.Secret = map[string][]byte{}
	data.Steps = initSteps(f.Steps)
	defer func() {
		for _, v := range data.Secret {
			secret.Wipe(v)
		}
	}()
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
		r.logf(depth, "🔒 guard ssh_direct %s -> %s is a direct connection", target, addr)
	}

	if f.Check != nil && !force {
		okNow, why, err := r.check(ctx, f, data)
		if err != nil {
			return Outcome{}, err
		}
		if okNow {
			r.logf(depth, "✅ already satisfied, skipping (%s)", why)
			return Outcome{Skipped: true, Reason: why}, nil
		}
		r.logf(depth, "⏳ not satisfied (%s), running", why)
	}

	// The logins the templates read are looked up before the first step, so that a missing
	// entry or field stops the flow here and not between two steps of a login. Not earlier:
	// a flow whose check passes is skipped without needing the secret store, as it is for
	// its secrets.
	for _, ref := range f.PassRefs() {
		fields, err := r.passFields(ctx, ref.Name)
		if err != nil {
			return Outcome{}, fmt.Errorf("flow %s: %w", name, err)
		}
		if _, ok := fields[ref.Field]; ref.Field != "" && !ok {
			return Outcome{}, fmt.Errorf("%w: flow %s: template reads .pass.%s.%s, but the entry has no %s (set it with autoflow pass edit %s --%s <value>)",
				ErrUsage, name, ref.Name, ref.Field, ref.Field, ref.Name, ref.Field)
		}
	}

	if r.DryRun && len(f.OnFail) > 0 {
		names := make([]string, len(f.OnFail))
		for i, s := range f.OnFail {
			names[i] = stepName(s, data)
		}
		r.logf(depth, "📝 on failure, on_fail runs: %s", strings.Join(names, "; "))
	}
	if f.IsDAG() {
		if label, err := r.runDAG(ctx, f, data, stack, name, depth); err != nil {
			return r.failed(ctx, f, data, label, err, stack, depth)
		}
	} else {
		total := len(f.Steps)
		for i, s := range f.Steps {
			label := fmt.Sprintf("%d/%d › %s", i+1, total, stepName(s, data))
			res := r.runStep(ctx, s, data, stack, name, label, depth)
			recordStep(data, s, res)
			if res.err != nil {
				return r.failed(ctx, f, data, label, res.err, stack, depth)
			}
		}
	}

	if f.Check != nil && !r.DryRun {
		okNow, why, err := r.check(ctx, f, data)
		if err != nil {
			return Outcome{}, err
		}
		if !okNow {
			return r.failed(ctx, f, data, "check", fmt.Errorf("flow %s finished, but its check is still not satisfied (%s)", name, why), stack, depth)
		}
		r.logf(depth, "✅ check passed (%s)", why)
		return Outcome{Reason: why}, nil
	}
	return Outcome{}, nil
}

// onFailTimeout bounds the whole on_fail run; cleanup still runs after the original ctx is cancelled (Ctrl-C).
const onFailTimeout = 2 * time.Minute

// failed runs on_fail after a flow failure and returns the original error unchanged. Failures inside on_fail are only logged.
func (r *Runner) failed(ctx context.Context, f *config.Flow, data tmpl.Data, label string, cause error, stack []string, depth int) (Outcome, error) {
	if len(f.OnFail) == 0 || r.DryRun {
		return Outcome{}, cause
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), onFailTimeout)
	defer cancel()
	data.Fail = map[string]string{"step": label, "error": firstLineErr(cause)}
	r.logf(depth, "↩ running on_fail (%d steps)", len(f.OnFail))
	total := len(f.OnFail)
	for i, s := range f.OnFail {
		l := fmt.Sprintf("on_fail %d/%d › %s", i+1, total, stepName(s, data))
		if s.When != "" {
			run, err := when.Eval(s.When, data)
			if err != nil {
				r.logf(depth, "🟡 %s (evaluating when failed, skipping: %v)", l, err)
				continue
			}
			if !run {
				r.logf(depth, "⏩ %s (when is false)", l)
				continue
			}
		}
		start := time.Now()
		r.logf(depth, "⏳ %s ...", l)
		reg, err := r.step(cctx, s, data, stack, f.Name, depth)
		dur := time.Since(start).Round(100 * time.Millisecond)
		if err != nil {
			r.logf(depth, "🟡 %s  %s (cleanup failed, continuing: %v)", l, dur, err)
		} else {
			r.logf(depth, "✅ %s  %s", l, dur)
		}
		if s.Register != "" && reg != nil {
			data.Reg[s.Register] = *reg
		}
	}
	return Outcome{}, cause
}

// stepResult is how one step of a flow ended.
type stepResult struct {
	reg *tmpl.Reg
	// outcome is GitHub-style (success / failure / cancelled / skipped); empty when the step
	// never got to run.
	outcome string
	err     error // stops the flow; nil also for skipped steps and ignored failures
}

// runStep evaluates the when condition of a step, runs the step and logs how it went. Both
// executors (the ordered loop in run, and runDAG) go through it, so a step means the same in
// each; the caller files the result with recordStep.
func (r *Runner) runStep(ctx context.Context, s config.Step, data tmpl.Data, stack []string, name, label string, depth int) stepResult {
	if s.When != "" {
		var run bool
		var err error
		unknown := r.DryRun && dryRunUnknown(s.When)
		if !unknown {
			run, err = when.Eval(s.When, data)
		}
		switch {
		case unknown || (err != nil && r.DryRun):
			r.logf(depth, "❓ %s (when depends on runtime results; dry-run cannot tell)", label)
			return stepResult{reg: dryRunReg(s), outcome: "success"}
		case err != nil:
			return stepResult{err: fmt.Errorf("flow %s %s: when: %w", name, label, err)}
		case !run:
			r.logf(depth, "⏩ %s (when is false)", label)
			return stepResult{outcome: "skipped"}
		}
	}
	start := time.Now()
	r.logf(depth, "⏳ %s ...", label)
	reg, err := r.step(ctx, s, data, stack, name, depth)
	dur := time.Since(start).Round(100 * time.Millisecond)
	if err == nil {
		r.logf(depth, "✅ %s  %s", label, dur)
		if r.DryRun {
			reg = dryRunReg(s)
		}
		return stepResult{reg: reg, outcome: "success"}
	}
	res := stepResult{reg: reg, outcome: "failure", err: loggedError{fmt.Errorf("flow %s %s: %w", name, label, err)}}
	switch {
	case ctx.Err() != nil: // Ctrl-C, or another step of the graph failed
		r.logf(depth, "🛑 %s  %s (cancelled)", label, dur)
		res.outcome = "cancelled"
	case s.IgnoreError && !errors.Is(err, ErrUsage):
		r.logf(depth, "🟡 %s  %s (failure ignored: %v)", label, dur, err)
		res.err = nil
	default:
		r.logf(depth, "❌ %s  %s", label, dur)
	}
	return res
}

// step runs one step, with retries, and returns what it registers.
func (r *Runner) step(ctx context.Context, s config.Step, data tmpl.Data, stack []string, self string, depth int) (*tmpl.Reg, error) {
	attempts := 1
	var delay time.Duration
	if s.Retry != nil {
		attempts += s.Retry.Times
		delay = s.Retry.Delay.D()
	}
	var lastErr error
	var lastReg *tmpl.Reg
	for a := 1; a <= attempts; a++ {
		if a > 1 {
			r.logf(depth+1, "🔁 attempt %d/%d (after %v); last failure: %v", a, attempts, delay, lastErr)
			select {
			case <-ctx.Done():
				return lastReg, ctx.Err()
			case <-time.After(delay):
			}
		}
		reg, err := r.once(ctx, s, data, stack, self, depth)
		if err == nil {
			return reg, nil
		}
		if lastReg != nil {
			for _, v := range lastReg.SecretOutputs { // superseded attempt
				wipe(v)
			}
		}
		lastErr, lastReg = err, reg
		// Never retry usage errors, lockout protection, fail-pattern hits, or runs that already sent a secret:
		// retrying a failed authentication only burns OTPs and risks locking the account.
		var ns noRetry
		if errors.Is(err, ErrUsage) || errors.Is(err, term.ErrRepeated) || errors.Is(err, term.ErrFail) ||
			errors.As(err, &ns) || ctx.Err() != nil {
			if errors.As(err, &ns) && a < attempts {
				r.logf(depth+1, "⏩ a secret was already sent; not retrying (avoids account lockout)")
			}
			return reg, err
		}
	}
	// Return the last attempt's result too: with ignore_error, register still records its rc
	// and output for later when: conditions.
	return lastReg, lastErr
}

func (r *Runner) once(ctx context.Context, s config.Step, data tmpl.Data, stack []string, self string, depth int) (*tmpl.Reg, error) {
	switch s.Kind() {
	case "run":
		argv, err := r.argv(s.Run, data)
		if err != nil {
			return nil, err
		}
		env, dir, err := r.procEnv(s, data)
		if err != nil {
			return nil, err
		}
		if r.DryRun {
			r.logf(depth+1, "dry-run: %s", strings.Join(argv, " "))
			r.logProcEnv(depth+1, s, env, dir)
			return nil, nil
		}
		var op *outputPipe
		if hasOutputs(s) {
			if op, err = newOutputPipe(); err != nil {
				return nil, err
			}
		}
		var reg *tmpl.Reg
		if s.Sensitive {
			reg, err = r.runSensitive(ctx, argv, env, dir, s, data, depth, op)
		} else {
			reg, err = r.runCmd(ctx, argv, env, dir, s.Timeout.D(), op)
		}
		if op != nil {
			return r.applyOutputs(s, op, reg, err, depth)
		}
		return reg, err
	case "interact":
		var op *outputPipe
		if hasOutputs(s) && !r.DryRun {
			var err error
			if op, err = newOutputPipe(); err != nil {
				return nil, err
			}
		}
		reg, err := r.interact(ctx, s, data, depth, op)
		if op != nil {
			return r.applyOutputs(s, op, reg, err, depth)
		}
		return reg, err
	case "browser":
		return r.browserStep(ctx, s, data, depth)
	case "ensure":
		params := map[string]string{}
		for _, k := range slices.Sorted(maps.Keys(s.Ensure.Params)) {
			v := s.Ensure.Params[k]
			rv, err := tmpl.Render(v, data)
			if err != nil {
				return nil, fmt.Errorf("ensure.params.%s: %w", k, err)
			}
			params[k] = rv
		}
		target := r.Cfg.Flows[s.Ensure.Flow]
		if target == nil || target.Check == nil {
			return nil, fmt.Errorf("%w: ensure target flow %q does not exist or has no check", ErrUsage, s.Ensure.Flow)
		}
		// The same ensure target runs serially: later callers wait, re-check, and usually skip.
		unlock := r.locks().lock(s.Ensure.Flow + "\x00" + formatParams(params))
		defer unlock()
		_, err := r.run(ctx, s.Ensure.Flow, params, append(append([]string{}, stack...), self), false)
		return nil, err
	default:
		return nil, fmt.Errorf("%w: invalid step type", ErrUsage)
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

// procEnv renders a step's env and cwd. env is nil when the step sets none, which means
// "inherit autoflow's environment"; otherwise it is that environment plus the step's
// variables (a later entry wins, so the step overrides inherited values).
func (r *Runner) procEnv(s config.Step, data tmpl.Data) (env []string, dir string, err error) {
	if len(s.Env) > 0 {
		keys := make([]string, 0, len(s.Env))
		for k := range s.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		env = os.Environ()
		for _, k := range keys {
			v, err := tmpl.Render(s.Env[k], data)
			if err != nil {
				return nil, "", fmt.Errorf("env.%s: %w", k, err)
			}
			if strings.ContainsRune(v, 0) {
				return nil, "", fmt.Errorf("env.%s: the value contains a NUL byte", k)
			}
			env = append(env, k+"="+v)
		}
	}
	if s.Cwd != "" {
		if dir, err = tmpl.Render(s.Cwd, data); err != nil {
			return nil, "", fmt.Errorf("cwd: %w", err)
		}
		if dir == "~" || strings.HasPrefix(dir, "~/") {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, "", fmt.Errorf("cwd %s: %w", dir, err)
			}
			dir = home + dir[1:]
		}
		if dir == "" {
			return nil, "", errors.New("cwd: rendered to an empty path")
		}
		// exec reports a missing working directory as "fork/exec <program>: no such file or
		// directory", which blames the program; check it here to name the directory instead.
		// Not in dry-run: an earlier step may be the one that creates it.
		if !r.DryRun {
			if info, err := os.Stat(dir); err != nil {
				return nil, "", fmt.Errorf("cwd: %w", err)
			} else if !info.IsDir() {
				return nil, "", fmt.Errorf("cwd: %s is not a directory", dir)
			}
		}
	}
	return env, dir, nil
}

// envFuncRe finds a call of the env template function.
var envFuncRe = regexp.MustCompile(`(^|[^.\w])env\s`)

// logProcEnv shows a step's env and cwd in the dry-run plan (only what the step itself sets).
// A value read from autoflow's own environment is not printed: passing a credential on under
// another name is a natural use of env, and the plan may end up in a shared log.
func (r *Runner) logProcEnv(depth int, s config.Step, env []string, dir string) {
	if n := len(s.Env); n > 0 {
		shown := append([]string(nil), env[len(env)-n:]...) // procEnv appends them sorted by name
		for i, kv := range shown {
			name, _, _ := strings.Cut(kv, "=")
			if t := s.Env[name]; strings.Contains(t, "{{") && envFuncRe.MatchString(t) {
				shown[i] = name + "=‹from environment›"
			}
		}
		r.logf(depth, "  env: %s", strings.Join(shown, " "))
	}
	if dir != "" {
		r.logf(depth, "  cwd: %s", dir)
	}
}

// runSensitive runs a command whose output must stay secret: nothing is forwarded or
// logged, and the trimmed stdout is kept only in data.Secret for send_reg.
func (r *Runner) runSensitive(ctx context.Context, argv, env []string, dir string, s config.Step, data tmpl.Data, depth int, op *outputPipe) (*tmpl.Reg, error) {
	if t := s.Timeout.D(); t > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t)
		defer cancel()
	}
	cmd := GroupCommand(ctx, argv)
	cmd.Env, cmd.Dir = env, dir
	var out, errOut limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := startWait(cmd, op)
	reg := &tmpl.Reg{Sensitive: true}
	if cmd.ProcessState != nil {
		reg.Rc = cmd.ProcessState.ExitCode()
	}
	raw := out.Bytes()
	defer secret.Wipe(raw)
	r.logf(depth+1, "(sensitive: output hidden)")
	if ctx.Err() == context.DeadlineExceeded {
		return reg, fmt.Errorf("%w (%s)", term.ErrTimeout, s.Timeout.D())
	}
	if err != nil {
		// Show the first stderr line for diagnosis, with any stdout value masked.
		hint := errOut.Bytes()
		if v := bytes.TrimSpace(raw); len(v) > 0 {
			hint = bytes.ReplaceAll(hint, v, []byte(term.Mask))
		}
		if line := firstLine(hint); line != "" {
			return reg, fmt.Errorf("command failed (rc=%d): %w; stderr: %s", reg.Rc, err, line)
		}
		return reg, fmt.Errorf("command failed (rc=%d): %w", reg.Rc, err)
	}
	v := bytes.TrimRight(raw, "\r\n")
	if len(v) == 0 {
		return reg, fmt.Errorf("sensitive command produced no output")
	}
	if old, ok := data.Secret[s.Register]; ok {
		secret.Wipe(old)
	}
	data.Secret[s.Register] = append([]byte(nil), v...)
	return reg, nil
}

// runCmd runs a non-interactive command, forwarding and capturing its output.
func (r *Runner) runCmd(ctx context.Context, argv, env []string, dir string, timeout time.Duration, op *outputPipe) (*tmpl.Reg, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := GroupCommand(ctx, argv)
	cmd.Env, cmd.Dir = env, dir
	var buf limitedBuffer
	cmd.Stdout = io.MultiWriter(r.Stdout, &buf)
	cmd.Stderr = io.MultiWriter(r.Stderr, &buf)
	err := startWait(cmd, op)
	reg := &tmpl.Reg{Out: strings.TrimRight(buf.String(), "\r\n")}
	if cmd.ProcessState != nil {
		reg.Rc = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		return reg, fmt.Errorf("%w (%s)", term.ErrTimeout, timeout)
	}
	if err != nil {
		return reg, fmt.Errorf("command failed (rc=%d): %w", reg.Rc, err)
	}
	return reg, nil
}

func (r *Runner) interact(ctx context.Context, s config.Step, data tmpl.Data, depth int, op *outputPipe) (*tmpl.Reg, error) {
	in := s.Interact
	argv, err := r.argv(in.Run, data)
	if err != nil {
		return nil, err
	}
	env, dir, err := r.procEnv(s, data)
	if err != nil {
		return nil, err
	}
	if r.DryRun {
		r.logf(depth+1, "dry-run: [pty] %s", strings.Join(argv, " "))
		r.logProcEnv(depth+1, s, env, dir)
		if in.Handoff {
			r.logf(depth+1, "  hand the terminal back after login (handoff)")
		}
		if in.Proxy {
			r.logf(depth+1, "  pass stdin / stdout through as the ssh ProxyCommand stream (proxy)")
		}
		for _, a := range in.Answers {
			what := "secret " + a.Send
			switch {
			case a.Text != "":
				what = fmt.Sprintf("text %q", a.Text)
			case a.SendReg != "":
				what = "register " + a.SendReg
			}
			r.logf(depth+1, "  on /%s/ -> send %s (at most %d times)", a.Expect, what, a.MaxTimes())
		}
		return nil, nil
	}
	if in.Proxy && r.ProxyOut == nil {
		return nil, fmt.Errorf("%w: this step is an ssh ProxyCommand (proxy: true); use it from ~/.ssh/config as `ProxyCommand autoflow proxy <flow> ...`", ErrUsage)
	}
	answers := make([]term.Answer, 0, len(in.Answers))
	for _, a := range in.Answers {
		re, err := regexp.Compile(a.Expect)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid expect regexp: %w", ErrUsage, err)
		}
		ta := term.Answer{Re: re, Max: a.MaxTimes()}
		switch {
		case a.Send != "":
			name := a.Send
			ta.Label, ta.Secret = "secret "+name, true
			ta.Value = func(ctx context.Context) ([]byte, error) { return r.Secrets.Resolve(ctx, name) }
		case a.SendReg != "":
			name := a.SendReg
			ta.Label, ta.Secret = "register "+name, true
			ta.Value = func(context.Context) ([]byte, error) { return sendRegValue(data, name) }
		default:
			text := a.Text
			ta.Label = fmt.Sprintf("text %q", text)
			ta.Value = func(context.Context) ([]byte, error) { return []byte(text), nil }
		}
		answers = append(answers, ta)
	}
	compile := func(list []string) ([]*regexp.Regexp, error) {
		out := make([]*regexp.Regexp, 0, len(list))
		for _, s := range list {
			re, err := regexp.Compile(s)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid regexp %q: %w", ErrUsage, s, err)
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
		Handoff: in.Handoff,
		Stdin:   r.Stdin,
		// Proxy mode; ProxyOut stays a nil interface unless the step is a proxy step.
		ProxyIn:    proxyIn(in.Proxy, r.ProxyIn),
		ProxyOut:   proxyOut(in.Proxy, r.ProxyOut),
		OnConnect:  r.OnProxyConnect,
		Log:        func(format string, a ...any) { r.logf(depth+1, "↳ "+format, a...) },
		Env:        outputEnvFor(op, env),
		Dir:        dir,
		ExtraFiles: outputFiles(op),
	})
	reg := &tmpl.Reg{Out: strings.TrimRight(res.Tail, "\r\n"), Rc: res.ExitCode}
	if err != nil {
		if tail := lastLines(res.Tail, 8); tail != "" && !in.EchoEnabled() {
			r.logf(depth+1, "last output (secrets masked):\n%s", tail)
		}
		for i, n := range res.Answered {
			if n > 0 && answers[i].Secret {
				return reg, noRetry{err}
			}
		}
		if in.Proxy {
			return reg, noRetry{err} // the ssh stream may already be consumed
		}
		return reg, err
	}
	return reg, nil
}

// check runs the flow's check: it passes on exit 0, a match for ok (if set) and no match for not_ok (if set).
func (r *Runner) check(ctx context.Context, f *config.Flow, data tmpl.Data) (bool, string, error) {
	ok, why, _, err := r.checkRaw(ctx, f, data)
	return ok, why, err
}

// checkRaw is check plus the raw output, used to parse the expiry.
func (r *Runner) checkRaw(ctx context.Context, f *config.Flow, data tmpl.Data) (bool, string, []byte, error) {
	c := f.Check
	if c.Browser != nil {
		ok, why, err := r.browserCheck(ctx, c, data)
		return ok, why, nil, err
	}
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
	cmd := GroupCommand(cctx, argv)
	var buf limitedBuffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	runErr := cmd.Run()
	out := buf.Bytes()
	if cctx.Err() == context.DeadlineExceeded {
		return false, fmt.Sprintf("check timed out after %s", timeout), out, nil
	}
	if runErr != nil {
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) {
			return false, "", nil, fmt.Errorf("check cannot run: %w", runErr)
		}
		return false, fmt.Sprintf("check exit code %d", ee.ExitCode()), out, nil
	}
	if c.NotOK != "" {
		re, err := regexp.Compile(c.NotOK)
		if err != nil {
			return false, "", nil, fmt.Errorf("%w: invalid check.not_ok regexp: %w", ErrUsage, err)
		}
		if m := re.Find(out); m != nil {
			return false, fmt.Sprintf("matched not_ok: %s", firstLine(m)), out, nil
		}
	}
	if c.OK != "" {
		re, err := regexp.Compile(c.OK)
		if err != nil {
			return false, "", nil, fmt.Errorf("%w: invalid check.ok regexp: %w", ErrUsage, err)
		}
		m := re.Find(out)
		if m == nil {
			return false, "ok did not match", out, nil
		}
		return true, firstLine(m), out, nil
	}
	return true, "check exit code 0", out, nil
}

// resolveParams applies defaults and validates: undeclared, missing required and disallowed values are errors.
func resolveParams(cfg *config.Config, f *config.Flow, given map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for _, k := range slices.Sorted(maps.Keys(given)) {
		v := given[k]
		p, ok := f.Params[k]
		if !ok {
			return nil, fmt.Errorf("%w: flow %s has no parameter %q", ErrUsage, f.Name, k)
		}
		if allowed := cfg.Allowed(p); p.Restricted() && !slices.Contains(allowed, v) {
			return nil, fmt.Errorf("%w: flow %s: parameter %s=%q is not one of %v", ErrUsage, f.Name, k, v, allowed)
		}
		out[k] = v
	}
	for _, k := range slices.Sorted(maps.Keys(f.Params)) {
		p := f.Params[k]
		if _, ok := out[k]; ok {
			continue
		}
		switch {
		case p.Default != "":
			out[k] = p.Default
		case p.Required:
			return nil, fmt.Errorf("%w: flow %s: missing required parameter %s (-p %s=...)", ErrUsage, f.Name, k, k)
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
	case "browser":
		return "browser"
	}
	return "step"
}

// cmdSummary uses the first two words of the rendered command as the default step name, or the raw text if rendering fails.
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

// loggedError marks errors already shown as a ❌ or 🛑 progress line, so batch mode does not print them twice.
type loggedError struct{ err error }

func (e loggedError) Error() string { return e.err.Error() }
func (e loggedError) Unwrap() error { return e.err }

// noRetry marks errors that must not be retried (e.g. an interactive session that already sent a secret).
type noRetry struct{ err error }

func (n noRetry) Error() string { return n.err.Error() }
func (n noRetry) Unwrap() error { return n.err }

// GroupCommand puts the child in its own process group, killed as a whole (including grandchildren of sh) on cancel or timeout,
// and lets Wait return within waitDelay even if something still holds the output pipes.
func GroupCommand(ctx context.Context, argv []string) *exec.Cmd {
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

// limitedBuffer keeps at most maxCapture bytes so huge outputs cannot exhaust memory.
// exec writes stdout and stderr from two goroutines, hence the lock.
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

// keyedMutex provides one mutex per key.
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

func proxyIn(on bool, f *os.File) *os.File {
	if on {
		return f
	}
	return nil
}

func proxyOut(on bool, w io.Writer) io.Writer {
	if on {
		return w
	}
	return nil
}

// dryRunUnknown reports a when condition that reads registers or step results: dry-run
// produces none, so it cannot tell whether the step would run.
func dryRunUnknown(cond string) bool {
	return when.ReadsResults(cond)
}

// dryRunReg stands in for what a step registers and outputs in dry-run, so later commands
// still render as a plan.
func dryRunReg(s config.Step) *tmpl.Reg {
	reg := &tmpl.Reg{Sensitive: s.Sensitive, Outputs: map[string]string{}}
	if !s.Sensitive { // a sensitive value never reaches templates anyway
		reg.Out = "‹" + s.Register + " output›"
	}
	for _, k := range s.Outputs {
		reg.Outputs[k] = "‹" + s.ID + "." + k + "›"
	}
	return reg
}
