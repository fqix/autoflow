package flow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fqix/autoflow/internal/term"
)

// BatchOptions describes a batch run: one flow, with each target substituted into parameter Param.
type BatchOptions struct {
	Flow      string
	Param     string            // parameter that receives each target
	Targets   []string          // expanded, de-duplicated targets
	Params    map[string]string // other parameters, the same for every target
	Parallel  int               // concurrency; <=0 means 1
	FailFast  bool              // start no new targets after a failure (running ones finish)
	CheckOnly bool              // run checks only
	Capture   bool              // capture output into results instead of forwarding it to Stdout (--json mode)
}

// Target statuses.
const (
	StatusOK          = "ok"          // ran successfully
	StatusPlanned     = "planned"     // dry-run: planned, not executed
	StatusSkipped     = "skipped"     // check already passed, not executed
	StatusFailed      = "failed"      // run or check failed
	StatusNotRun      = "not_run"     // not started (fail-fast or interrupted)
	StatusSatisfied   = "satisfied"   // CheckOnly: satisfied
	StatusUnsatisfied = "unsatisfied" // CheckOnly: not satisfied
)

// TargetResult is the result for one target.
type TargetResult struct {
	Target     string `json:"target"`
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Reason     string `json:"reason,omitempty"`
	Error      string `json:"error,omitempty"`
	Output     string `json:"output,omitempty"`
}

// BatchResult summarizes a batch run.
type BatchResult struct {
	Flow       string         `json:"flow"`
	Param      string         `json:"param"`
	CheckOnly  bool           `json:"check_only"`
	Total      int            `json:"total"`
	Counts     map[string]int `json:"counts"`
	DurationMS int64          `json:"duration_ms"`
	Results    []TargetResult `json:"results"`
}

// OK reports whether every target succeeded (or was already satisfied).
func (b *BatchResult) OK() bool {
	for _, r := range b.Results {
		switch r.Status {
		case StatusOK, StatusSkipped, StatusSatisfied, StatusPlanned:
		default:
			return false
		}
	}
	return true
}

const outputTailMax = 64 << 10

// Batch runs targets concurrently. Parameters are validated before anything starts: one invalid target fails the whole batch with ErrUsage.
func (r *Runner) Batch(ctx context.Context, o BatchOptions) (*BatchResult, error) {
	f, ok := r.Cfg.Flows[o.Flow]
	if !ok {
		return nil, fmt.Errorf("%w: flow %q does not exist (see autoflow list)", ErrUsage, o.Flow)
	}
	if f, ok := r.Cfg.Flows[o.Flow]; ok && f.HasProxy() {
		return nil, fmt.Errorf("%w: flow %s has a proxy step; it only runs as an ssh ProxyCommand", ErrUsage, o.Flow)
	}
	if !o.CheckOnly && r.Cfg.UsesHandoff(o.Flow) {
		return nil, fmt.Errorf("%w: flow %s has a handoff step (hands back the terminal), so it cannot run in batch", ErrUsage, o.Flow)
	}
	if o.CheckOnly && f.Check == nil {
		return nil, fmt.Errorf("%w: flow %q has no check", ErrUsage, o.Flow)
	}
	if _, ok := f.Params[o.Param]; !ok {
		return nil, fmt.Errorf("%w: flow %s has no parameter %q to receive targets", ErrUsage, o.Flow, o.Param)
	}
	if _, dup := o.Params[o.Param]; dup {
		return nil, fmt.Errorf("%w: parameter %s comes from --targets; do not also set it with -p", ErrUsage, o.Param)
	}
	if len(o.Targets) == 0 {
		return nil, fmt.Errorf("%w: the target list is empty", ErrUsage)
	}
	perTarget := make([]map[string]string, len(o.Targets))
	for i, t := range o.Targets {
		// Targets end up in command arguments: a leading - would be parsed as an option (e.g. ssh -oProxyCommand=...), so it is refused, as are whitespace and control characters.
		if t == "" || strings.HasPrefix(t, "-") || strings.ContainsFunc(t, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
			return nil, fmt.Errorf("%w: invalid target %q (must not be empty, start with -, or contain whitespace / control characters)", ErrUsage, t)
		}
		p := map[string]string{o.Param: t}
		maps.Copy(p, o.Params)
		if _, err := resolveParams(r.Cfg, f, p); err != nil {
			return nil, fmt.Errorf("target %s: %w", t, err)
		}
		perTarget[i] = p
	}
	parallel := o.Parallel
	if parallel <= 0 {
		parallel = 1
	}
	if parallel > len(o.Targets) {
		parallel = len(o.Targets)
	}

	width := 0
	for _, t := range o.Targets {
		width = max(width, len([]rune(t)))
	}
	var outMu sync.Mutex // shared by all targets so output interleaves line by line
	res := &BatchResult{Flow: o.Flow, Param: o.Param, CheckOnly: o.CheckOnly, Total: len(o.Targets),
		Counts: map[string]int{}, Results: make([]TargetResult, len(o.Targets))}
	mode := "run"
	if o.CheckOnly {
		mode = "check"
	}
	fmt.Fprintf(r.Stderr, "▶ batch %s %s: %d target(s), parallel %d\n", mode, o.Flow, len(o.Targets), parallel)

	r.locks() // all targets share one ensure lock table
	start := time.Now()
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	var failed atomic.Bool
	for i, t := range o.Targets {
		res.Results[i] = TargetResult{Target: t, Status: StatusNotRun, ExitCode: -1}
		// Take a slot first, then check fail-fast / cancellation, so nothing starts after we decided to stop.
		acquired := false
		select {
		case sem <- struct{}{}:
			acquired = true
		case <-ctx.Done():
		}
		if ctx.Err() != nil || (o.FailFast && failed.Load()) {
			if acquired {
				<-sem
			}
			continue
		}
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			defer func() { <-sem }()
			prefix := fmt.Sprintf("[%-*s] ", width, t)
			logW := &prefixWriter{mu: &outMu, w: r.Stderr, prefix: prefix}
			capture := &tailBuffer{max: outputTailMax}
			var outW io.Writer = capture
			var fwd *prefixWriter
			if !o.Capture {
				fwd = &prefixWriter{mu: &outMu, w: r.Stdout, prefix: prefix}
				outW = io.MultiWriter(capture, fwd)
			}
			tr := r.fork(outW, logW).runTarget(ctx, o, perTarget[i])
			logW.Flush()
			if fwd != nil {
				fwd.Flush()
			}
			tr.Target, tr.Output = t, capture.String()
			if tr.Status == StatusFailed {
				failed.Store(true)
			}
			res.Results[i] = tr
		}(i, t)
	}
	wg.Wait()
	res.DurationMS = time.Since(start).Milliseconds()
	for _, tr := range res.Results {
		res.Counts[tr.Status]++
	}
	return res, nil
}

func (r *Runner) runTarget(ctx context.Context, o BatchOptions, params map[string]string) TargetResult {
	start := time.Now()
	var tr TargetResult
	if o.CheckOnly {
		ok, why, err := r.Check(ctx, o.Flow, params)
		tr.Reason = why
		switch {
		case err != nil:
			tr.Status, tr.ExitCode, tr.Error = StatusFailed, ExitCode(err), firstLineErr(err)
		case ok:
			tr.Status, tr.ExitCode = StatusSatisfied, 0
		default:
			tr.Status, tr.ExitCode = StatusUnsatisfied, 1
		}
	} else {
		out, err := r.RunOutcome(ctx, o.Flow, params)
		tr.Reason = out.Reason
		switch {
		case err != nil:
			tr.Status, tr.ExitCode, tr.Error = StatusFailed, ExitCode(err), firstLineErr(err)
			if _, ok := errors.AsType[loggedError](err); !ok { // guard / parameter errors have no ❌ step line; print one here
				fmt.Fprintf(r.Stderr, "❌ %v\n", err)
			}
		case out.Skipped:
			tr.Status, tr.ExitCode = StatusSkipped, 0
		case r.DryRun:
			tr.Status, tr.ExitCode = StatusPlanned, 0
		default:
			tr.Status, tr.ExitCode = StatusOK, 0
		}
	}
	tr.DurationMS = time.Since(start).Milliseconds()
	return tr
}

// Exit codes, shared by the CLI and batch results.
const (
	ExitOK       = 0
	ExitFailed   = 1
	ExitUsage    = 2
	ExitRepeated = 3
	ExitFail     = 4
	ExitTimeout  = 124
)

// ExitCode maps an error to an exit code.
func ExitCode(err error) int {
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, ErrUsage):
		return ExitUsage
	case errors.Is(err, term.ErrRepeated):
		return ExitRepeated
	case errors.Is(err, term.ErrFail):
		return ExitFail
	case errors.Is(err, term.ErrTimeout):
		return ExitTimeout
	default:
		return ExitFailed
	}
}

var statusIcon = map[string]string{
	StatusOK: "✅", StatusPlanned: "📝", StatusSkipped: "⏩", StatusFailed: "❌", StatusNotRun: "💤",
	StatusSatisfied: "✅", StatusUnsatisfied: "🟡",
}

// PrintSummary prints the summary as an aligned Markdown table, readable in terminals and chats.
func PrintSummary(w io.Writer, b *BatchResult) {
	mode := "run"
	if b.CheckOnly {
		mode = "check"
	}
	var parts []string
	for _, st := range []string{StatusOK, StatusPlanned, StatusSatisfied, StatusSkipped, StatusUnsatisfied, StatusFailed, StatusNotRun} {
		if n := b.Counts[st]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %s %d", statusIcon[st], st, n))
		}
	}
	fmt.Fprintf(w, "\n📊 batch %s %s: %d target(s), %s, total %s\n\n", mode, b.Flow, b.Total,
		strings.Join(parts, ", "), (time.Duration(b.DurationMS) * time.Millisecond).Round(100*time.Millisecond))
	rows := make([][]string, 0, len(b.Results))
	for _, t := range b.Results {
		note := t.Error
		if note == "" {
			note = t.Reason
		}
		code := "-"
		if t.ExitCode >= 0 {
			code = fmt.Sprint(t.ExitCode)
		}
		dur := "-"
		if t.Status != StatusNotRun {
			dur = (time.Duration(t.DurationMS) * time.Millisecond).Round(100 * time.Millisecond).String()
		}
		rows = append(rows, []string{t.Target, statusIcon[t.Status] + " " + t.Status, code, dur,
			strings.ReplaceAll(truncate(note, 100), "|", `\|`)})
	}
	term.WriteTable(w, []string{"Target", "Result", "Exit", "Time", "Note"}, rows)
}

func firstLineErr(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return truncate(s, 300)
}

// prefixWriter prefixes each line with the target and writes whole lines; mu is shared by all targets.
type prefixWriter struct {
	mu     *sync.Mutex
	w      io.Writer
	prefix string
	buf    []byte
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.buf = append(p.buf, b...)
	start := 0
	for {
		i := bytes.IndexByte(p.buf[start:], '\n')
		if i < 0 {
			break
		}
		line := bytes.TrimRight(p.buf[start:start+i], "\r")
		if _, err := io.WriteString(p.w, p.prefix+string(line)+"\n"); err != nil {
			return 0, err
		}
		start += i + 1
	}
	p.buf = append(p.buf[:0], p.buf[start:]...)
	return len(b), nil
}

// Flush writes any trailing text without a newline.
func (p *prefixWriter) Flush() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.buf) > 0 {
		_, _ = io.WriteString(p.w, p.prefix+strings.TrimRight(string(p.buf), "\r\n")+"\n")
		p.buf = nil
	}
}

// tailBuffer keeps only the last max bytes and is safe for concurrent use.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}
