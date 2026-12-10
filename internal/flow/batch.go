package flow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fqix/autoflow/internal/term"
)

// BatchOptions 描述一次批量执行：同一个 flow，按目标列表逐个代入参数 Param。
type BatchOptions struct {
	Flow      string
	Param     string            // 接收目标值的参数名
	Targets   []string          // 已展开、去重的目标
	Params    map[string]string // 其他参数，对所有目标相同
	Parallel  int               // 并发数，<=0 视为 1
	FailFast  bool              // 出现失败后不再启动新目标（已在执行的继续）
	CheckOnly bool              // 只执行 check
	Capture   bool              // 为 true 时命令输出只捕获进结果，不转发到 Stdout（--json 模式）
}

// 目标状态。
const (
	StatusOK          = "ok"          // 执行成功
	StatusPlanned     = "planned"     // dry-run：计划可执行，实际未执行
	StatusSkipped     = "skipped"     // check 已满足，未执行
	StatusFailed      = "failed"      // 执行或 check 出错
	StatusNotRun      = "not_run"     // fail-fast 或中断，未启动
	StatusSatisfied   = "satisfied"   // CheckOnly：已满足
	StatusUnsatisfied = "unsatisfied" // CheckOnly：未满足
)

// TargetResult 是单个目标的结果。
type TargetResult struct {
	Target     string `json:"target"`
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Reason     string `json:"reason,omitempty"`
	Error      string `json:"error,omitempty"`
	Output     string `json:"output,omitempty"`
}

// BatchResult 是批量执行的汇总。
type BatchResult struct {
	Flow       string         `json:"flow"`
	Param      string         `json:"param"`
	CheckOnly  bool           `json:"check_only"`
	Total      int            `json:"total"`
	Counts     map[string]int `json:"counts"`
	DurationMS int64          `json:"duration_ms"`
	Results    []TargetResult `json:"results"`
}

// OK 表示全部目标成功（或已满足）。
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

// Batch 并发执行。参数在启动任何目标前统一校验：有一个目标不合法就整体返回 ErrUsage。
func (r *Runner) Batch(ctx context.Context, o BatchOptions) (*BatchResult, error) {
	f, ok := r.Cfg.Flows[o.Flow]
	if !ok {
		return nil, fmt.Errorf("%w: flow %q 不存在（autoflow list 查看）", ErrUsage, o.Flow)
	}
	if o.CheckOnly && f.Check == nil {
		return nil, fmt.Errorf("%w: flow %q 没有 check", ErrUsage, o.Flow)
	}
	if _, ok := f.Params[o.Param]; !ok {
		return nil, fmt.Errorf("%w: flow %s 没有参数 %q，无法接收目标", ErrUsage, o.Flow, o.Param)
	}
	if _, dup := o.Params[o.Param]; dup {
		return nil, fmt.Errorf("%w: 参数 %s 已由 --targets 提供，不能再用 -p 指定", ErrUsage, o.Param)
	}
	if len(o.Targets) == 0 {
		return nil, fmt.Errorf("%w: 目标列表为空", ErrUsage)
	}
	perTarget := make([]map[string]string, len(o.Targets))
	for i, t := range o.Targets {
		// 目标会被代入命令参数：以 - 开头会被当成选项（如 ssh -oProxyCommand=...），空白和控制字符也一律拒绝。
		if t == "" || strings.HasPrefix(t, "-") || strings.ContainsFunc(t, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
			return nil, fmt.Errorf("%w: 目标 %q 不合法（不能为空、以 - 开头或包含空白 / 控制字符）", ErrUsage, t)
		}
		p := map[string]string{o.Param: t}
		for k, v := range o.Params {
			p[k] = v
		}
		if _, err := resolveParams(r.Cfg, f, p); err != nil {
			return nil, fmt.Errorf("目标 %s: %w", t, err)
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
	var outMu sync.Mutex // 所有目标共享，保证输出按整行交错
	res := &BatchResult{Flow: o.Flow, Param: o.Param, CheckOnly: o.CheckOnly, Total: len(o.Targets),
		Counts: map[string]int{}, Results: make([]TargetResult, len(o.Targets))}
	mode := "run"
	if o.CheckOnly {
		mode = "check"
	}
	fmt.Fprintf(r.Stderr, "▶ 批量 %s %s：%d 个目标，并发 %d\n", mode, o.Flow, len(o.Targets), parallel)

	r.locks() // 所有目标共享同一张 ensure 锁表
	start := time.Now()
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	var failed atomic.Bool
	for i, t := range o.Targets {
		res.Results[i] = TargetResult{Target: t, Status: StatusNotRun, ExitCode: -1}
		// 先拿并发名额再检查 fail-fast / 中断，避免已决定停止后又启动新目标。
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
			var le loggedError
			if !errors.As(err, &le) { // guard、参数等错误不会产生 ❌ 步骤行，这里补一行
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

// 退出码，CLI 与批量结果共用。
const (
	ExitOK       = 0
	ExitFailed   = 1
	ExitUsage    = 2
	ExitRepeated = 3
	ExitFail     = 4
	ExitTimeout  = 124
)

// ExitCode 把错误映射为退出码。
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

// PrintSummary 输出汇总表（Markdown 表格，终端和聊天里都可读）。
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
	fmt.Fprintf(w, "\n📊 批量 %s %s：%d 个目标，%s，总耗时 %s\n\n", mode, b.Flow, b.Total,
		strings.Join(parts, "，"), (time.Duration(b.DurationMS) * time.Millisecond).Round(100*time.Millisecond))
	fmt.Fprintf(w, "| 目标 | 结果 | 退出码 | 耗时 | 说明 |\n|---|---|---|---|---|\n")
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
		fmt.Fprintf(w, "| %s | %s %s | %s | %s | %s |\n", t.Target, statusIcon[t.Status], t.Status, code, dur,
			strings.ReplaceAll(truncate(note, 100), "|", `\|`))
	}
}

func firstLineErr(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return truncate(s, 300)
}

// prefixWriter 给每一行加上目标前缀，按整行写出；mu 在所有目标之间共享。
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

// Flush 写出不以换行结尾的残留内容。
func (p *prefixWriter) Flush() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.buf) > 0 {
		_, _ = io.WriteString(p.w, p.prefix+strings.TrimRight(string(p.buf), "\r\n")+"\n")
		p.buf = nil
	}
}

// tailBuffer 并发安全，只保留最后 max 字节。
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
