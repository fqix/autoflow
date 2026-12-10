// Package term 在伪终端（pty）中运行交互式命令，按正则匹配提示并自动应答。
package term

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// Answer 是一条应答规则。Value 在匹配到提示时才调用，保证 OTP 是最新的。
type Answer struct {
	Re     *regexp.Regexp
	Label  string // 日志里显示的名字，例如 secret 名，不含值
	Max    int
	Secret bool // 为 true 时，发送的值会从输出中屏蔽
	Value  func(ctx context.Context) ([]byte, error)
}

// Options 是一次交互会话的参数。
type Options struct {
	Argv    []string
	Env     []string // 为空时继承当前环境
	Answers []Answer
	Success []*regexp.Regexp
	Fail    []*regexp.Regexp
	Timeout time.Duration
	Out     io.Writer                     // 转发输出（屏蔽秘密后），nil 表示不转发
	Log     func(format string, a ...any) // 过程日志，nil 表示不记录
	// Drain 是进程退出后继续读取剩余输出的最长时间。
	Drain time.Duration
}

// Result 是会话结果。
type Result struct {
	ExitCode    int
	SuccessSeen bool
	Answered    []int  // 每条 answer 被应答的次数
	Tail        string // 屏蔽秘密后的输出末尾，供报错展示
}

// 会话失败的原因，可用 errors.Is 判断。
var (
	ErrRepeated   = errors.New("同一提示出现次数超过上限，已中止（防止反复输错导致锁号）")
	ErrFail       = errors.New("输出命中 fail 规则，已中止")
	ErrTimeout    = errors.New("超时，已中止")
	ErrNoSuccess  = errors.New("进程已退出，但输出中没有出现 success 规则")
	ErrExitStatus = errors.New("进程以非 0 状态退出")
)

const (
	defaultTimeout = 2 * time.Minute
	defaultDrain   = 300 * time.Millisecond
	windowMax      = 16 << 10
	tailMax        = 4 << 10
)

// Run 执行一次交互会话。
func Run(ctx context.Context, o Options) (Result, error) {
	res := Result{Answered: make([]int, len(o.Answers)), ExitCode: -1}
	if len(o.Argv) == 0 {
		return res, errors.New("命令为空")
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.Drain <= 0 {
		o.Drain = defaultDrain
	}
	logf := o.Log
	if logf == nil {
		logf = func(string, ...any) {}
	}
	out := o.Out
	if out == nil {
		out = io.Discard
	}
	// 输出链：屏蔽秘密 → 去掉终端控制序列 → 记录是否处于行首 → o.Out
	lines := &lineTracker{w: out}
	red := &redactor{w: &ansiStripper{w: lines}}
	var tail bytes.Buffer
	defer func() {
		red.flush()
		red.wipe()
	}()

	cmd := exec.Command(o.Argv[0], o.Argv[1:]...)
	if len(o.Env) > 0 {
		cmd.Env = o.Env
	} else {
		cmd.Env = os.Environ()
	}
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 40, Cols: 160})
	if err != nil {
		return res, fmt.Errorf("启动 %s: %w", o.Argv[0], err)
	}
	defer func() { _ = ptmx.Close() }()

	chunks := make(chan []byte, 64)
	done := make(chan struct{})
	defer close(done)
	go func() {
		defer close(chunks)
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				select {
				case chunks <- append([]byte(nil), buf[:n]...):
				case <-done: // Run 已返回，不再有人接收
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	kill := func() {
		// pty.Start 会让子进程成为新会话的首进程，杀掉整个进程组。
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	abort := func(e error) (Result, error) {
		kill()
		res.ExitCode = exitCode(cmd, <-waitCh) // 等待进程被回收
		res.Tail = tailString(&tail, red)
		return res, e
	}

	var window []byte
	timer := time.NewTimer(o.Timeout)
	defer timer.Stop()

	// handle 处理一段输出，返回非 nil 表示需要中止。
	handle := func(chunk []byte) error {
		red.Write(chunk)
		appendTail(&tail, chunk)
		window = append(window, chunk...)
		if len(window) > windowMax {
			window = window[len(window)-windowMax:]
		}
		for _, re := range o.Fail {
			if re.Match(window) {
				return fmt.Errorf("%w（%s）", ErrFail, re)
			}
		}
		for _, re := range o.Success {
			if re.Match(window) {
				res.SuccessSeen = true
			}
		}
		// 一段输出里可能连续出现多个提示，逐个处理直到没有匹配。
		for {
			idx, loc := -1, []int(nil)
			for i, a := range o.Answers {
				if l := a.Re.FindIndex(window); l != nil && (loc == nil || l[0] < loc[0]) {
					idx, loc = i, l
				}
			}
			if idx < 0 {
				return nil
			}
			a := o.Answers[idx]
			res.Answered[idx]++
			max := a.Max
			if max <= 0 {
				max = 1
			}
			if res.Answered[idx] > max {
				return fmt.Errorf("%w：%q 第 %d 次出现", ErrRepeated, a.Re.String(), res.Answered[idx])
			}
			v, err := a.Value(ctx)
			if err != nil {
				return fmt.Errorf("取应答值 %s: %w", a.Label, err)
			}
			if a.Secret {
				red.add(v)
			}
			// 提示已出现、秘密尚未发送，此时可以安全地输出暂存的尾部；
			// 再补一个换行，避免日志接在提示文字后面。
			red.flush()
			if o.Out != nil && !lines.atLineStart() {
				_, _ = lines.Write([]byte("\n"))
			}
			logf("应答 %s（第 %d/%d 次）", a.Label, res.Answered[idx], max)
			line := append(append(make([]byte, 0, len(v)+1), v...), '\r')
			_, werr := ptmx.Write(line)
			wipe(line)
			if !a.Secret {
				wipe(v)
			}
			if werr != nil {
				return fmt.Errorf("写入应答: %w", werr)
			}
			window = window[loc[1]:]
		}
	}

	for {
		select {
		case <-ctx.Done():
			return abort(ctx.Err())
		case <-timer.C:
			return abort(fmt.Errorf("%w（%s）", ErrTimeout, o.Timeout))
		case chunk, ok := <-chunks:
			if !ok {
				chunks = nil // 读端结束，等待进程退出
				continue
			}
			if err := handle(chunk); err != nil {
				return abort(err)
			}
		case werr := <-waitCh:
			// 进程已退出：后台化的子进程（如 ssh -f）可能仍持有 pty，最多再读 Drain 时长。
			drain := time.NewTimer(o.Drain)
		drainLoop:
			for chunks != nil {
				select {
				case chunk, ok := <-chunks:
					if !ok {
						break drainLoop
					}
					if err := handle(chunk); err != nil {
						drain.Stop()
						res.Tail = tailString(&tail, red)
						return res, err
					}
				case <-drain.C:
					break drainLoop
				}
			}
			drain.Stop()
			res.ExitCode = exitCode(cmd, werr)
			res.Tail = tailString(&tail, red)
			if res.ExitCode != 0 {
				return res, fmt.Errorf("%w（exit %d）", ErrExitStatus, res.ExitCode)
			}
			if len(o.Success) > 0 && !res.SuccessSeen {
				return res, ErrNoSuccess
			}
			return res, nil
		}
	}
}

func exitCode(cmd *exec.Cmd, err error) int {
	if cmd.ProcessState != nil {
		return cmd.ProcessState.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

func appendTail(b *bytes.Buffer, p []byte) {
	b.Write(p)
	if b.Len() > tailMax*2 {
		keep := append([]byte(nil), b.Bytes()[b.Len()-tailMax:]...)
		b.Reset()
		b.Write(keep)
	}
}

func tailString(b *bytes.Buffer, red *redactor) string {
	t := b.Bytes()
	if len(t) > tailMax {
		t = t[len(t)-tailMax:]
	}
	return string(red.redact(t))
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// lineTracker 记录最后输出的字节，用于判断是否处于行首。
type lineTracker struct {
	w     io.Writer
	last  byte
	wrote bool
}

func (l *lineTracker) Write(p []byte) (int, error) {
	if len(p) > 0 {
		l.last, l.wrote = p[len(p)-1], true
	}
	return l.w.Write(p)
}

func (l *lineTracker) atLineStart() bool { return !l.wrote || l.last == '\n' }
