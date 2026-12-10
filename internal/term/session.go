// Package term runs interactive commands in a pseudo-terminal and answers prompts matched by regexp.
package term

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// Answer is one reply rule. Value is called only when the prompt appears, so OTPs are fresh.
type Answer struct {
	Re     *regexp.Regexp
	Label  string // name shown in logs, e.g. the secret name, never the value
	Max    int
	Secret bool // mask the sent value in output
	Value  func(ctx context.Context) ([]byte, error)
}

// Options configures one interactive session.
type Options struct {
	Argv []string
	Env  []string // inherit the current environment when empty
	Dir  string   // working directory; the current one when empty
	// ExtraFiles are passed to the program as fd 3, 4, ... (see exec.Cmd.ExtraFiles).
	ExtraFiles []*os.File
	Answers    []Answer
	Success    []*regexp.Regexp
	Fail       []*regexp.Regexp
	Timeout    time.Duration
	Out        io.Writer                     // forwarded output with secrets masked; nil means none
	Log        func(format string, a ...any) // progress log; nil means none
	// Drain is how long to keep reading output after the process exits.
	Drain time.Duration
	// Handoff hands the terminal to the user once login is done: when a Success pattern
	// matches, or (without Success patterns) once every answer has been used at least once.
	// After that, Stdin is copied to the program in raw mode, answers / fail patterns /
	// timeout stop applying, and output is forwarded without stripping control sequences.
	Handoff bool
	Stdin   *os.File
	// ProxyOut switches to proxy mode, for ssh ProxyCommand: the program's stdin is ProxyIn
	// and its stdout is copied to ProxyOut unchanged, while its stderr and controlling
	// terminal are the pty, so prompts read from /dev/tty are still answered. The first byte
	// on stdout means the connection is up: answers, fail patterns and the timeout stop
	// applying, OnConnect is called, and the program's later exit is not a failure.
	ProxyIn   *os.File
	ProxyOut  io.Writer
	OnConnect func()
}

// Result is the outcome of a session.
type Result struct {
	ExitCode    int
	SuccessSeen bool
	Answered    []int  // how many times each answer was used
	Tail        string // tail of the output with secrets masked, for error messages
}

// Session failure reasons, for use with errors.Is.
var (
	ErrRepeated   = errors.New("the same prompt appeared too many times; aborted (avoids account lockout from repeated wrong answers)")
	ErrFail       = errors.New("output matched a fail pattern; aborted")
	ErrTimeout    = errors.New("timed out; aborted")
	ErrNoSuccess  = errors.New("the process exited without the output matching success")
	ErrExitStatus = errors.New("the process exited with a non-zero status")
	ErrNoTTY      = errors.New("handoff needs an interactive terminal (stdin is not a terminal)")
)

const (
	defaultTimeout = 2 * time.Minute
	defaultDrain   = 300 * time.Millisecond
	windowMax      = 16 << 10
	tailMax        = 4 << 10
)

// Run runs one interactive session.
func Run(ctx context.Context, o Options) (Result, error) {
	res := Result{Answered: make([]int, len(o.Answers)), ExitCode: -1}
	if len(o.Argv) == 0 {
		return res, errors.New("empty command")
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
	// Output chain: mask secrets → strip control sequences → track line starts → o.Out
	lines := &lineTracker{w: out}
	sink := &switchWriter{w: &ansiStripper{w: lines}}
	red := &redactor{w: sink}
	handedOff, wantHandoff := false, false
	var restoreTerm func()
	defer func() {
		if restoreTerm != nil {
			restoreTerm()
		}
	}()
	if o.Handoff && o.ProxyOut != nil {
		return res, errors.New("handoff and proxy mode are mutually exclusive")
	}
	if o.Handoff && (o.Stdin == nil || !isTerminal(o.Stdin)) {
		return res, ErrNoTTY
	}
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
	cmd.Dir = o.Dir
	cmd.ExtraFiles = o.ExtraFiles
	var connectedC <-chan struct{} // proxy mode: closed at the first byte on stdout
	var ptmx *os.File
	var err error
	if o.ProxyOut != nil {
		ptmx, connectedC, err = startProxy(cmd, o.ProxyIn, o.ProxyOut)
	} else {
		ptmx, err = pty.StartWithSize(cmd, &pty.Winsize{Rows: 40, Cols: 160})
	}
	if err != nil {
		return res, fmt.Errorf("start %s: %w", o.Argv[0], err)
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
				case <-done: // Run has returned; nobody is receiving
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
		// pty.Start makes the child a session leader, so kill the whole process group.
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	abort := func(e error) (Result, error) {
		kill()
		res.ExitCode = exitCode(cmd, <-waitCh) // wait for the process to be reaped
		res.Tail = tailString(&tail, red)
		return res, e
	}

	var window []byte
	timer := time.NewTimer(o.Timeout)
	defer timer.Stop()
	timeoutC := timer.C

	// startHandoff switches to interactive passthrough.
	startHandoff := func() error {
		red.flush()
		if !lines.atLineStart() {
			_, _ = lines.Write([]byte("\n"))
		}
		logf("logged in; handing the terminal back (handoff) until the program exits")
		restore, err := makeRaw(o.Stdin)
		if err != nil {
			return fmt.Errorf("switch the terminal to raw mode: %w", err)
		}
		restoreTerm = restore
		inheritSize(o.Stdin, ptmx)
		winch := make(chan os.Signal, 1)
		signal.Notify(winch, syscall.SIGWINCH)
		go func() {
			defer signal.Stop(winch)
			for {
				select {
				case <-winch:
					inheritSize(o.Stdin, ptmx)
				case <-done:
					return
				}
			}
		}()
		// The copy goroutine ends on the next read after the program exits.
		go func() { _, _ = io.Copy(ptmx, o.Stdin) }()
		timer.Stop()
		timeoutC = nil
		sink.set(lines) // interactive programs need their control sequences
		handedOff = true
		return nil
	}

	// connected switches proxy mode to passthrough once the stream is up.
	connected := func() {
		connectedC = nil
		red.flush()
		if !lines.atLineStart() {
			_, _ = lines.Write([]byte("\n"))
		}
		logf("connected; passing the stream through (proxy)")
		timer.Stop()
		timeoutC = nil
		handedOff = true // no more matching; the exit status is no longer ours to judge
		if o.OnConnect != nil {
			o.OnConnect()
		}
	}

	// handle processes one chunk of output; a non-nil error aborts the session.
	handle := func(chunk []byte) error {
		red.Write(chunk)
		appendTail(&tail, chunk)
		if handedOff {
			return nil // the user is in control: no more matching
		}
		window = append(window, chunk...)
		if len(window) > windowMax {
			window = window[len(window)-windowMax:]
		}
		for _, re := range o.Fail {
			if re.Match(window) {
				return fmt.Errorf("%w (%s)", ErrFail, re)
			}
		}
		for _, re := range o.Success {
			if re.Match(window) {
				res.SuccessSeen = true
			}
		}
		// A chunk may contain several prompts; answer them one by one until nothing matches.
		for {
			idx, loc := -1, []int(nil)
			for i, a := range o.Answers {
				if l := a.Re.FindIndex(window); l != nil && (loc == nil || l[0] < loc[0]) {
					idx, loc = i, l
				}
			}
			if idx < 0 {
				if o.Handoff && !wantHandoff {
					if len(o.Success) > 0 {
						wantHandoff = res.SuccessSeen
					} else {
						wantHandoff = len(o.Answers) > 0
						for _, n := range res.Answered {
							wantHandoff = wantHandoff && n > 0
						}
					}
				}
				return nil
			}
			a := o.Answers[idx]
			res.Answered[idx]++
			max := a.Max
			if max <= 0 {
				max = 1
			}
			if res.Answered[idx] > max {
				return fmt.Errorf("%w: %q appeared %d times", ErrRepeated, a.Re.String(), res.Answered[idx])
			}
			v, err := a.Value(ctx)
			if err != nil {
				return fmt.Errorf("get the answer %s: %w", a.Label, err)
			}
			if a.Secret {
				red.add(v)
			}
			// The prompt is here and the secret not sent yet, so the held-back tail can be flushed safely;
			// add a newline so the log line does not run into the prompt.
			red.flush()
			if o.Out != nil && !lines.atLineStart() {
				_, _ = lines.Write([]byte("\n"))
			}
			logf("answered %s (%d/%d)", a.Label, res.Answered[idx], max)
			line := append(append(make([]byte, 0, len(v)+1), v...), '\r')
			_, werr := ptmx.Write(line)
			wipe(line)
			if !a.Secret {
				wipe(v)
			}
			if werr != nil {
				return fmt.Errorf("write the answer: %w", werr)
			}
			window = window[loc[1]:]
		}
	}

	for {
		select {
		case <-ctx.Done():
			if handedOff && o.ProxyOut != nil {
				// ssh sends its ProxyCommand SIGHUP when the connection ends: a normal close.
				res, _ = abort(nil)
				return res, nil
			}
			return abort(ctx.Err())
		case <-timeoutC:
			return abort(fmt.Errorf("%w (%s)", ErrTimeout, o.Timeout))
		case <-connectedC:
			connected()
		case chunk, ok := <-chunks:
			if !ok {
				chunks = nil // reader finished; wait for the process to exit
				continue
			}
			if err := handle(chunk); err != nil {
				return abort(err)
			}
			if wantHandoff && !handedOff {
				if err := startHandoff(); err != nil {
					return abort(err)
				}
			}
		case werr := <-waitCh:
			if connectedC != nil {
				select {
				case <-connectedC: // data was passed before the exit was noticed
					connected()
				default:
				}
			}
			// The process exited; a backgrounded child (e.g. ssh -f) may still hold the pty, so read for at most Drain.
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
			if handedOff {
				// The user drove the session; its exit status (e.g. ssh returning the last
				// remote command's status) is not a failure of the automation.
				return res, nil
			}
			if res.ExitCode != 0 {
				return res, fmt.Errorf("%w (exit %d)", ErrExitStatus, res.ExitCode)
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

// lineTracker remembers the last byte written, to tell whether output is at a line start.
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

// switchWriter forwards to a writer that can be replaced at runtime (used to stop
// stripping control sequences after handoff).
type switchWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *switchWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func (s *switchWriter) set(w io.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.w = w
}

// inheritSize copies the user's terminal size to the program, but only when it is
// valid: some terminals (e.g. script(1) fed from a pipe, some CI runners) report 0x0,
// and passing that on makes servers such as JumpServer drop the session.
func inheritSize(from, to *os.File) {
	ws, err := pty.GetsizeFull(from)
	if err != nil || ws.Rows == 0 || ws.Cols == 0 {
		return
	}
	_ = pty.Setsize(to, ws)
}

// startProxy starts cmd for proxy mode: stdin is in (nil means /dev/null), stdout is copied
// to out, and stderr is a new pty that also becomes the controlling terminal, so programs
// that prompt on /dev/tty (ssh) talk to the pty while the data stream bypasses it. The
// returned channel is closed at the first byte the program writes to stdout.
func startProxy(cmd *exec.Cmd, in *os.File, out io.Writer) (*os.File, <-chan struct{}, error) {
	ptmx, tty, err := pty.Open()
	if err != nil {
		return nil, nil, err
	}
	_ = pty.Setsize(ptmx, &pty.Winsize{Rows: 40, Cols: 160})
	fb := &firstByteWriter{w: out, ch: make(chan struct{})}
	if in != nil {
		cmd.Stdin = in
	}
	cmd.Stdout = fb
	cmd.Stderr = tty
	// Ctty is a descriptor number in the child: fd 2, the pty slave.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 2}
	// Do not wait forever for a stdout pipe held open by a backgrounded grandchild.
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Start()
	_ = tty.Close()
	if err != nil {
		_ = ptmx.Close()
		return nil, nil, err
	}
	return ptmx, fb.ch, nil
}

// firstByteWriter forwards writes and closes ch at the first non-empty one.
type firstByteWriter struct {
	w    io.Writer
	once sync.Once
	ch   chan struct{}
}

func (f *firstByteWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		f.once.Do(func() { close(f.ch) })
	}
	return f.w.Write(p)
}
