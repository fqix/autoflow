package term

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

// With AUTOFLOW_FAKE set, the test binary acts as an interactive program (like tsh); see fakeMain.
func TestMain(m *testing.M) {
	if mode := os.Getenv("AUTOFLOW_FAKE"); mode != "" {
		os.Exit(fakeMain(mode))
	}
	os.Exit(m.Run())
}

const (
	fakePassword = "s3cr3t-pass"
	fakeOTP      = "424242"
)

func fakeMain(mode string) int {
	in := bufio.NewReader(os.Stdin)
	ask := func(prompt string) string {
		fmt.Print(prompt)
		line, _ := in.ReadString('\n')
		return strings.TrimRight(line, "\r\n")
	}
	switch mode {
	case "login":
		pw := ask("Enter password for Teleport user alice:\n")
		otp := ask("Enter an OTP code from a device:\n")
		if pw != fakePassword || otp != fakeOTP {
			fmt.Println("ERROR: invalid credentials")
			return 1
		}
		fmt.Println("> Profile URL: https://teleport.example.com")
		fmt.Println("  Logged in as: alice")
		return 0
	case "repeat":
		ask("Password: ")
		ask("Password: ")
		return 0
	case "fail":
		ask("Password: ")
		fmt.Println("access denied")
		time.Sleep(5 * time.Second)
		return 0
	case "hang":
		fmt.Println("Something unexpected?")
		time.Sleep(30 * time.Second)
		return 0
	case "bg":
		// Like ssh -f: after auth, start a background process that keeps the pty, then exit.
		ask("[OTP Code]: ")
		c := exec.Command("sleep", "5")
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		_ = c.Start()
		return 0
	case "handoff":
		ask("[OTP Code]: ")
		fmt.Println("Welcome")
		line := ask("$ ")
		fmt.Printf("you typed: %s\n", line)
		return 0
	case "handoff-exit3":
		ask("[OTP Code]: ")
		fmt.Println("Welcome")
		ask("$ ")
		return 3
	case "readsecret":
		_, err := ReadSecretLine(os.Stdin, os.Stderr, "SECRET-PROMPT:")
		fmt.Println("read returned", err)
		return 0
	case "readsecret-timeout":
		_, err := ReadSecretLineTimeout(os.Stdin, os.Stderr, "SECRET-PROMPT:", 400*time.Millisecond)
		fmt.Println("read returned", err)
		return 0
	case "exit3":
		fmt.Println("bye")
		return 3
	case "proxy", "proxy-noprompt", "proxy-denied":
		// Like ssh -W: prompts on /dev/tty, errors on stderr, the stream on stdin/stdout.
		if mode != "proxy-noprompt" {
			tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
			if err != nil {
				fmt.Fprintln(os.Stderr, "no controlling terminal:", err)
				return 2
			}
			r := bufio.NewReader(tty)
			fmt.Fprint(tty, "alice@bastion's password: ")
			pw, _ := r.ReadString('\n')
			if mode == "proxy-denied" || strings.TrimRight(pw, "\r\n") != fakePassword {
				fmt.Fprintln(os.Stderr, "Permission denied (keyboard-interactive).")
				return 255
			}
			fmt.Fprint(tty, "Verification code: ")
			otp, _ := r.ReadString('\n')
			if strings.TrimRight(otp, "\r\n") != fakeOTP {
				fmt.Fprintln(os.Stderr, "Permission denied (keyboard-interactive).")
				return 255
			}
		}
		fmt.Fprintln(os.Stderr, "Authenticated to bastion.")
		_, _ = os.Stdout.Write([]byte("SSH-2.0-fake\r\n"))
		_, _ = io.Copy(os.Stdout, os.Stdin)
		return 0
	}
	return 99
}

func fakeArgv(t *testing.T, mode string) ([]string, []string) {
	t.Helper()
	return []string{os.Args[0], "-test.run=^$"}, append(os.Environ(), "AUTOFLOW_FAKE="+mode)
}

func val(s string) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) { return []byte(s), nil }
}

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func loginAnswers() []Answer {
	return []Answer{
		{Re: regexp.MustCompile(`Enter password for Teleport user`), Label: "pw", Max: 1, Secret: true, Value: val(fakePassword)},
		{Re: regexp.MustCompile(`Enter an OTP code from a device`), Label: "otp", Max: 1, Secret: true, Value: val(fakeOTP)},
	}
}

func TestRunLoginAndRedaction(t *testing.T) {
	argv, env := fakeArgv(t, "login")
	var out safeBuf
	var logs []string
	res, err := Run(context.Background(), Options{
		Argv: argv, Env: env, Answers: loginAnswers(),
		Success: []*regexp.Regexp{regexp.MustCompile(`Logged in as`)},
		Fail:    []*regexp.Regexp{regexp.MustCompile(`invalid credentials`)},
		Timeout: 10 * time.Second, Out: &out,
		Log: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) },
	})
	if err != nil {
		t.Fatalf("Run: %v\ntail:\n%s", err, res.Tail)
	}
	if !res.SuccessSeen || res.ExitCode != 0 {
		t.Fatalf("success=%v exit=%d", res.SuccessSeen, res.ExitCode)
	}
	if res.Answered[0] != 1 || res.Answered[1] != 1 {
		t.Fatalf("answered=%v", res.Answered)
	}
	got := out.String()
	// The pty echoes input by default; secrets in the echo must be masked.
	for _, s := range []string{fakePassword, fakeOTP} {
		if strings.Contains(got, s) || strings.Contains(res.Tail, s) || strings.Contains(strings.Join(logs, "\n"), s) {
			t.Fatalf("secret %q leaked into the output/log", s)
		}
	}
	if !strings.Contains(got, Mask) {
		t.Fatalf("the echo should be replaced with %s, got:\n%s", Mask, got)
	}
}

func TestRunRepeatedPromptAborts(t *testing.T) {
	argv, env := fakeArgv(t, "repeat")
	_, err := Run(context.Background(), Options{
		Argv: argv, Env: env, Timeout: 10 * time.Second,
		Answers: []Answer{{Re: regexp.MustCompile(`Password:`), Label: "pw", Max: 1, Secret: true, Value: val("x")}},
	})
	if !errors.Is(err, ErrRepeated) {
		t.Fatalf("want ErrRepeated, got %v", err)
	}
}

func TestRunFailPattern(t *testing.T) {
	argv, env := fakeArgv(t, "fail")
	start := time.Now()
	_, err := Run(context.Background(), Options{
		Argv: argv, Env: env, Timeout: 10 * time.Second,
		Answers: []Answer{{Re: regexp.MustCompile(`Password:`), Label: "pw", Max: 1, Value: val("x")}},
		Fail:    []*regexp.Regexp{regexp.MustCompile(`denied`)},
	})
	if !errors.Is(err, ErrFail) {
		t.Fatalf("want ErrFail, got %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("a fail-pattern hit should abort immediately, took %v", d)
	}
}

func TestRunTimeout(t *testing.T) {
	argv, env := fakeArgv(t, "hang")
	start := time.Now()
	_, err := Run(context.Background(), Options{
		Argv: argv, Env: env, Timeout: 500 * time.Millisecond,
		Answers: []Answer{{Re: regexp.MustCompile(`never`), Label: "x", Value: val("x")}},
	})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("want ErrTimeout, got %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("on timeout the process group should be killed and Run should return, took %v", d)
	}
}

func TestRunBackgroundedChildDoesNotBlock(t *testing.T) {
	argv, env := fakeArgv(t, "bg")
	start := time.Now()
	res, err := Run(context.Background(), Options{
		Argv: argv, Env: env, Timeout: 10 * time.Second,
		Answers: []Answer{{Re: regexp.MustCompile(`\[OTP Code\]:`), Label: "otp", Max: 1, Secret: true, Value: val(fakeOTP)}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit=%d", res.ExitCode)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("a background child holding the pty should not block the return, took %v", d)
	}
}

func TestRunNonZeroExit(t *testing.T) {
	argv, env := fakeArgv(t, "exit3")
	res, err := Run(context.Background(), Options{
		Argv: argv, Env: env, Timeout: 10 * time.Second,
		Answers: []Answer{{Re: regexp.MustCompile(`never`), Label: "x", Value: val("x")}},
	})
	if !errors.Is(err, ErrExitStatus) || res.ExitCode != 3 {
		t.Fatalf("want ErrExitStatus exit=3, got %v exit=%d", err, res.ExitCode)
	}
}

func TestRunNoSuccess(t *testing.T) {
	argv, env := fakeArgv(t, "login")
	_, err := Run(context.Background(), Options{
		Argv: argv, Env: env, Timeout: 10 * time.Second, Answers: loginAnswers(),
		Success: []*regexp.Regexp{regexp.MustCompile(`never-printed`)},
	})
	if !errors.Is(err, ErrNoSuccess) {
		t.Fatalf("want ErrNoSuccess, got %v", err)
	}
}

func TestRedactorAcrossWrites(t *testing.T) {
	var out bytes.Buffer
	r := &redactor{w: &out}
	r.add([]byte("abcdef"))
	for _, p := range []string{"x: ab", "cd", "ef\nnext abc", "def tail"} {
		r.Write([]byte(p))
	}
	r.flush()
	got := out.String()
	if strings.Contains(got, "abcdef") {
		t.Fatalf("a secret split across Writes was not masked: %q", got)
	}
	if want := "x: " + Mask + "\nnext " + Mask + " tail"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRedactorWithoutSecretsPassesThrough(t *testing.T) {
	var out bytes.Buffer
	r := &redactor{w: &out}
	r.Write([]byte("hello "))
	r.Write([]byte("world"))
	if out.String() != "hello world" {
		t.Fatalf("output should not be buffered when there are no secrets: %q", out.String())
	}
}

func TestANSIStripperAcrossWrites(t *testing.T) {
	var out bytes.Buffer
	a := &ansiStripper{w: &out}
	for _, p := range []string{"\x1b]11;?\x1b", "\\\x1b[6", "nEnter\x07 password\x1b[1;32m:\x1b[0m\r\n", "\x1b]0;title\x07ok\x1b=\n"} {
		_, _ = a.Write([]byte(p))
	}
	if got, want := out.String(), "Enter password:\r\nok\n"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestHandoffPassesInputAndRestoresTerminal(t *testing.T) {
	userPty, userTTY, err := pty.Open() // stands in for the user's terminal
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = userPty.Close(); _ = userTTY.Close() }()
	before, err := getTermios(userTTY.Fd())
	if err != nil {
		t.Fatal(err)
	}
	argv, env := fakeArgv(t, "handoff")
	var out safeBuf
	type result struct {
		res Result
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := Run(context.Background(), Options{
			Argv: argv, Env: env, Handoff: true, Stdin: userTTY, Out: &out,
			Timeout: time.Second, // must stop applying after handoff
			Answers: []Answer{{Re: regexp.MustCompile(`\[OTP Code\]:`), Label: "otp", Max: 1, Secret: true, Value: val(fakeOTP)}},
		})
		done <- result{res, err}
	}()
	waitFor(t, &out, "Welcome")
	time.Sleep(1500 * time.Millisecond) // longer than Timeout: proves the timeout is off after handoff
	if _, err := userPty.Write([]byte("hello\r")); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("Run: %v\n%s", r.err, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the program did not exit after handoff:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "you typed: hello") {
		t.Fatalf("user input should pass through to the program:\n%s", out.String())
	}
	if strings.Contains(out.String(), fakeOTP) {
		t.Fatal("sent secrets should still be masked after handoff")
	}
	after, err := getTermios(userTTY.Fd())
	if err != nil || after.Lflag != before.Lflag || after.Iflag != before.Iflag {
		t.Fatalf("the terminal mode should be restored on exit: before=%#x after=%#x err=%v", before.Lflag, after.Lflag, err)
	}
}

func TestHandoffRequiresTTY(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	argv, env := fakeArgv(t, "handoff")
	_, err = Run(context.Background(), Options{Argv: argv, Env: env, Handoff: true, Stdin: f,
		Answers: []Answer{{Re: regexp.MustCompile(`x`), Label: "x", Value: val("x")}}})
	if !errors.Is(err, ErrNoTTY) {
		t.Fatalf("want ErrNoTTY, got %v", err)
	}
}

func waitFor(t *testing.T, b *safeBuf, s string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(b.String(), s) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %q:\n%s", s, b.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRedactorHoldsOnlyPossibleSecretPrefix(t *testing.T) {
	var out bytes.Buffer
	r := &redactor{w: &out}
	r.add([]byte("424242"))
	r.Write([]byte("Welcome\r\n$ "))
	if out.String() != "Welcome\r\n$ " {
		t.Fatalf("output unrelated to secrets should be written immediately: %q", out.String())
	}
	r.Write([]byte("code 42"))
	if out.String() != "Welcome\r\n$ code " {
		t.Fatalf("a tail that may start a secret should be held back: %q", out.String())
	}
	r.Write([]byte("4242 end"))
	r.flush()
	if got := out.String(); got != "Welcome\r\n$ code "+Mask+" end" {
		t.Fatalf("got %q", got)
	}
}

func TestInheritSizeIgnoresZero(t *testing.T) {
	src, srcTTY, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close(); _ = srcTTY.Close() }()
	dst, dstTTY, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dst.Close(); _ = dstTTY.Close() }()
	_ = pty.Setsize(dst, &pty.Winsize{Rows: 40, Cols: 160})
	_ = pty.Setsize(src, &pty.Winsize{Rows: 0, Cols: 0})
	inheritSize(srcTTY, dst)
	if ws, _ := pty.GetsizeFull(dstTTY); ws.Rows != 40 || ws.Cols != 160 {
		t.Fatalf("0x0 should not overwrite the original size: %+v", ws)
	}
	_ = pty.Setsize(src, &pty.Winsize{Rows: 50, Cols: 200})
	inheritSize(srcTTY, dst)
	if ws, _ := pty.GetsizeFull(dstTTY); ws.Rows != 50 || ws.Cols != 200 {
		t.Fatalf("a valid size should be synced: %+v", ws)
	}
}

func TestHandoffNonZeroExitIsNotAFailure(t *testing.T) {
	userPty, userTTY, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = userPty.Close(); _ = userTTY.Close() }()
	argv, env := fakeArgv(t, "handoff-exit3")
	var out safeBuf
	done := make(chan error, 1)
	var res Result
	go func() {
		var err error
		res, err = Run(context.Background(), Options{Argv: argv, Env: env, Handoff: true, Stdin: userTTY, Out: &out, Timeout: 10 * time.Second,
			Answers: []Answer{{Re: regexp.MustCompile(`\[OTP Code\]:`), Label: "otp", Max: 1, Secret: true, Value: val(fakeOTP)}}})
		done <- err
	}()
	waitFor(t, &out, "Welcome")
	_, _ = userPty.Write([]byte("bye\r"))
	select {
	case err := <-done:
		if err != nil || res.ExitCode != 3 {
			t.Fatalf("a non-zero exit code after handoff should not count as a failure: err=%v exit=%d", err, res.ExitCode)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not exit")
	}
}

func TestReadSecretLineRestoresEchoOnInterrupt(t *testing.T) {
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ptmx.Close(); _ = tty.Close() }()
	argv, env := fakeArgv(t, "readsecret")
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout = tty, tty
	var stderr safeBuf
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ptmx) }()
	waitFor(t, &stderr, "SECRET-PROMPT:")
	if st, _ := getTermios(tty.Fd()); st.Lflag&syscall.ECHO != 0 {
		t.Fatal("echo should be off while reading")
	}
	_ = cmd.Process.Signal(os.Interrupt)
	err = cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 130 {
		t.Fatalf("should exit with 130: %v", err)
	}
	if st, _ := getTermios(tty.Fd()); st.Lflag&syscall.ECHO == 0 {
		t.Fatal("terminal echo was not restored after Ctrl-C")
	}
}

func TestReadSecretLineShowsStars(t *testing.T) {
	for _, c := range []struct {
		name, keys, want, echo string
		err                    error
	}{
		{"typed", "ab\x7fc\u00e9\r", "ac\u00e9", "P:**\b \b**\n", nil},
		{"kill line", "xyz\x15pw\r", "pw", "P:***\b \b\b \b\b \b**\n", nil},
		{"erase on empty", "\x7fq\r", "q", "P:*\n", nil},
		{"control keys", "a\x1bb\r", "ab", "P:**\n", nil},
		{"eof on empty", "\x04", "", "P:\n", io.EOF},
		{"eof after text", "ab\x04c\r", "abc", "P:***\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			ptmx, tty, err := pty.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ptmx.Close(); _ = tty.Close() }()
			go func() { _, _ = io.Copy(io.Discard, ptmx) }()
			var out safeBuf
			type result struct {
				line []byte
				err  error
			}
			got := make(chan result, 1)
			go func() {
				line, err := ReadSecretLine(tty, &out, "P:")
				got <- result{line, err}
			}()
			waitFor(t, &out, "P:")
			_, _ = ptmx.Write([]byte(c.keys))
			select {
			case r := <-got:
				if string(r.line) != c.want || !errors.Is(r.err, c.err) && r.err != c.err {
					t.Fatalf("read %q %v, want %q %v", r.line, r.err, c.want, c.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("read did not return")
			}
			if out.String() != c.echo {
				t.Fatalf("screen %q, want %q", out.String(), c.echo)
			}
			if st, _ := getTermios(tty.Fd()); st.Lflag&syscall.ECHO == 0 || st.Lflag&syscall.ICANON == 0 {
				t.Fatal("the terminal was not restored")
			}
		})
	}
}

func TestReadSecretLineTimeout(t *testing.T) {
	// Not a terminal: a line that arrives in time is returned, silence times out.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	go func() { _, _ = w.WriteString("typed\n") }()
	if got, err := ReadSecretLineTimeout(r, io.Discard, "", 5*time.Second); err != nil || string(got) != "typed" {
		t.Fatalf("a line in time: %q %v", got, err)
	}
	start := time.Now()
	if _, err := ReadSecretLineTimeout(r, io.Discard, "", 100*time.Millisecond); !errors.Is(err, ErrPromptTimeout) || time.Since(start) > 3*time.Second {
		t.Fatalf("silence: %v after %s", err, time.Since(start))
	}

	// A terminal: echo is off while waiting and back on after giving up.
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ptmx.Close(); _ = tty.Close() }()
	argv, env := fakeArgv(t, "readsecret-timeout")
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout = tty, tty
	var stderr, out safeBuf
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(&out, ptmx) }()
	waitFor(t, &stderr, "SECRET-PROMPT:")
	if st, _ := getTermios(tty.Fd()); st.Lflag&syscall.ECHO != 0 {
		t.Fatal("echo should be off while waiting")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the program should go on after the timeout: %v", err)
	}
	waitFor(t, &out, "read returned no input")
	if st, _ := getTermios(tty.Fd()); st.Lflag&syscall.ECHO == 0 {
		t.Fatal("terminal echo was not restored after the timeout")
	}
}

// proxyRun runs a proxy-mode session whose stdin is fed with payload, keeping it open for
// hold after the payload has been written.
func proxyRun(t *testing.T, mode string, payload []byte, hold, timeout time.Duration, answers []Answer) (Result, []byte, string, int, error) {
	t.Helper()
	argv, env := fakeArgv(t, mode)
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = inW.Write(payload)
		time.Sleep(hold)
		_ = inW.Close()
	}()
	var out, log safeBuf
	connects := 0
	res, err := Run(context.Background(), Options{
		Argv: argv, Env: env, Answers: answers, Timeout: timeout,
		Out: &log, ProxyIn: inR, ProxyOut: &out,
		OnConnect: func() { connects++ },
	})
	_ = inR.Close()
	return res, []byte(out.String()), log.String(), connects, err
}

func TestProxyModePassesBinaryStreamAndAnswersTTYPrompts(t *testing.T) {
	payload := []byte("hello\r\n\x03\x04\x1b[31m\xff\x00 end")
	payload = append(payload, bytes.Repeat([]byte{0, 1, 2, '\r', '\n', 0x7f}, 1<<17)...) // ~768 KiB
	answers := []Answer{
		{Re: regexp.MustCompile(`password: $`), Label: "pw", Secret: true, Value: val(fakePassword)},
		{Re: regexp.MustCompile(`Verification code: $`), Label: "otp", Secret: true, Value: val(fakeOTP)},
	}
	// The stream stays open well past the 1s timeout: after connecting, the timeout no longer applies.
	res, out, log, connects, err := proxyRun(t, "proxy", payload, 1500*time.Millisecond, time.Second, answers)
	if err != nil {
		t.Fatalf("%v\nlog: %s", err, log)
	}
	want := append([]byte("SSH-2.0-fake\r\n"), payload...)
	if !bytes.Equal(out, want) {
		t.Fatalf("stream changed: got %d bytes, want %d", len(out), len(want))
	}
	if connects != 1 || res.Answered[0] != 1 || res.Answered[1] != 1 {
		t.Fatalf("connects=%d answered=%v", connects, res.Answered)
	}
	if strings.Contains(log, fakePassword) || strings.Contains(log, fakeOTP) {
		t.Fatalf("secrets leaked into the log: %q", log)
	}
	if !strings.Contains(log, "Authenticated to bastion.") {
		t.Fatalf("stderr of the program should go to Out: %q", log)
	}
}

func TestProxyModeWithoutPrompts(t *testing.T) {
	_, out, _, connects, err := proxyRun(t, "proxy-noprompt", []byte("x"), 0, time.Second, nil)
	if err != nil || string(out) != "SSH-2.0-fake\r\nx" || connects != 1 {
		t.Fatalf("%v %q %d", err, out, connects)
	}
}

func TestProxyModeFailureBeforeConnect(t *testing.T) {
	answers := []Answer{{Re: regexp.MustCompile(`password: $`), Label: "pw", Secret: true, Value: val("wrong")}}
	res, out, _, connects, err := proxyRun(t, "proxy-denied", nil, 0, 5*time.Second, answers)
	if !errors.Is(err, ErrExitStatus) || res.ExitCode != 255 || connects != 0 || len(out) != 0 {
		t.Fatalf("err=%v exit=%d connects=%d out=%q", err, res.ExitCode, connects, out)
	}
	if !strings.Contains(res.Tail, "Permission denied") {
		t.Fatalf("tail should explain the failure: %q", res.Tail)
	}
	// Handoff and proxy mode cannot be combined.
	if _, err := Run(context.Background(), Options{Argv: []string{"true"}, Handoff: true, ProxyOut: io.Discard}); err == nil {
		t.Fatal("handoff + proxy should be rejected")
	}
}

func TestProxyModeCancelAfterConnectIsClean(t *testing.T) {
	argv, env := fakeArgv(t, "proxy-noprompt")
	inR, inW, _ := os.Pipe() // never closed: the connection stays up until ctx ends
	defer func() { _ = inW.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	var out safeBuf
	_, err := Run(ctx, Options{Argv: argv, Env: env, Timeout: 5 * time.Second, ProxyIn: inR, ProxyOut: &out,
		OnConnect: func() { go func() { time.Sleep(100 * time.Millisecond); cancel() }() }})
	if err != nil || !strings.HasPrefix(out.String(), "SSH-2.0-fake") {
		t.Fatalf("cancel after connect should be a clean close: %v %q", err, out.String())
	}
	// Before connecting, cancellation is still an error.
	argv, env = fakeArgv(t, "proxy")
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	if _, err := Run(ctx2, Options{Argv: argv, Env: env, ProxyIn: inR, ProxyOut: &out}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancel before connect: %v", err)
	}
}

// Without answers a handoff waits for the success pattern, then the terminal is the user's.
func TestHandoffOnSuccessWithoutAnswers(t *testing.T) {
	userPty, userTTY, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = userPty.Close(); _ = userTTY.Close() }()
	var out safeBuf
	done := make(chan error, 1)
	go func() {
		_, err := Run(context.Background(), Options{
			Argv:    []string{"sh", "-c", `printf 'starting\n'; sleep 1; printf 'ready> '; read -r l; echo "you typed: $l"`},
			Handoff: true, Stdin: userTTY, Out: &out, Timeout: 10 * time.Second,
			Success: []*regexp.Regexp{regexp.MustCompile(`ready> $`)},
		})
		done <- err
	}()
	waitFor(t, &out, "ready> ")
	if _, err := userPty.Write([]byte("hello\r")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v\n%s", err, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the program did not exit after handoff:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "you typed: hello") {
		t.Fatalf("user input should pass through after the success pattern:\n%s", out.String())
	}
}
