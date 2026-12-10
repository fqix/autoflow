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
	case "exit3":
		fmt.Println("bye")
		return 3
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
			t.Fatalf("秘密 %q 泄露到输出/日志", s)
		}
	}
	if !strings.Contains(got, Mask) {
		t.Fatalf("回显应被替换为 %s，实际输出:\n%s", Mask, got)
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
		t.Fatalf("命中 fail 后应立即中止，耗时 %v", d)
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
		t.Fatalf("超时后应杀掉进程组并返回，耗时 %v", d)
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
		t.Fatalf("后台子进程持有 pty 不应阻塞返回，耗时 %v", d)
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
		t.Fatalf("跨 Write 的秘密未被屏蔽: %q", got)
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
		t.Fatalf("没有秘密时不应缓存输出: %q", out.String())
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
		t.Fatalf("handoff 后程序没有结束:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "you typed: hello") {
		t.Fatalf("用户输入应透传给程序:\n%s", out.String())
	}
	if strings.Contains(out.String(), fakeOTP) {
		t.Fatal("handoff 后仍应屏蔽已发送的秘密")
	}
	after, err := getTermios(userTTY.Fd())
	if err != nil || after.Lflag != before.Lflag || after.Iflag != before.Iflag {
		t.Fatalf("退出后终端模式应恢复: before=%#x after=%#x err=%v", before.Lflag, after.Lflag, err)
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
			t.Fatalf("等待 %q 超时:\n%s", s, b.String())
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
		t.Fatalf("与秘密无关的输出应立即写出: %q", out.String())
	}
	r.Write([]byte("code 42"))
	if out.String() != "Welcome\r\n$ code " {
		t.Fatalf("可能是秘密开头的尾部应暂存: %q", out.String())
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
		t.Fatalf("0x0 不应覆盖原尺寸: %+v", ws)
	}
	_ = pty.Setsize(src, &pty.Winsize{Rows: 50, Cols: 200})
	inheritSize(srcTTY, dst)
	if ws, _ := pty.GetsizeFull(dstTTY); ws.Rows != 50 || ws.Cols != 200 {
		t.Fatalf("有效尺寸应同步: %+v", ws)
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
			t.Fatalf("handoff 后的非 0 退出码不应算失败: err=%v exit=%d", err, res.ExitCode)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("没有结束")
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
		t.Fatal("读取时应关闭回显")
	}
	_ = cmd.Process.Signal(os.Interrupt)
	err = cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 130 {
		t.Fatalf("应以 130 退出: %v", err)
	}
	if st, _ := getTermios(tty.Fd()); st.Lflag&syscall.ECHO == 0 {
		t.Fatal("Ctrl-C 后终端回显没有恢复")
	}
}
