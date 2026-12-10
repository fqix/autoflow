package term

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// 测试二进制在 AUTOFLOW_FAKE 非空时扮演交互程序（模拟 tsh 等），见 fakeMain。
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
		// 模拟 ssh -f：认证后派生一个继续持有 pty 的后台进程，自己立即退出。
		ask("[OTP Code]: ")
		c := exec.Command("sleep", "5")
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		_ = c.Start()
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
	// pty 默认回显输入，回显里的秘密必须被屏蔽。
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
