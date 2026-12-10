package flow

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("AUTOFLOW_FAKE"); mode != "" {
		os.Exit(fake(mode))
	}
	os.Exit(m.Run())
}

// fake 扮演交互程序：login 校验密码和 OTP；repeat 反复问密码。
func fake(mode string) int {
	in := bufio.NewReader(os.Stdin)
	ask := func(p string) string {
		fmt.Print(p)
		l, _ := in.ReadString('\n')
		return strings.TrimRight(l, "\r\n")
	}
	switch mode {
	case "login":
		pw, otp := ask("Password: "), ask("OTP: ")
		if pw != os.Getenv("WANT_PW") || otp != os.Getenv("WANT_OTP") {
			fmt.Println("invalid credentials")
			return 1
		}
		fmt.Println("Logged in as alice")
		return 0
	case "repeat":
		for {
			ask("Password: ")
		}
	}
	return 99
}

type env struct {
	t      *testing.T
	dir    string
	stdout bytes.Buffer
	stderr bytes.Buffer
}

func newEnv(t *testing.T) *env {
	t.Setenv("WANT_PW", "pw-123")
	t.Setenv("WANT_OTP", "777888")
	t.Setenv("TEST_PW", "pw-123")
	t.Setenv("TEST_OTP", "777888")
	return &env{t: t, dir: t.TempDir()}
}

func (e *env) runner(doc string, mutate ...func(*Runner)) *Runner {
	e.t.Helper()
	doc = strings.ReplaceAll(doc, "$DIR", e.dir)
	doc = strings.ReplaceAll(doc, "$FAKE", os.Args[0])
	cfg, err := config.Parse([]byte(doc), "test")
	if err != nil {
		e.t.Fatal(err)
	}
	if errs := config.Lint(cfg); len(errs) > 0 {
		e.t.Fatalf("lint: %v", errs)
	}
	r := &Runner{Cfg: cfg, Secrets: secret.NewResolver(cfg.Secrets), Exec: secret.ExecRunner, Stdout: &e.stdout, Stderr: &e.stderr}
	for _, m := range mutate {
		m(r)
	}
	return r
}

func (e *env) exists(name string) bool {
	_, err := os.Stat(filepath.Join(e.dir, name))
	return err == nil
}

func TestEnsureSkipsWhenSatisfied(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  marker:
    check: {run: "test -f $DIR/m"}
    steps: [{run: "touch $DIR/m"}]
  main:
    steps:
      - ensure: marker
      - run: "echo main >> $DIR/log"
`)
	for i := 0; i < 2; i++ {
		if err := r.Run(context.Background(), "main", nil); err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, e.stderr.String())
		}
	}
	if !e.exists("m") {
		t.Fatal("marker 应被创建")
	}
	if strings.Count(e.stderr.String(), "已满足，跳过") != 1 {
		t.Fatalf("第二次 ensure 应跳过:\n%s", e.stderr.String())
	}
}

func TestRetryWhenRegister(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  main:
    steps:
      - name: flaky
        run: 'n=$(cat $DIR/n 2>/dev/null || echo 0); n=$((n+1)); echo $n > $DIR/n; [ $n -ge 3 ]'
        retry: {times: 2, delay: 10ms}
      - run: "echo x86_64"
        register: arch
      - run: "touch $DIR/yes"
        when: '{{contains .reg.arch.out "x86"}}'
      - run: "touch $DIR/no"
        when: '{{contains .reg.arch.out "arm"}}'
      - run: "exit 7"
        ignore_error: true
`)
	if err := r.Run(context.Background(), "main", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if !e.exists("yes") || e.exists("no") {
		t.Fatal("when 判断错误")
	}
	if strings.Count(e.stderr.String(), "🔁") != 2 {
		t.Fatalf("应重试 2 次:\n%s", e.stderr.String())
	}
	if !strings.Contains(e.stderr.String(), "失败已忽略") {
		t.Fatal("ignore_error 未生效")
	}
}

func TestRetryExhausted(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  main:
    steps: [{run: "false", retry: {times: 1, delay: 1ms}}]
`)
	if err := r.Run(context.Background(), "main", nil); err == nil {
		t.Fatal("应失败")
	}
}

func TestParams(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  main:
    params:
      host: {allow: [a, b], default: a}
      need: {required: true}
    steps: [{run: "echo {{.params.host}} {{.params.need}} > $DIR/p"}]
`)
	ctx := context.Background()
	for name, p := range map[string]map[string]string{
		"missing required": {"host": "a"},
		"not allowed":      {"host": "c", "need": "x"},
		"unknown":          {"need": "x", "zzz": "1"},
	} {
		if err := r.Run(ctx, "main", p); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: want ErrUsage, got %v", name, err)
		}
	}
	if err := r.Run(ctx, "main", map[string]string{"need": "x"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "p"))
	if strings.TrimSpace(string(b)) != "a x" {
		t.Fatalf("默认值: %q", b)
	}
}

func TestDryRunHasNoSideEffects(t *testing.T) {
	e := newEnv(t)
	t.Setenv("TEST_PW", "") // dry-run 不应取秘密，取了就会失败
	r := e.runner(`
secrets:
  pw: {env: TEST_PW}
flows:
  main:
    check: {run: "false"}
    steps:
      - run: "touch $DIR/x"
        register: r
      - interact:
          run: ["$FAKE", "-test.run=^$"]
          answers: [{expect: 'Password:', send: pw}]
      - run: "touch $DIR/y"
        when: '{{.reg.r.out}}'
`, func(r *Runner) { r.DryRun = true })
	if err := r.Run(context.Background(), "main", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if e.exists("x") || e.exists("y") {
		t.Fatal("dry-run 不应执行命令")
	}
	if !strings.Contains(e.stderr.String(), "when 依赖运行时结果") {
		t.Fatalf("dry-run 中引用未执行 step 的 when 应显示 ❓:\n%s", e.stderr.String())
	}
	if !strings.Contains(e.stderr.String(), "遇到 /Password:/ → 发送 secret pw") {
		t.Fatalf("dry-run 应展示应答计划:\n%s", e.stderr.String())
	}
}

const loginDoc = `
secrets:
  pw: {env: TEST_PW}
  otp: {env: TEST_OTP}
flows:
  login:
    check: {run: "test -f $DIR/session"}
    steps:
      - interact:
          run: ["$FAKE", "-test.run=^$"]
          answers:
            - {expect: 'Password:', send: pw}
            - {expect: 'OTP:', send: otp}
          success: ['Logged in as']
          fail: ['invalid credentials']
        retry: {times: 2, delay: 1ms}
      - run: "touch $DIR/session"
`

func TestInteractLogin(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "login")
	r := e.runner(loginDoc)
	if err := r.Run(context.Background(), "login", nil); err != nil {
		t.Fatalf("%v\nstderr:\n%s\nstdout:\n%s", err, e.stderr.String(), e.stdout.String())
	}
	all := e.stdout.String() + e.stderr.String()
	if strings.Contains(all, "pw-123") || strings.Contains(all, "777888") {
		t.Fatalf("秘密泄露:\n%s", all)
	}
	if !strings.Contains(all, "Logged in as alice") || !strings.Contains(e.stderr.String(), "check 通过") {
		t.Fatalf("输出:\n%s", all)
	}
	// 第二次运行：check 已满足，直接跳过。
	e.stderr.Reset()
	if err := r.Run(context.Background(), "login", nil); err != nil || !strings.Contains(e.stderr.String(), "已满足，跳过") {
		t.Fatalf("第二次应跳过: %v\n%s", err, e.stderr.String())
	}
}

func TestFailPatternNotRetried(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "login")
	t.Setenv("TEST_OTP", "000000") // 错误的 OTP
	r := e.runner(loginDoc)
	err := r.Run(context.Background(), "login", nil)
	if !errors.Is(err, term.ErrFail) {
		t.Fatalf("want ErrFail, got %v", err)
	}
	if strings.Contains(e.stderr.String(), "🔁") {
		t.Fatalf("命中 fail 规则不应重试（会多消耗 OTP、增加锁号风险）:\n%s", e.stderr.String())
	}
}

func TestRepeatedPromptNotRetried(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "repeat")
	r := e.runner(loginDoc)
	err := r.Run(context.Background(), "login", nil)
	if !errors.Is(err, term.ErrRepeated) || strings.Contains(e.stderr.String(), "🔁") {
		t.Fatalf("want ErrRepeated without retry, got %v\n%s", err, e.stderr.String())
	}
}

func TestPostCheckMustPass(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  main:
    check: {run: "test -f $DIR/never"}
    steps: [{run: "true"}]
`)
	err := r.Run(context.Background(), "main", nil)
	if err == nil || !strings.Contains(err.Error(), "check 仍未满足") {
		t.Fatalf("执行后 check 不通过应报错: %v", err)
	}
}

func TestCheckOkNotOk(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  a:
    check: {run: "echo 'Valid until: tomorrow'", ok: 'Valid until', not_ok: EXPIRED}
    steps: [{run: "true"}]
  b:
    check: {run: "echo 'Valid until: [EXPIRED]'", ok: 'Valid until', not_ok: EXPIRED}
    steps: [{run: "true"}]
`)
	if ok, _, err := r.Check(context.Background(), "a", nil); !ok || err != nil {
		t.Fatalf("a 应满足: %v", err)
	}
	if ok, why, err := r.Check(context.Background(), "b", nil); ok || err != nil || !strings.Contains(why, "not_ok") {
		t.Fatalf("b 应不满足: %v %s", err, why)
	}
}

func TestGuardBlocksBeforeSteps(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  main:
    params: {host: {allow: [jms]}}
    guards: [{ssh_direct: "{{.params.host}}"}]
    steps: [{run: "touch $DIR/ran"}]
`, func(r *Runner) {
		r.Exec = func(context.Context, []byte, string, ...string) ([]byte, error) {
			return []byte("hostname jms.example.com\nport 2222\nproxyjump bastion\n"), nil
		}
	})
	err := r.Run(context.Background(), "main", nil)
	if err == nil || !strings.Contains(err.Error(), "proxyjump") || e.exists("ran") {
		t.Fatalf("guard 应在执行任何 step 前拦截: %v", err)
	}
}

func TestRunTimeoutKillsGrandchildren(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  main:
    steps: [{run: "sleep 30; echo late", timeout: 300ms}]
`)
	start := time.Now()
	err := r.Run(context.Background(), "main", nil)
	if !errors.Is(err, term.ErrTimeout) {
		t.Fatalf("want ErrTimeout, got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("超时后应杀掉整个进程组，实际耗时 %v", d)
	}
}

func TestNoRetryAfterSecretSent(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "login")
	t.Setenv("TEST_OTP", "000000")
	// 没有 fail 规则：错误的 OTP 只会让程序以非 0 退出，仍然不能重试。
	r := e.runner(strings.Replace(loginDoc, "          fail: ['invalid credentials']\n", "", 1))
	err := r.Run(context.Background(), "login", nil)
	if !errors.Is(err, term.ErrExitStatus) {
		t.Fatalf("want ErrExitStatus, got %v", err)
	}
	if strings.Contains(e.stderr.String(), "🔁") || !strings.Contains(e.stderr.String(), "不再重试") {
		t.Fatalf("已发送秘密后不应重试:\n%s", e.stderr.String())
	}
}
