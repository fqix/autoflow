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

// fake acts as an interactive program: login checks password and OTP; repeat keeps asking for a password.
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
	for i := range 2 {
		if err := r.Run(context.Background(), "main", nil); err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, e.stderr.String())
		}
	}
	if !e.exists("m") {
		t.Fatal("marker should be created")
	}
	if strings.Count(e.stderr.String(), "already satisfied, skipping") != 1 {
		t.Fatalf("the second ensure should be skipped:\n%s", e.stderr.String())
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
        when: 'reg.arch.out contains "x86"'
      - run: "touch $DIR/no"
        when: 'reg.arch.out contains "arm"'
      - run: "exit 7"
        ignore_error: true
`)
	if err := r.Run(context.Background(), "main", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if !e.exists("yes") || e.exists("no") {
		t.Fatal("when evaluated wrongly")
	}
	if strings.Count(e.stderr.String(), "🔁") != 2 {
		t.Fatalf("should retry 2 times:\n%s", e.stderr.String())
	}
	if !strings.Contains(e.stderr.String(), "failure ignored") {
		t.Fatal("ignore_error had no effect")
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
		t.Fatal("expected a failure")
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
		t.Fatalf("default value: %q", b)
	}
}

func TestDryRunHasNoSideEffects(t *testing.T) {
	e := newEnv(t)
	t.Setenv("TEST_PW", "") // dry-run must not fetch secrets; fetching would fail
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
        when: 'reg.r.out != ""'
`, func(r *Runner) { r.DryRun = true })
	if err := r.Run(context.Background(), "main", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if e.exists("x") || e.exists("y") {
		t.Fatal("dry-run should not run commands")
	}
	if !strings.Contains(e.stderr.String(), "when depends on runtime results") {
		t.Fatalf("in dry-run, a when that refers to an unexecuted step should show ❓:\n%s", e.stderr.String())
	}
	if !strings.Contains(e.stderr.String(), "on /Password:/ -> send secret pw") {
		t.Fatalf("dry-run should show the answer plan:\n%s", e.stderr.String())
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
		t.Fatalf("secret leaked:\n%s", all)
	}
	if !strings.Contains(all, "Logged in as alice") || !strings.Contains(e.stderr.String(), "check passed") {
		t.Fatalf("output:\n%s", all)
	}
	// Second run: the check passes, so the flow is skipped.
	e.stderr.Reset()
	if err := r.Run(context.Background(), "login", nil); err != nil || !strings.Contains(e.stderr.String(), "already satisfied, skipping") {
		t.Fatalf("the second run should be skipped: %v\n%s", err, e.stderr.String())
	}
}

func TestFailPatternNotRetried(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "login")
	t.Setenv("TEST_OTP", "000000") // wrong OTP
	r := e.runner(loginDoc)
	err := r.Run(context.Background(), "login", nil)
	if !errors.Is(err, term.ErrFail) {
		t.Fatalf("want ErrFail, got %v", err)
	}
	if strings.Contains(e.stderr.String(), "🔁") {
		t.Fatalf("a fail-pattern hit must not be retried (it burns OTPs and risks account lockout):\n%s", e.stderr.String())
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
	if err == nil || !strings.Contains(err.Error(), "its check is still not satisfied") {
		t.Fatalf("a check that still fails after the run should be an error: %v", err)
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
		t.Fatalf("a should be satisfied: %v", err)
	}
	if ok, why, err := r.Check(context.Background(), "b", nil); ok || err != nil || !strings.Contains(why, "not_ok") {
		t.Fatalf("b should not be satisfied: %v %s", err, why)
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
		t.Fatalf("the guard should block before any step runs: %v", err)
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
		t.Fatalf("the whole process group should be killed on timeout, took %v", d)
	}
}

func TestNoRetryAfterSecretSent(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "login")
	t.Setenv("TEST_OTP", "000000")
	// No fail pattern: a wrong OTP only makes the program exit non-zero, and it must still not be retried.
	r := e.runner(strings.Replace(loginDoc, "          fail: ['invalid credentials']\n", "", 1))
	err := r.Run(context.Background(), "login", nil)
	if !errors.Is(err, term.ErrExitStatus) {
		t.Fatalf("want ErrExitStatus, got %v", err)
	}
	if strings.Contains(e.stderr.String(), "🔁") || !strings.Contains(e.stderr.String(), "not retrying") {
		t.Fatalf("should not retry after a secret was sent:\n%s", e.stderr.String())
	}
}

const onFailDoc = `
flows:
  main:
    check: {run: "test -f $DIR/never-ok"}
    steps:
      - run: "touch $DIR/a"
      - name: boom
        run: "exit 3"
    on_fail:
      - run: 'printf "%s|%s" {{quote .fail.step}} {{quote .fail.error}} > $DIR/fail'
      - run: "exit 1"
      - run: "touch $DIR/cleanup2"
  ok:
    steps: [{run: "true"}]
    on_fail: [{run: "touch $DIR/should-not"}]
  postcheck:
    check: {run: "test -f $DIR/never"}
    steps: [{run: "true"}]
    on_fail: [{run: "touch $DIR/post-cleanup"}]
  slow:
    steps: [{run: "sleep 5"}]
    on_fail: [{run: "touch $DIR/slow-cleanup"}]
`

func TestOnFailRunsAndKeepsOriginalError(t *testing.T) {
	e := newEnv(t)
	r := e.runner(onFailDoc)
	err := r.Run(context.Background(), "main", nil)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("should return the original error: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "fail"))
	if !strings.HasPrefix(string(b), "2/2 › boom|") || !strings.Contains(string(b), "rc=3") {
		t.Fatalf(".fail.step / .fail.error wrong: %q", b)
	}
	if !e.exists("cleanup2") || !strings.Contains(e.stderr.String(), "cleanup failed, continuing") {
		t.Fatalf("should continue after a single cleanup step fails:\n%s", e.stderr.String())
	}
	if err := r.Run(context.Background(), "ok", nil); err != nil || e.exists("should-not") {
		t.Fatalf("on_fail should not run on success: %v", err)
	}
	if err := r.Run(context.Background(), "postcheck", nil); err == nil || !e.exists("post-cleanup") {
		t.Fatalf("on_fail should also run when the post-run check fails: %v", err)
	}
}

func TestOnFailRunsAfterCancel(t *testing.T) {
	e := newEnv(t)
	r := e.runner(onFailDoc)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	if err := r.Run(ctx, "slow", nil); err == nil {
		t.Fatal("expected a failure")
	}
	if !e.exists("slow-cleanup") {
		t.Fatalf("cleanup should run after Ctrl-C too:\n%s", e.stderr.String())
	}
}

func TestOnFailDryRun(t *testing.T) {
	e := newEnv(t)
	r := e.runner(onFailDoc, func(r *Runner) { r.DryRun = true })
	_ = r.Run(context.Background(), "main", nil)
	if !strings.Contains(e.stderr.String(), "on failure, on_fail runs") || e.exists("a") || e.exists("fail") {
		t.Fatalf("dry-run should only show the on_fail plan:\n%s", e.stderr.String())
	}
}

const sensitiveDoc = `
secrets:
  otp: {env: TEST_OTP}
flows:
  login:
    steps:
      - name: fetch token
        run: "echo TOPSECRET-123; echo noise >&2"
        register: tok
        sensitive: true
      - interact:
          run: ["$FAKE", "-test.run=^$"]
          answers:
            - {expect: 'Password:', send_reg: tok}
            - {expect: 'OTP:', send: otp}
          success: ['Logged in as']
`

func TestSensitiveRegisterSendReg(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "login")
	t.Setenv("WANT_PW", "TOPSECRET-123")
	r := e.runner(sensitiveDoc)
	if err := r.Run(context.Background(), "login", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	all := e.stdout.String() + e.stderr.String()
	if strings.Contains(all, "TOPSECRET-123") || strings.Contains(all, "noise") {
		t.Fatalf("sensitive output leaked:\n%s", all)
	}
	if !strings.Contains(all, "sensitive: output hidden") || !strings.Contains(all, "Logged in as alice") {
		t.Fatalf("output:\n%s", all)
	}
}

func TestBatchRejectsHandoff(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  shell:
    params: {host: {}}
    steps:
      - interact:
          run: [ssh, "{{.params.host}}"]
          answers: [{expect: 'Code', text: x}]
          handoff: true
  wrap:
    params: {host: {}}
    check: {run: "false"}
    steps: [{ensure: {flow: shell2}}]
  shell2:
    check: {run: "false"}
    steps:
      - interact: {run: [x], answers: [{expect: y, text: z}], handoff: true}
`)
	for _, f := range []string{"shell", "wrap"} {
		if _, err := r.Batch(context.Background(), BatchOptions{Flow: f, Param: "host", Targets: []string{"a"}}); !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "handoff") {
			t.Errorf("%s: a flow with a handoff (including via ensure) should be refused in batch: %v", f, err)
		}
	}
}

func TestSensitiveFailureShowsMaskedStderr(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  main:
    steps:
      - run: 'v=$(printf "SECRET%s" VAL); echo "$v"; echo "lookup failed near $v" >&2; exit 2'
        register: tok
        sensitive: true
`)
	err := r.Run(context.Background(), "main", nil)
	all := e.stdout.String() + e.stderr.String()
	if err == nil || !strings.Contains(err.Error(), "stderr: lookup failed near ******") {
		t.Fatalf("a failure should report the masked first stderr line: %v", err)
	}
	if strings.Contains(err.Error()+all, "SECRETVAL") {
		t.Fatalf("sensitive value leaked: %v\n%s", err, all)
	}
}

// A failed step with ignore_error still registers its rc, so later steps can branch on it.
func TestIgnoredFailureIsRegistered(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  main:
    steps:
      - {run: "echo try; exit 3", register: first, ignore_error: true, retry: {times: 1}}
      - {run: "echo fallback rc={{.reg.first.rc}} out={{.reg.first.out}} > $DIR/fb", when: 'reg.first.rc != 0'}
      - {run: "touch $DIR/never", when: 'reg.first.rc == 0'}
`)
	if err := r.Run(context.Background(), "main", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	b, err := os.ReadFile(filepath.Join(e.dir, "fb"))
	if err != nil || strings.TrimSpace(string(b)) != "fallback rc=3 out=try" {
		t.Fatalf("fallback step: %q %v\n%s", b, err, e.stderr.String())
	}
	if e.exists("never") {
		t.Fatal("the success branch must not run")
	}
}

func TestStepEnvAndCwd(t *testing.T) {
	e := newEnv(t)
	t.Setenv("INHERITED", "from-parent")
	t.Setenv("OVERRIDDEN", "old")
	if err := os.Mkdir(filepath.Join(e.dir, "work"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := e.runner(`
vars: {region: eu}
flows:
  f:
    params: {name: {default: web}}
    steps:
      - id: first
        run: 'echo "v=one" >> "$AUTOFLOW_OUTPUT"'
        outputs: [v]
      - name: shell form
        run: 'echo "$APP/$REGION/$PREV/$INHERITED/$OVERRIDDEN" > out1; pwd -P > pwd1'
        env: {APP: "{{.params.name}}", REGION: "{{.vars.region}}", PREV: "{{.steps.first.outputs.v}}", OVERRIDDEN: new}
        cwd: $DIR/work
      - name: argv form with outputs
        id: second
        run: [/bin/sh, -c, 'echo "k=$APP" >> "$AUTOFLOW_OUTPUT"']
        env: {APP: "a b"}
        outputs: [k]
      - name: sensitive
        run: [/bin/sh, -c, 'printf %s "$TOKEN_NAME"; pwd -P > pwd2']
        env: {TOKEN_NAME: t-1}
        cwd: $DIR/work
        register: tok
        sensitive: true
      - name: pty
        interact:
          run: [/bin/sh, -c, 'printf "Token: "; read x; echo "$x/$APP/{{.steps.second.outputs.k}}" > out3; pwd -P > pwd3']
          answers: [{expect: 'Token: ', send_reg: tok}]
        env: {APP: pty-app}
        cwd: $DIR/work
      - name: untouched
        run: 'echo "[$APP]" > $DIR/out4; pwd -P > $DIR/pwd4'
`)
	if err := r.Run(context.Background(), "f", nil); err != nil {
		t.Fatalf("run: %v\n%s", err, e.stderr.String())
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(e.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	work, err := filepath.EvalSymlinks(filepath.Join(e.dir, "work"))
	if err != nil {
		t.Fatal(err)
	}
	if got := read("work/out1"); got != "web/eu/one/from-parent/new" {
		t.Errorf("shell form env = %q", got)
	}
	if got := read("work/out3"); got != "t-1/pty-app/a b" {
		t.Errorf("interact env = %q", got)
	}
	for _, f := range []string{"work/pwd1", "work/pwd2", "work/pwd3"} {
		if got := read(f); got != work {
			t.Errorf("%s = %q, want %q", f, got, work)
		}
	}
	// A step without env / cwd sees neither: they do not leak from one step to the next.
	if got := read("out4"); got != "[]" {
		t.Errorf("env leaked into a later step: %q", got)
	}
	here, _ := os.Getwd()
	if here, _ = filepath.EvalSymlinks(here); read("pwd4") != here {
		t.Errorf("cwd leaked into a later step: %q, want %q", read("pwd4"), here)
	}
}

func TestStepCwdMissingFails(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  f:
    steps: [{run: "touch $DIR/ran", cwd: $DIR/nope}]
`)
	err := r.Run(context.Background(), "f", nil)
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("want a chdir error naming the directory, got %v", err)
	}
	if e.exists("ran") {
		t.Fatal("the command must not run outside its cwd")
	}
}

func TestStepEnvDryRun(t *testing.T) {
	e := newEnv(t)
	t.Setenv("HOME", e.dir)
	r := e.runner(`
flows:
  f:
    params: {name: {default: web}}
    steps:
      - {run: "touch $DIR/ran", env: {B: "2", A: "{{.params.name}}", PW: '{{env "TEST_PW"}}', P2: '{{ printf "%s" (env "TEST_PW") }}'}, cwd: "~/src"}
`, func(r *Runner) { r.DryRun = true })
	if err := r.Run(context.Background(), "f", nil); err != nil {
		t.Fatal(err)
	}
	log := e.stderr.String()
	if !strings.Contains(log, "env: A=web B=2 P2=‹from environment› PW=‹from environment›") || !strings.Contains(log, "cwd: "+filepath.Join(e.dir, "src")) {
		t.Fatalf("dry-run should show env and cwd:\n%s", log)
	}
	// A value taken from the environment may be a credential passed on under another name.
	if strings.Contains(log, "pw-123") {
		t.Fatalf("dry-run printed a value read from the environment:\n%s", log)
	}
	if e.exists("ran") {
		t.Fatal("dry-run ran the step")
	}
}

// An interact step without answers waits for its success pattern: it passes when the
// program prints it, and fails when the program ends without it.
func TestInteractWithoutAnswers(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  ok:
    steps:
      - interact: {run: [sh, -c, 'echo booting; echo "listening on :8080"'], success: ['listening on']}
  never:
    steps:
      - interact: {run: [sh, -c, 'echo booting'], success: ['listening on']}
`)
	if err := r.Run(context.Background(), "ok", nil); err != nil {
		t.Fatalf("ok: %v\n%s", err, e.stderr.String())
	}
	if err := r.Run(context.Background(), "never", nil); !errors.Is(err, term.ErrNoSuccess) {
		t.Fatalf("never: want ErrNoSuccess, got %v", err)
	}
}

// when is an expression in all three places: steps in order, on_fail (which can read fail)
// and dry-run, which evaluates what it can and leaves what reads results open.
func TestWhenExpressions(t *testing.T) {
	doc := `
flows:
  seq:
    params: {mode: {default: fast}}
    steps:
      - {id: a, run: "true", register: ra}
      - {run: "touch $DIR/fast", when: 'params.mode == "fast" && reg.ra.rc == 0 && steps.a.outcome == "success"'}
      - {run: "touch $DIR/slow", when: 'params.mode != "fast"'}
      - {run: "exit 3", register: rb, when: 'false'}
      - {run: "touch $DIR/after-skip", when: 'reg.rb.rc == 0'}
    on_fail:
      - {run: "touch $DIR/cleanup", when: 'fail.error contains "has not been set"'}
      - {run: "touch $DIR/other", when: 'fail.step == "nothing"'}
`
	e := newEnv(t)
	err := e.runner(doc).Run(context.Background(), "seq", nil)
	if err == nil || !strings.Contains(err.Error(), `register "rb" has not been set`) {
		t.Fatalf("a when that reads the register of a skipped step must fail: %v\n%s", err, e.stderr.String())
	}
	if !e.exists("fast") || e.exists("slow") || e.exists("after-skip") {
		t.Fatalf("when evaluated wrongly:\n%s", e.stderr.String())
	}
	if !e.exists("cleanup") || e.exists("other") {
		t.Fatalf("on_fail when evaluated wrongly:\n%s", e.stderr.String())
	}

	e = newEnv(t)
	if err := e.runner(doc, func(r *Runner) { r.DryRun = true }).Run(context.Background(), "seq", map[string]string{"mode": "slow"}); err != nil {
		t.Fatal(err)
	}
	log := e.stderr.String()
	for _, want := range []string{
		"❓ 2/5 › run touch", // reads reg and steps: unknown in dry-run
		"⏳ 3/5 › run touch", // params only: evaluated
		"⏩ 4/5 › run exit 3 (when is false)",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("dry-run lacks %q:\n%s", want, log)
		}
	}
}

// With several problems in a map (params given or declared, ensure params), the one reported
// is the same on every run: the first by name.
func TestRunErrorsAreStable(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  target:
    params: {x: {}, y: {}}
    check: {run: "true"}
    steps: [{run: "true"}]
  main:
    params: {b: {required: true}, a: {required: true}}
    steps: [{run: "true"}]
  ens:
    steps:
      - {run: "true", register: r, when: "false"}
      - ensure: {flow: target, params: {y: "{{.reg.r.out}}", x: "{{.reg.r.out}}"}}
`)
	ctx := context.Background()
	for _, c := range []struct {
		flow   string
		params map[string]string
		want   string
	}{
		{"main", nil, "missing required parameter a "},
		{"main", map[string]string{"z": "1", "y": "1"}, `no parameter "y"`},
		{"ens", nil, "ensure.params.x:"},
	} {
		for range 30 {
			err := r.Run(ctx, c.flow, c.params)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s %v: want an error with %q, got %v", c.flow, c.params, c.want, err)
			}
		}
	}
}
