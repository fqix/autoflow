package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("AUTOFLOW_FAKE") == "repeat" {
		in := bufio.NewReader(os.Stdin)
		for {
			fmt.Print("Password: ")
			if _, err := in.ReadString('\n'); err != nil {
				os.Exit(1)
			}
		}
	}
	os.Exit(m.Run())
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "autoflow.yaml")
	body = strings.ReplaceAll(body, "$FAKE", os.Args[0])
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := realMain(args, &out, &errb)
	return code, out.String(), errb.String()
}

const cliDoc = `
secrets:
  pw: {env: CLI_PW}
flows:
  ok:
    desc: 总是成功
    params: {host: {allow: [a, b], default: a}}
    check: {run: "false"}
    steps: [{run: "true"}]
  sat:
    check: {run: "true"}
    steps: [{run: "false"}]
  bad:
    steps: [{run: "exit 5"}]
  loop:
    steps:
      - interact:
          run: ["$FAKE", "-test.run=^$"]
          answers: [{expect: 'Password:', send: pw}]
`

func TestCLIExitCodes(t *testing.T) {
	t.Setenv("CLI_PW", "x")
	cfg := writeConfig(t, cliDoc)
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"lint", "-c", cfg}, exitOK},
		{[]string{"list", "-c", cfg}, exitOK},
		{[]string{"run", "sat", "-c", cfg}, exitOK},
		{[]string{"check", "sat", "-c", cfg}, exitOK},
		{[]string{"check", "ok", "-c", cfg}, exitFailed},
		{[]string{"run", "bad", "-c", cfg}, exitFailed},
		{[]string{"run", "ok", "-c", cfg, "-p", "host=zzz"}, exitUsage},
		{[]string{"run", "nope", "-c", cfg}, exitUsage},
		{[]string{"run", "-c", cfg}, exitUsage},
		{[]string{"secrets", "check", "-c", cfg}, exitOK},
		{[]string{"lint", "-c", "/nonexistent/x.yaml"}, exitUsage},
		{[]string{"frobnicate", "-c", cfg}, exitUsage},
		{[]string{"version"}, exitOK},
	}
	for _, c := range cases {
		if code, out, errs := run(c.args...); code != c.want {
			t.Errorf("%v: exit %d, want %d\nstdout:%s\nstderr:%s", c.args, code, c.want, out, errs)
		}
	}
}

func TestCLIRepeatedExitCode(t *testing.T) {
	t.Setenv("CLI_PW", "x")
	t.Setenv("AUTOFLOW_FAKE", "repeat")
	cfg := writeConfig(t, cliDoc)
	if code, _, errs := run("run", "loop", "-c", cfg); code != exitRepeated {
		t.Fatalf("exit %d, want %d\n%s", code, exitRepeated, errs)
	}
}

func TestCLILintFailure(t *testing.T) {
	cfg := writeConfig(t, "flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, send: nope}]}}]}}\n")
	code, _, errs := run("lint", "-c", cfg)
	if code != exitUsage || !strings.Contains(errs, "不存在的 secret") {
		t.Fatalf("exit %d\n%s", code, errs)
	}
}

func TestCLISecretsCheckHidesValue(t *testing.T) {
	t.Setenv("CLI_PW", "hunter2-value")
	cfg := writeConfig(t, cliDoc)
	code, out, errs := run("secrets", "check", "pw", "-c", cfg)
	if code != exitOK || strings.Contains(out+errs, "hunter2-value") || !strings.Contains(out, "长度 13") {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
}

func TestCLIParamFlagAfterPositional(t *testing.T) {
	cfg := writeConfig(t, cliDoc)
	code, _, errs := run("run", "ok", "-p", "host=b", "--dry-run", "-c", cfg)
	if code != exitOK || !strings.Contains(errs, "host=b") {
		t.Fatalf("exit %d\n%s", code, errs)
	}
}
