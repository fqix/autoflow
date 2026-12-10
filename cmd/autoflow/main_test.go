package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/config"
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

const batchCLIDoc = `
inventory:
  dev: [a, b]
  prod: [c]
flows:
  one:
    params: {host: {allow_from: dev, allow: [c]}}
    steps: [{run: "echo out-{{.params.host}}"}]
  bad:
    params: {host: {allow_from: dev}}
    steps: [{run: '[ {{.params.host}} != b ]'}]
  two:
    params:
      host: {allow_from: dev}
      mode: {default: x}
    steps: [{run: "true"}]
  multi:
    params:
      a: {default: x}
      b: {default: y}
    steps: [{run: "true"}]
`

func TestExpandTargets(t *testing.T) {
	cfg := mustLoad(t, batchCLIDoc)
	got, err := expandTargets(cfg, "dev, c ,a,,prod")
	if err != nil || strings.Join(got, ",") != "a,b,c" {
		t.Fatalf("got %v %v", got, err)
	}
	if _, err := expandTargets(cfg, " , "); err == nil {
		t.Fatal("空列表应报错")
	}
}

func TestTargetParamInference(t *testing.T) {
	cfg := mustLoad(t, batchCLIDoc)
	for flow, want := range map[string]string{"one": "host", "two": "host"} {
		if got, err := targetParam(cfg.Flows[flow], ""); err != nil || got != want {
			t.Errorf("%s: got %q %v", flow, got, err)
		}
	}
	if _, err := targetParam(cfg.Flows["multi"], ""); err == nil {
		t.Error("多个参数且无 allow_from 时应要求 --target-param")
	}
	if got, err := targetParam(cfg.Flows["multi"], "b"); err != nil || got != "b" {
		t.Errorf("显式指定: %q %v", got, err)
	}
}

func TestCLIBatch(t *testing.T) {
	cfg := writeConfig(t, batchCLIDoc)
	code, out, errs := run("run", "one", "--targets", "dev,c", "--json", "-c", cfg)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, errs)
	}
	var res struct {
		Total   int `json:"total"`
		Results []struct {
			Target, Status, Output string
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("JSON 无效: %v\n%s", err, out)
	}
	if res.Total != 3 || res.Results[2].Target != "c" || !strings.Contains(res.Results[2].Output, "out-c") {
		t.Fatalf("res=%+v", res)
	}
	if code, out, _ := run("run", "bad", "--targets", "dev", "-c", cfg); code != exitFailed || !strings.Contains(out, "| b | ❌ failed") {
		t.Fatalf("有失败目标应退出 1 并在汇总表中标出: %d\n%s", code, out)
	}
	for _, args := range [][]string{
		{"run", "one", "--targets", "zzz"},
		{"run", "one", "--json"},
		{"run", "multi", "--targets", "a"},
		{"run", "one", "--targets", "a", "--parallel", "0"},
		{"run", "one", "--targets", "a", "-p", "host=b"},
	} {
		if code, _, errs := run(append(args, "-c", cfg)...); code != exitUsage {
			t.Errorf("%v: exit %d, want 2\n%s", args, code, errs)
		}
	}
}

func mustLoad(t *testing.T, doc string) *config.Config {
	t.Helper()
	c, err := config.Load(writeConfig(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	return c
}
