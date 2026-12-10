package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/keep"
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

func TestCLIKeepOnceStatusAndLock(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, `
flows:
  sess:
    check: {run: "test -f `+dir+`/ok"}
    steps: [{run: "touch `+dir+`/ok"}]
keep: [{flow: sess}]
`)
	state := filepath.Join(dir, "state", "keep.json")
	if code, _, errs := run("status", "--state", state); code != exitFailed || !strings.Contains(errs, "还没运行过") {
		t.Fatalf("没有状态时: %d %s", code, errs)
	}
	code, out, errs := run("keep", "--once", "-c", cfg, "--state", state)
	if code != exitOK || !strings.Contains(out, "| sess | ✅ renewed |") || !strings.Contains(out, "未运行") {
		t.Fatalf("keep --once: %d\nstdout:%s\nstderr:%s", code, out, errs)
	}
	if code, out, _ := run("status", "--state", state, "--json"); code != exitOK || !strings.Contains(out, `"running": false`) {
		t.Fatalf("status --json: %d %s", code, out)
	}
	unlock, err := keep.Lock(state)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if code, _, errs := run("keep", "--once", "-c", cfg, "--state", state); code != exitFailed || !strings.Contains(errs, "已有 autoflow keep 在运行") {
		t.Fatalf("持有锁时应拒绝第二个 keep: %d %s", code, errs)
	}
	if _, out, _ := run("status", "--state", state); !strings.Contains(out, "运行中") {
		t.Fatalf("持有锁时 status 应显示运行中:\n%s", out)
	}
	if code, out, _ := run("keep", "--reset", "-c", cfg, "--state", state); code != exitOK || !strings.Contains(out, "已通知运行中") {
		t.Fatalf("运行中 --reset 应写标记: %d %s", code, out)
	}
	if _, err := os.Stat(keep.ResetMarker(state)); err != nil {
		t.Fatalf("重置标记未写入: %v", err)
	}
	if code, _, errs := run("keep", "-c", cfg, "--state", state); code != exitOK || !strings.Contains(errs, "本进程退出") {
		t.Fatalf("常驻模式遇到已有实例应正常退出（避免 launchd 反复拉起）: %d %s", code, errs)
	}
	noKeep := writeConfig(t, "flows: {a: {steps: [{run: x}]}}\n")
	if code, _, errs := run("keep", "--once", "-c", noKeep, "--state", filepath.Join(dir, "other.json")); code != exitUsage || !strings.Contains(errs, "没有 keep 条目") {
		t.Fatalf("无 keep 条目: %d %s", code, errs)
	}
}

func TestCLILaunchd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := writeConfig(t, "flows: {a: {check: {run: x}, steps: [{run: x}]}}\nkeep: [{flow: a}]\n")
	state := filepath.Join(home, "state.json")
	code, out, errs := run("launchd", "print", "-c", cfg, "--state", state)
	if code != exitOK || !strings.Contains(out, keep.Label) || !strings.Contains(out, cfg) {
		t.Fatalf("print: %d %s %s", code, out, errs)
	}
	code, out, _ = run("launchd", "install", "-c", cfg, "--state", state)
	plist := keep.DefaultPlistPath(home)
	if _, err := os.Stat(plist); code != exitOK || err != nil || !strings.Contains(out, "launchctl bootstrap") {
		t.Fatalf("install: %d %v\n%s", code, err, out)
	}
	if code, out, _ := run("launchd", "install", "-c", cfg, "--state", state); code != exitOK || !strings.Contains(out, "已是最新") {
		t.Fatalf("重复 install: %d %s", code, out)
	}
	if code, _, _ := run("launchd", "uninstall"); code != exitOK {
		t.Fatal("uninstall")
	}
	if _, err := os.Stat(plist); !os.IsNotExist(err) {
		t.Fatal("uninstall 后 plist 应被删除")
	}
	if code, _, _ := run("launchd", "frob"); code != exitUsage {
		t.Fatal("未知操作应退出 2")
	}
}

func newTestKeychain(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("keychain tests need macOS")
	}
	kc := filepath.Join(t.TempDir(), "cli.keychain-db")
	for _, args := range [][]string{{"create-keychain", "-p", "pw", kc}, {"set-keychain-settings", kc}, {"unlock-keychain", "-p", "pw", kc}} {
		if out, err := exec.Command("security", args...).CombinedOutput(); err != nil {
			t.Fatalf("security %v: %v\n%s", args, err, out)
		}
	}
	t.Cleanup(func() { _ = exec.Command("security", "delete-keychain", kc).Run() })
	return kc
}

func withStdin(t *testing.T, content string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	old := otpStdin
	otpStdin = f
	t.Cleanup(func() { otpStdin = old; _ = f.Close() })
}

const cliSeed = "JBSWY3DPEHPK3PXP"

func TestCLIOTPLifecycle(t *testing.T) {
	kc := newTestKeychain(t)
	withStdin(t, "otpauth://totp/Teleport:alice?secret="+cliSeed+"&issuer=Teleport\n")
	code, out, errs := run("otp", "add", "teleport", "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "已保存 teleport（Teleport / alice") || !strings.Contains(out, "当前验证码") {
		t.Fatalf("add: %d\n%s%s", code, out, errs)
	}
	if strings.Contains(out+errs, cliSeed) {
		t.Fatal("输出里不能出现密钥")
	}
	withStdin(t, "jbsw y3dp ehpk 3pxp\n")
	if code, _, errs := run("otp", "add", "teleport", "--keychain", kc); code != exitFailed || !strings.Contains(errs, "已存在") {
		t.Fatalf("重复添加应失败: %d %s", code, errs)
	}
	withStdin(t, "jbsw y3dp ehpk 3pxp\n")
	if code, _, errs := run("otp", "add", "vpn", "--keychain", kc, "--issuer", "VPN", "--digits", "8"); code != exitOK {
		t.Fatalf("裸密钥: %d %s", code, errs)
	}
	code, out, _ = run("otp", "list", "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "| teleport | Teleport | alice | SHA1 | 6 | 30s |") || !strings.Contains(out, "| vpn | VPN | - | SHA1 | 8 | 30s |") && !strings.Contains(out, "| vpn | VPN |  | SHA1 | 8 | 30s |") {
		t.Fatalf("list:\n%s", out)
	}
	code, out, errs = run("otp", "code", "vpn", "--keychain", kc)
	if code != exitOK || len(strings.TrimSpace(out)) != 8 || !strings.Contains(errs, "剩余") {
		t.Fatalf("code: %d %q %s", code, out, errs)
	}
	if code, _, errs := run("otp", "rm", "vpn", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "--yes") {
		t.Fatalf("没有 --yes 应拒绝删除: %d %s", code, errs)
	}
	if code, _, _ := run("otp", "rm", "vpn", "--keychain", kc, "--yes"); code != exitOK {
		t.Fatal("rm --yes")
	}
	if code, _, _ := run("otp", "code", "vpn", "--keychain", kc); code != exitUsage {
		t.Fatal("删除后 code 应报不存在")
	}
	withStdin(t, "otpauth://hotp/x?secret="+cliSeed+"&counter=1\n")
	if code, _, errs := run("otp", "add", "h", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "只支持 totp") {
		t.Fatalf("hotp 应拒绝: %d %s", code, errs)
	}
	withStdin(t, "otpauth://totp/x?secret="+cliSeed+"\n")
	if code, _, errs := run("otp", "add", "x", "--keychain", kc, "--digits", "8"); code != exitUsage || !strings.Contains(errs, "只用于裸") {
		t.Fatalf("URI 与参数选项同时使用应拒绝: %d %s", code, errs)
	}
	if code, _, _ := run("otp", "add", "9bad", "--keychain", kc); code != exitUsage {
		t.Fatal("非法名字应拒绝")
	}
}

func TestCLIOTPImportCotp(t *testing.T) {
	kc := newTestKeychain(t)
	bin := t.TempDir()
	// Fake cotp: checks the master password from stdin and writes an otp-uri export to --path.
	// The URIs are assembled at runtime so no literal otpauth secret sits in the source.
	const seedB = "GEZDGNBVGY3TQOJQ"
	uri := func(label, seed, issuer string) string {
		return "otpauth://totp/" + label + "?" + "secret=" + seed + "&issuer=" + issuer
	}
	items := `{"items":["` + strings.Join([]string{
		uri("Teleport:alice", cliSeed, "Teleport"), uri("JumpServer:alice", seedB, "JumpServer"),
		uri("GitHub:a", cliSeed, "GitHub"), uri("GitHub:b", seedB, "GitHub"),
	}, `","`) + `"]}`
	fakeCotp := `#!/bin/sh
read -r pw
[ "$pw" = "master-pw" ] || { echo "wrong password" >&2; exit 1; }
while [ $# -gt 0 ]; do [ "$1" = "--path" ] && out="$2"; shift; done
printf '%s' '` + items + `' > "$out"
`
	// Fake security: answers the cotp master lookup, defers everything else to the real tool.
	fakeSecurity := `#!/bin/sh
if [ "$1" = "find-generic-password" ] && [ "$3" = "fake-master" ]; then echo master-pw; exit 0; fi
exec /usr/bin/security "$@"
`
	for name, body := range map[string]string{"cotp": fakeCotp, "security": fakeSecurity} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	code, out, errs := run("otp", "import-cotp", "--keychain", kc, "--cotp-master", "fake-master", "--dry-run")
	if code != exitOK || strings.Count(out, "将导入") != 4 || !strings.Contains(out, "github-a ← GitHub / a") || !strings.Contains(out, "teleport ← Teleport / alice") {
		t.Fatalf("dry-run: %d\n%s%s", code, out, errs)
	}
	if _, out, _ := run("otp", "list", "--keychain", kc); !strings.Contains(out, "还没有") {
		t.Fatal("dry-run 不应写入")
	}
	code, out, errs = run("otp", "import-cotp", "--keychain", kc, "--cotp-master", "fake-master", "--issuer", "t*")
	if code != exitOK || strings.Count(out, "已导入") != 1 || !strings.Contains(out, "teleport") {
		t.Fatalf("--issuer 过滤: %d\n%s%s", code, out, errs)
	}
	code, out, _ = run("otp", "import-cotp", "--keychain", kc, "--cotp-master", "fake-master")
	if code != exitFailed || !strings.Contains(out, "已存在") || strings.Count(out, "已导入") != 3 {
		t.Fatalf("已存在的账号不覆盖，其余照常导入: %d\n%s", code, out)
	}
	if strings.Contains(out, cliSeed) || strings.Contains(out, seedB) {
		t.Fatal("输出里不能出现密钥")
	}
}
