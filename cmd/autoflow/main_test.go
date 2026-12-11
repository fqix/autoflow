package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// squash collapses runs of whitespace, so table rows can be matched whatever the column padding.
func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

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
    desc: always succeeds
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
	if code != exitUsage || !strings.Contains(errs, "refers to unknown secret") {
		t.Fatalf("exit %d\n%s", code, errs)
	}
}

func TestCLISecretsCheckHidesValue(t *testing.T) {
	t.Setenv("CLI_PW", "hunter2-value")
	cfg := writeConfig(t, cliDoc)
	code, out, errs := run("secrets", "check", "pw", "-c", cfg)
	if code != exitOK || strings.Contains(out+errs, "hunter2-value") || !strings.Contains(out, ", length 13") {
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
		t.Fatal("an empty list should be an error")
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
		t.Error("multiple params without allow_from should require --target-param")
	}
	if got, err := targetParam(cfg.Flows["multi"], "b"); err != nil || got != "b" {
		t.Errorf("explicit: %q %v", got, err)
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
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if res.Total != 3 || res.Results[2].Target != "c" || !strings.Contains(res.Results[2].Output, "out-c") {
		t.Fatalf("res=%+v", res)
	}
	if code, out, _ := run("run", "bad", "--targets", "dev", "-c", cfg); code != exitFailed || !strings.Contains(squash(out), "| b | ❌ failed") {
		t.Fatalf("a failed target should exit 1 and be marked in the summary table: %d\n%s", code, out)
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
	if code, _, errs := run("status", "--state", state); code != exitFailed || !strings.Contains(errs, "autoflow keep has not run yet") {
		t.Fatalf("without state: %d %s", code, errs)
	}
	code, out, errs := run("keep", "--once", "-c", cfg, "--state", state)
	if code != exitOK || !strings.Contains(squash(out), "| sess | ✅ renewed |") || !strings.Contains(out, "autoflow keep is not running") {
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
	if code, _, errs := run("keep", "--once", "-c", cfg, "--state", state); code != exitFailed || !strings.Contains(errs, "another autoflow keep is already running") {
		t.Fatalf("a second keep should be refused while the lock is held: %d %s", code, errs)
	}
	if _, out, _ := run("status", "--state", state); !strings.Contains(out, "autoflow keep is running (pid") {
		t.Fatalf("status should report running while the lock is held:\n%s", out)
	}
	if code, out, _ := run("keep", "--reset", "-c", cfg, "--state", state); code != exitOK || !strings.Contains(out, "asked the running autoflow keep") {
		t.Fatalf("--reset while running should write the marker: %d %s", code, out)
	}
	if _, err := os.Stat(keep.ResetMarker(state)); err != nil {
		t.Fatalf("reset marker not written: %v", err)
	}
	if code, _, errs := run("keep", "-c", cfg, "--state", state); code != exitOK || !strings.Contains(errs, "- exiting") {
		t.Fatalf("daemon mode should exit cleanly when another instance runs (so launchd does not relaunch it in a loop): %d %s", code, errs)
	}
	noKeep := writeConfig(t, "flows: {a: {steps: [{run: x}]}}\n")
	if code, _, errs := run("keep", "--once", "-c", noKeep, "--state", filepath.Join(dir, "other.json")); code != exitUsage || !strings.Contains(errs, "the config has no keep entries") {
		t.Fatalf("no keep entries: %d %s", code, errs)
	}
}

// TestCLIService covers both service backends through cmdService, and the launchd alias
// for the platform the tests run on.
func TestCLIService(t *testing.T) {
	cfg := writeConfig(t, "flows: {a: {check: {run: x}, steps: [{run: x}]}}\nkeep: [{flow: a}]\n")
	for _, c := range []struct {
		goos, marker, loadHint string
		path                   func(home string) string
	}{
		{"darwin", keep.Label, "launchctl bootstrap", keep.DefaultPlistPath},
		{"linux", "[Service]", "systemctl --user daemon-reload", keep.DefaultUnitPath},
	} {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", "")
		state := filepath.Join(home, "state.json")
		svc := func(args ...string) (int, string, string) {
			var out, errs bytes.Buffer
			o, err := parse("service", append(args, "-c", cfg, "--state", state), &errs)
			if err != nil {
				return exitUsage, "", errs.String()
			}
			return cmdService(o, c.goos, &out, &errs), out.String(), errs.String()
		}
		code, out, errs := svc("print")
		if code != exitOK || !strings.Contains(out, c.marker) || !strings.Contains(out, cfg) {
			t.Fatalf("%s print: %d %s %s", c.goos, code, out, errs)
		}
		code, out, _ = svc("install")
		path := c.path(home)
		if _, err := os.Stat(path); code != exitOK || err != nil || !strings.Contains(out, c.loadHint) {
			t.Fatalf("%s install: %d %v\n%s", c.goos, code, err, out)
		}
		if code, out, _ := svc("install"); code != exitOK || !strings.Contains(out, "is already up to date") {
			t.Fatalf("%s repeated install: %d %s", c.goos, code, out)
		}
		if code, _, _ := svc("uninstall"); code != exitOK {
			t.Fatalf("%s uninstall", c.goos)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: file should be removed after uninstall", c.goos)
		}
		if code, _, _ := svc("frob"); code != exitUsage {
			t.Fatalf("%s: an unknown action should exit 2", c.goos)
		}
	}
	var out, errs bytes.Buffer
	o, _ := parse("service", []string{"print"}, &errs)
	if code := cmdService(o, "windows", &out, &errs); code != exitUsage || !strings.Contains(errs.String(), "not windows") {
		t.Fatalf("windows: %d %s", code, errs.String())
	}
	// The launchd alias still works on this platform.
	t.Setenv("HOME", t.TempDir())
	if code, _, errs := run("launchd", "print", "-c", cfg); code != exitOK {
		t.Fatalf("launchd alias: %d %s", code, errs)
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
	if code != exitOK || !strings.Contains(out, "saved teleport (Teleport / alice") || !strings.Contains(out, "current code") {
		t.Fatalf("add: %d\n%s%s", code, out, errs)
	}
	if strings.Contains(out+errs, cliSeed) {
		t.Fatal("the seed must not appear in the output")
	}
	withStdin(t, "jbsw y3dp ehpk 3pxp\n")
	if code, _, errs := run("otp", "add", "teleport", "--keychain", kc); code != exitFailed || !strings.Contains(errs, "already exists") {
		t.Fatalf("adding a duplicate should fail: %d %s", code, errs)
	}
	withStdin(t, "jbsw y3dp ehpk 3pxp\n")
	if code, _, errs := run("otp", "add", "vpn", "--keychain", kc, "--issuer", "VPN", "--digits", "8"); code != exitOK {
		t.Fatalf("bare seed: %d %s", code, errs)
	}
	code, out, _ = run("otp", "list", "--keychain", kc)
	if sq := squash(out); code != exitOK || !strings.Contains(sq, "| teleport | Teleport | alice | SHA1 | 6 | 30s |") || !strings.Contains(sq, "| vpn | VPN | - | SHA1 | 8 | 30s |") && !strings.Contains(sq, "| vpn | VPN | | SHA1 | 8 | 30s |") {
		t.Fatalf("list:\n%s", out)
	}
	// Columns line up: every line of the table is equally wide.
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, l := range lines {
		if len(l) != len(lines[0]) {
			t.Fatalf("list is not aligned:\n%s", out)
		}
	}
	if strings.Contains(out, "Code") {
		t.Fatalf("the plain list must not show codes:\n%s", out)
	}
	// --codes adds the current code and how long it stays valid, in the digits each account uses.
	code, out, errs = run("otp", "list", "--codes", "--keychain", kc)
	sq := squash(out)
	if code != exitOK || !strings.Contains(sq, "| Name | Code | Left | Issuer |") ||
		!regexp.MustCompile(`\| teleport \| \d{6} \| \d{1,2}s \| Teleport \| alice \| SHA1 \| 6 \| 30s \|`).MatchString(sq) ||
		!regexp.MustCompile(`\| vpn \| \d{8} \| \d{1,2}s \| VPN \|`).MatchString(sq) {
		t.Fatalf("list --codes: %d\n%s%s", code, out, errs)
	}
	if strings.Contains(out+errs, cliSeed) {
		t.Fatal("the seed must not appear in the output")
	}
	var withCodes []struct {
		Name, Code string
		Left       int
	}
	code, out, _ = run("otp", "list", "--codes", "--json", "--keychain", kc)
	if err := json.Unmarshal([]byte(out), &withCodes); code != exitOK || err != nil || len(withCodes) != 2 ||
		withCodes[0].Name != "teleport" || len(withCodes[0].Code) != 6 || withCodes[0].Left < 1 || withCodes[0].Left > 30 || len(withCodes[1].Code) != 8 {
		t.Fatalf("list --codes --json: %d %v\n%s", code, err, out)
	}
	if _, out, _ := run("otp", "list", "--json", "--keychain", kc); strings.Contains(out, `"code"`) {
		t.Fatalf("the plain JSON list must not carry codes:\n%s", out)
	}
	code, out, errs = run("otp", "code", "vpn", "--keychain", kc)
	if code != exitOK || len(strings.TrimSpace(out)) != 8 || !strings.Contains(errs, "s left)") {
		t.Fatalf("code: %d %q %s", code, out, errs)
	}
	if code, _, errs := run("otp", "rm", "vpn", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "--yes") {
		t.Fatalf("rm without --yes should be refused: %d %s", code, errs)
	}
	if code, _, _ := run("otp", "rm", "vpn", "--keychain", kc, "--yes"); code != exitOK {
		t.Fatal("rm --yes")
	}
	if code, _, _ := run("otp", "code", "vpn", "--keychain", kc); code != exitUsage {
		t.Fatal("code should report a missing account after rm")
	}
	withStdin(t, "otpauth://hotp/x?secret="+cliSeed+"&counter=1\n")
	if code, _, errs := run("otp", "add", "h", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "only totp is supported") {
		t.Fatalf("hotp should be refused: %d %s", code, errs)
	}
	withStdin(t, "otpauth://totp/x?secret="+cliSeed+"\n")
	if code, _, errs := run("otp", "add", "x", "--keychain", kc, "--digits", "8"); code != exitUsage || !strings.Contains(errs, "only apply to a bare Base32 seed") {
		t.Fatalf("a URI combined with seed options should be refused: %d %s", code, errs)
	}
	if code, _, _ := run("otp", "add", "9bad", "--keychain", kc); code != exitUsage {
		t.Fatal("an invalid name should be refused")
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
	if code != exitOK || strings.Count(out, "would import") != 4 || !strings.Contains(out, "github-a <- GitHub / a") || !strings.Contains(out, "teleport <- Teleport / alice") {
		t.Fatalf("dry-run: %d\n%s%s", code, out, errs)
	}
	if _, out, _ := run("otp", "list", "--keychain", kc); !strings.Contains(out, "no OTP accounts yet") {
		t.Fatal("dry-run should write nothing")
	}
	code, out, errs = run("otp", "import-cotp", "--keychain", kc, "--cotp-master", "fake-master", "--issuer", "t*")
	if code != exitOK || strings.Count(out, "✅ imported") != 1 || !strings.Contains(out, "teleport") {
		t.Fatalf("--issuer filter: %d\n%s%s", code, out, errs)
	}
	code, out, _ = run("otp", "import-cotp", "--keychain", kc, "--cotp-master", "fake-master")
	if code != exitFailed || !strings.Contains(out, "already exists") || strings.Count(out, "✅ imported") != 3 {
		t.Fatalf("existing accounts are not overwritten, the rest are imported: %d\n%s", code, out)
	}
	if strings.Contains(out, cliSeed) || strings.Contains(out, seedB) {
		t.Fatal("the seed must not appear in the output")
	}
}

func TestCLIOTPAddFromQRImage(t *testing.T) {
	kc := newTestKeychain(t)
	if _, err := exec.LookPath("qrencode"); err != nil {
		t.Skip("qrencode not installed")
	}
	img := filepath.Join(t.TempDir(), "qr.png")
	link := "otpauth://totp/Demo:alice?" + "secret=" + cliSeed + "&issuer=Demo"
	if out, err := exec.Command("qrencode", "-o", img, link).CombinedOutput(); err != nil {
		t.Fatalf("qrencode: %v %s", err, out)
	}
	code, out, errs := run("otp", "add", "demo", "--qr", img, "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "saved demo (Demo / alice") || strings.Contains(out+errs, cliSeed) {
		t.Fatalf("import from QR image: %d\n%s%s", code, out, errs)
	}
}

// migrationQR writes a QR image of a Google Authenticator export code. Each account is
// {raw secret, name, issuer, type}: type 2 is TOTP, 1 is HOTP. batch is {index, size}.
func migrationQR(t *testing.T, batch [2]uint64, accounts ...[4]string) string {
	t.Helper()
	field := func(b []byte, num int, body []byte) []byte {
		b = binary.AppendUvarint(binary.AppendUvarint(b, uint64(num)<<3|2), uint64(len(body)))
		return append(b, body...)
	}
	var payload []byte
	for _, a := range accounts {
		e := field(field(field(nil, 1, []byte(a[0])), 2, []byte(a[1])), 3, []byte(a[2]))
		payload = field(payload, 1, append(e, 6<<3, a[3][0]-'0'))
	}
	payload = append(payload, 2<<3, 1, 3<<3, byte(batch[1]), 4<<3, byte(batch[0]))
	img := filepath.Join(t.TempDir(), "qr.png")
	link := "otpauth-migration://offline?data=" + url.QueryEscape(base64.StdEncoding.EncodeToString(payload))
	if out, err := exec.Command("qrencode", "-o", img, link).CombinedOutput(); err != nil {
		t.Fatalf("qrencode: %v %s", err, out)
	}
	return img
}

func TestCLIOTPImportQR(t *testing.T) {
	kc := newTestKeychain(t)
	if _, err := exec.LookPath("qrencode"); err != nil {
		t.Skip("qrencode not installed")
	}
	// The raw bytes behind cliSeed and GEZDGNBVGY3TQOJQ.
	const rawA, rawB, seedB = "Hello!\xde\xad\xbe\xef", "1234567890", "GEZDGNBVGY3TQOJQ"
	noSeed := func(s string) {
		t.Helper()
		if strings.Contains(s, cliSeed) || strings.Contains(s, seedB) || strings.Contains(s, "Hello!") || strings.Contains(s, rawB) {
			t.Fatalf("the seed must not appear in the output:\n%s", s)
		}
	}
	first := migrationQR(t, [2]uint64{0, 2},
		[4]string{rawA, "Teleport:alice", "Teleport", "2"}, [4]string{rawB, "GitHub:a", "GitHub", "2"},
		[4]string{rawA, "GitHub:b", "GitHub", "2"}, [4]string{rawB, "Old:counter", "Old", "1"})

	if code, _, errs := run("otp", "import", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "otp import --qr") {
		t.Fatalf("import without --qr should print the usage: %d %s", code, errs)
	}
	code, out, errs := run("otp", "import", "--qr", first, "--keychain", kc, "--dry-run")
	if code != exitOK || strings.Count(out, "would import") != 3 || !strings.Contains(out, "teleport <- Teleport / alice (SHA1, 6 digits, 30s)") ||
		!strings.Contains(out, "github-a <- GitHub / a") || !strings.Contains(out, "github-b <- GitHub / b") ||
		!strings.Contains(errs, "skipping account 4 (Old / counter): only totp is supported") || !strings.Contains(errs, "export code 1 of 2") {
		t.Fatalf("dry-run: %d\n%s%s", code, out, errs)
	}
	noSeed(out + errs)
	if _, out, _ := run("otp", "list", "--keychain", kc); !strings.Contains(out, "no OTP accounts yet") {
		t.Fatal("dry-run should write nothing")
	}
	code, out, errs = run("otp", "import", "--qr", first, "--keychain", kc)
	if code != exitOK || strings.Count(out, "✅ imported") != 3 {
		t.Fatalf("import: %d\n%s%s", code, out, errs)
	}
	noSeed(out + errs)

	// The imported seed is the one the code carried: same code as the same seed added as a link.
	withStdin(t, "otpauth://totp/Ref:r?"+"secret="+cliSeed+"\n")
	if code, _, errs := run("otp", "add", "ref", "--keychain", kc); code != exitOK {
		t.Fatalf("add ref: %d %s", code, errs)
	}
	var codes []struct{ Name, Code string }
	_, out, _ = run("otp", "list", "--codes", "--json", "--keychain", kc)
	if err := json.Unmarshal([]byte(out), &codes); err != nil {
		t.Fatalf("list --codes --json: %v\n%s", err, out)
	}
	byName := map[string]string{}
	for _, c := range codes {
		byName[c.Name] = c.Code
	}
	if len(byName["teleport"]) != 6 || byName["teleport"] != byName["ref"] || byName["github-b"] != byName["ref"] || byName["github-a"] == byName["ref"] {
		t.Fatalf("codes: %v", byName)
	}

	// A later code of the same export: an account that is already stored keeps its name and is
	// not replaced; another account of a stored issuer gets a longer name instead of that one.
	second := migrationQR(t, [2]uint64{1, 2},
		[4]string{rawB, "Teleport:alice", "Teleport", "2"}, [4]string{rawB, "Teleport:bob", "Teleport", "2"})
	code, out, errs = run("otp", "import", "--qr", second, "--keychain", kc)
	if code != exitFailed || !strings.Contains(out, "❌ teleport <- Teleport / alice") || !strings.Contains(out, "already exists") ||
		!strings.Contains(out, "✅ imported teleport-bob <- Teleport / bob") {
		t.Fatalf("second code: %d\n%s%s", code, out, errs)
	}
	code, out, errs = run("otp", "import", "--qr", second, "--keychain", kc, "--force", "--issuer", "tele*")
	if code != exitOK || !strings.Contains(out, "✅ imported teleport <- Teleport / alice") || !strings.Contains(out, "✅ imported teleport-bob <- Teleport / bob") {
		t.Fatalf("--force: %d\n%s%s", code, out, errs)
	}
	_, out, _ = run("otp", "list", "--json", "--keychain", kc)
	if n := strings.Count(out, `"name"`); n != 5 {
		t.Fatalf("want teleport, teleport-bob, github-a, github-b and ref, got %d:\n%s", n, out)
	}

	// otp add takes an export code with exactly one account, under the name given.
	solo := migrationQR(t, [2]uint64{0, 1}, [4]string{rawA, "Solo:me", "Solo", "2"})
	code, out, errs = run("otp", "add", "mine", "--qr", solo, "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "saved mine (Solo / me, SHA1, 6 digits, 30s)") {
		t.Fatalf("add from a single-account export code: %d\n%s%s", code, out, errs)
	}
	noSeed(out + errs)
	code, _, errs = run("otp", "add", "many", "--qr", first, "--keychain", kc)
	if code != exitUsage || !strings.Contains(errs, "carries 4 accounts") || !strings.Contains(errs, "otp import --qr") {
		t.Fatalf("add from a multi-account export code: %d %s", code, errs)
	}
	hotp := migrationQR(t, [2]uint64{0, 1}, [4]string{rawA, "Old:counter", "Old", "1"})
	if code, _, errs := run("otp", "add", "old", "--qr", hotp, "--keychain", kc); code != exitUsage || !strings.Contains(errs, "only totp is supported") {
		t.Fatalf("add from an HOTP export code: %d %s", code, errs)
	}

	// Plain otpauth:// codes are imported the same way.
	plain := filepath.Join(t.TempDir(), "plain.png")
	if out, err := exec.Command("qrencode", "-o", plain, "otpauth://totp/Demo:alice?"+"secret="+cliSeed+"&issuer=Demo").CombinedOutput(); err != nil {
		t.Fatalf("qrencode: %v %s", err, out)
	}
	code, out, errs = run("otp", "import", "--qr", plain, "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "✅ imported demo <- Demo / alice") {
		t.Fatalf("plain code: %d\n%s%s", code, out, errs)
	}
	if code, out, _ := run("otp", "import", "--qr", plain, "--keychain", kc, "--issuer", "nope"); code != exitOK || !strings.Contains(out, "no matching accounts in the QR code") {
		t.Fatalf("no match: %d %s", code, out)
	}
}

func TestKeepTestNotify(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "note")
	p := writeConfig(t, `
flows:
  a: {check: {run: "true"}, steps: [{run: "true"}]}
notify:
  run: [/bin/sh, -c, 'echo "$AUTOFLOW_EVENT: $AUTOFLOW_MESSAGE" > "$0"', "`+out+`"]
`)
	// It needs neither keep entries nor the keep lock.
	code, stdout, stderr := run("keep", "--test-notify", "-c", p, "--state", filepath.Join(dir, "keep.json"))
	if code != exitOK || !strings.Contains(stdout, "AUTOFLOW_EVENT=test") {
		t.Fatalf("code=%d out=%q err=%q", code, stdout, stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil || strings.TrimSpace(string(b)) != "test: test notification from autoflow keep" {
		t.Fatalf("note = %q, %v", b, err)
	}

	failing := writeConfig(t, "flows: {a: {steps: [{run: \"true\"}]}}\nnotify: {run: \"echo nope >&2; exit 7\"}\n")
	code, _, stderr = run("keep", "--test-notify", "-c", failing)
	if code != exitFailed || !strings.Contains(stderr, "nope") || !strings.Contains(stderr, "notify command failed") {
		t.Fatalf("a failing notify command: code=%d err=%q", code, stderr)
	}

	none := writeConfig(t, "flows: {a: {steps: [{run: \"true\"}]}}\n")
	code, _, stderr = run("keep", "--test-notify", "-c", none)
	if code != exitUsage || !strings.Contains(stderr, "no notify command") {
		t.Fatalf("without notify: code=%d err=%q", code, stderr)
	}
}

// An account whose code cannot be computed is still listed, and the command says so.
func TestCLIOTPListCodesWithBrokenAccount(t *testing.T) {
	kc := newTestKeychain(t)
	withStdin(t, "otpauth://totp/Teleport:alice?secret="+cliSeed+"&issuer=Teleport\n")
	if code, _, errs := run("otp", "add", "teleport", "--keychain", kc); code != exitOK {
		t.Fatalf("add: %d %s", code, errs)
	}
	// An item in the same service that is not an otpauth:// URI (e.g. edited by hand).
	if out, err := exec.Command("security", "add-generic-password", "-s", "autoflow-otp", "-a", "broken", "-w", "not-a-uri", kc).CombinedOutput(); err != nil {
		t.Fatalf("security add-generic-password: %v\n%s", err, out)
	}
	code, out, errs := run("otp", "list", "--codes", "--keychain", kc)
	sq := squash(out)
	if code != exitFailed || !strings.Contains(sq, "| broken | - | - |") || !regexp.MustCompile(`\| teleport \| \d{6} \| \d{1,2}s \|`).MatchString(sq) {
		t.Fatalf("list --codes: %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(errs, "🟡 broken: ") || strings.Contains(out+errs, "not-a-uri") {
		t.Fatalf("stderr should name the account without showing what it holds: %q", errs)
	}
	var list []map[string]any
	code, out, _ = run("otp", "list", "--codes", "--json", "--keychain", kc)
	if err := json.Unmarshal([]byte(out), &list); code != exitFailed || err != nil || len(list) != 2 {
		t.Fatalf("list --codes --json: %d %v\n%s", code, err, out)
	}
	if _, has := list[0]["code"]; has || list[0]["name"] != "broken" || list[1]["code"] == nil {
		t.Fatalf("JSON: %v", list)
	}
}
