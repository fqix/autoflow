package cli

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
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

// The tests never ask on the real terminal and never read the developer's own config (whose
// otp_key would lead to the real master key) or gopass store: by default there is no
// terminal, the default config path points at nothing, and gopass's home is an empty
// directory. A test that wants the prompt replaces askMasterKey (see typeKey); one that
// wants a config passes -c; one that wants a gopass store calls isolateGopass.
var testGopassHome string // removed by TestMain

func init() {
	askMasterKey = func(string) ([]byte, error) { return nil, errNoTerminal }
	_ = os.Setenv("AUTOFLOW_CONFIG", filepath.Join(os.TempDir(), "autoflow-tests-no-such-config"))
	if dir, err := os.MkdirTemp("", "autoflow-tests-gopass"); err == nil {
		testGopassHome = dir
		_ = os.Setenv("GOPASS_HOMEDIR", dir)
	}
	secret.GopassScryptWorkFactor = 10 // cheap to unlock in tests
}

// typeKey makes the master key prompt answer with text (or fail with err) until the test
// ends, and returns a counter of how often it was shown.
func typeKey(t *testing.T, text string, err error) *int {
	t.Helper()
	old, n := askMasterKey, new(int)
	askMasterKey = func(string) ([]byte, error) { *n++; return []byte(text), err }
	t.Cleanup(func() { askMasterKey = old })
	return n
}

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
	code := m.Run()
	_ = os.RemoveAll(testGopassHome)
	os.Exit(code)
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
	code := Main("dev", args, os.Stdin, &out, &errb)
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
		{[]string{"run", "ok", "-c", cfg, "-p", "host=a", "-p", "host=a"}, exitUsage},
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

// keep, status and service were removed: they say so instead of "unknown command", and a
// config that still has their sections fails lint with the same explanation.
func TestCLIRemovedKeepCommands(t *testing.T) {
	for _, cmd := range []string{"keep", "status", "service", "launchd"} {
		// With the options an installed service definition passed: they must not be parsed.
		code, out, errs := run(cmd, "-c", "/nonexistent", "--state", "/tmp/keep.json", "--once")
		if code != exitUsage || out != "" || !strings.Contains(errs, "autoflow "+cmd+" was removed") {
			t.Errorf("%s: %d %q %q", cmd, code, out, errs)
		}
	}
	cfg := writeConfig(t, "flows: {a: {check: {run: \"true\"}, steps: [{run: \"true\"}]}}\nkeep: [{flow: a}]\n")
	if code, _, errs := run("run", "a", "-c", cfg); code != exitUsage || !strings.Contains(errs, "keep: autoflow keep was removed") {
		t.Fatalf("a config with a keep section: %d %s", code, errs)
	}
}

func TestLeft(t *testing.T) {
	for d, want := range map[time.Duration]string{
		45 * time.Second:                      "45s left",
		59*time.Second + 600*time.Millisecond: "1m0s left",
		12*time.Minute + 20*time.Second:       "12m left",
		2 * time.Hour:                         "2h00m left",
		90*time.Minute + 40*time.Second:       "1h31m left",
		-3 * time.Minute:                      "expired 3m ago",
		-10 * time.Second:                     "expired 10s ago",
	} {
		if got := left(d); got != want {
			t.Errorf("left(%s) = %q, want %q", d, got, want)
		}
	}
}

// check reports the expiry when the flow's check can tell it.
func TestCLICheckShowsExpiry(t *testing.T) {
	cfg := writeConfig(t, `
flows:
  sess:
    check: {run: "echo valid expires_in=90m", ok: valid, expires_in: 'expires_in=(\S+)'}
    steps: [{run: "true"}]
  plain:
    check: {run: "true"}
    steps: [{run: "true"}]
  odd:
    check: {run: "echo valid", ok: valid, expires_in: 'expires_in=(\S+)'}
    steps: [{run: "true"}]
`)
	code, out, errs := run("check", "sess", "-c", cfg)
	if code != exitOK || !regexp.MustCompile(`✅ sess is satisfied \(.*\), expires \d\d-\d\d \d\d:\d\d \(1h(29|30)m left\)`).MatchString(out) {
		t.Fatalf("check with an expiry: %d %q %q", code, out, errs)
	}
	code, out, _ = run("check", "plain", "-c", cfg)
	if code != exitOK || !strings.Contains(out, "✅ plain is satisfied") || strings.Contains(out, "expires") {
		t.Fatalf("check without an expiry: %d %q", code, out)
	}
	// A configured expiry that cannot be read does not fail the check.
	code, out, errs = run("check", "odd", "-c", cfg)
	if code != exitOK || !strings.Contains(out, "✅ odd is satisfied") || !strings.Contains(errs, "🟡 cannot read the expiry") {
		t.Fatalf("check with an unreadable expiry: %d %q %q", code, out, errs)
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

	if code, _, errs := run("otp", "import", "--keychain", kc); code != exitUsage || !strings.Contains(errs, `required flag(s) "qr" not set`) || !strings.Contains(errs, "autoflow otp import --help") {
		t.Fatalf("import without --qr should name the missing option: %d %s", code, errs)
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

// newKeyText returns a fresh master key in its text form, as `otp key new` prints it.
func newKeyText(t *testing.T) string {
	t.Helper()
	code, out, errs := run("otp", "key", "new")
	if code != exitOK || !regexp.MustCompile(`^afk1_[A-Za-z0-9_-]{43}\n$`).MatchString(out) || !strings.Contains(errs, "only time the key is shown") {
		t.Fatalf("otp key new: %d %q %q", code, out, errs)
	}
	if strings.Contains(errs, strings.TrimSpace(out)) {
		t.Fatal("the key must be printed on stdout only")
	}
	return strings.TrimSpace(out)
}

// runKey is run with the master key in the environment, the way a user provides it.
func runKey(t *testing.T, key string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv(secret.MasterKeyEnv, key)
	return run(args...)
}

// The master key comes from the environment or a private file, is checked before anything
// runs, and never reaches the commands autoflow starts.
func TestMasterKeyFromEnvironment(t *testing.T) {
	cfg := writeConfig(t, `flows: {show: {steps: [{run: 'echo "key=[$AUTOFLOW_OTP_KEY][$AUTOFLOW_OTP_KEY_NEW]"'}]}}`)
	key, next := newKeyText(t), newKeyText(t)

	t.Setenv(secret.MasterKeyNewEnv, next)
	code, out, errs := runKey(t, key, "run", "show", "-c", cfg)
	if code != exitOK || !strings.Contains(out, "key=[][]") || strings.Contains(out+errs, key) || strings.Contains(out+errs, next) {
		t.Fatalf("a step must not inherit the key: %d %q %q", code, out, errs)
	}
	if os.Getenv(secret.MasterKeyEnv) != "" || os.Getenv(secret.MasterKeyNewEnv) != "" {
		t.Fatal("the key variables must be removed from the environment")
	}

	bad := "afk1_not-a-real-key"
	code, _, errs = runKey(t, bad, "lint", "-c", cfg)
	if code != exitUsage || !strings.Contains(errs, "AUTOFLOW_OTP_KEY: not a valid OTP master key") || strings.Contains(errs, bad) {
		t.Fatalf("a malformed key: %d %q", code, errs)
	}

	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secret.MasterKeyFileEnv, file)
	if code, _, errs := run("lint", "-c", cfg); code != exitOK {
		t.Fatalf("a key file with mode 0600: %d %q", code, errs)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run("lint", "-c", cfg); code != exitUsage || !strings.Contains(errs, "chmod 600") || strings.Contains(errs, key) {
		t.Fatalf("a key file others can read: %d %q", code, errs)
	}
	t.Setenv(secret.MasterKeyFileEnv, filepath.Join(t.TempDir(), "missing"))
	if code, _, errs := run("lint", "-c", cfg); code != exitUsage || !strings.Contains(errs, "AUTOFLOW_OTP_KEY_FILE") {
		t.Fatalf("a missing key file: %d %q", code, errs)
	}
}

func TestCLIOTPMasterKey(t *testing.T) {
	kc := newTestKeychain(t)
	key, other := newKeyText(t), newKeyText(t)
	noSecrets := func(s string) {
		t.Helper()
		if strings.Contains(s, cliSeed) || strings.Contains(s, key) || strings.Contains(s, other) {
			t.Fatalf("a seed or a key appeared in the output:\n%s", s)
		}
	}
	withStdin(t, "otpauth://totp/Teleport:alice?"+"secret="+cliSeed+"&issuer=Teleport\n")
	if code, _, errs := run("otp", "add", "teleport", "--keychain", kc); code != exitOK {
		t.Fatalf("add a plain account: %d %s", code, errs)
	}
	code, out, _ := run("otp", "key", "status", "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "not protected by a master key") || !strings.Contains(out, "0 account(s) encrypted, 1 not encrypted") {
		t.Fatalf("status of a plain store: %d %q", code, out)
	}
	// A key at hand before migrating: nothing is read, and the way out is named.
	code, _, errs := runKey(t, key, "otp", "code", "teleport", "--keychain", kc)
	if code != exitUsage || !strings.Contains(errs, "otp key migrate") {
		t.Fatalf("code with a key before migrating: %d %q", code, errs)
	}
	if code, _, errs := run("otp", "key", "migrate", "--keychain", kc); code != exitFailed || !strings.Contains(errs, "no master key") {
		t.Fatalf("migrate without a key: %d %q", code, errs)
	}
	code, out, errs = runKey(t, key, "otp", "key", "migrate", "--dry-run", "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "📝 would encrypt teleport") || !strings.Contains(out, "nothing was written") {
		t.Fatalf("migrate --dry-run: %d %q %q", code, out, errs)
	}
	code, out, errs = runKey(t, key, "otp", "key", "migrate", "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "✅ encrypted teleport") || !strings.Contains(out, "protected by master key") {
		t.Fatalf("migrate: %d %q %q", code, out, errs)
	}
	noSecrets(out + errs)

	// From here on every otp command needs the key.
	for _, args := range [][]string{{"otp", "code", "teleport"}, {"otp", "list"}, {"otp", "list", "--codes"}, {"otp", "rm", "teleport", "--yes"}} {
		code, out, errs := run(append(args, "--keychain", kc)...)
		if code != exitUsage || out != "" || !strings.Contains(errs, "protected by a master key") {
			t.Fatalf("%v without the key: %d %q %q", args, code, out, errs)
		}
	}
	withStdin(t, "jbsw y3dp ehpk 3pxp\n")
	if code, _, errs := run("otp", "add", "vpn", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "protected by a master key") {
		t.Fatalf("add without the key: %d %q", code, errs)
	}
	if code, out, _ := run("otp", "key", "status", "--keychain", kc); code != exitFailed || !strings.Contains(out, "no master key at hand") {
		t.Fatalf("status without the key: %d %q", code, out)
	}
	code, _, errs = runKey(t, other, "otp", "code", "teleport", "--keychain", kc)
	if code != exitUsage || !strings.Contains(errs, "does not match") {
		t.Fatalf("code with another key: %d %q", code, errs)
	}
	if code, out, _ := runKey(t, other, "otp", "key", "status", "--keychain", kc); code != exitFailed || !strings.Contains(out, "not the key of the stored accounts") {
		t.Fatalf("status with another key: %d %q", code, out)
	}

	// With it they work as before.
	code, out, errs = runKey(t, key, "otp", "code", "teleport", "--keychain", kc)
	if code != exitOK || len(strings.TrimSpace(out)) != 6 {
		t.Fatalf("code with the key: %d %q %q", code, out, errs)
	}
	withStdin(t, "jbsw y3dp ehpk 3pxp\n")
	code, out, errs = runKey(t, key, "otp", "add", "vpn", "--keychain", kc, "--issuer", "VPN")
	if code != exitOK || !strings.Contains(out, "saved vpn") {
		t.Fatalf("add with the key: %d %q %q", code, out, errs)
	}
	noSecrets(out + errs)
	code, out, errs = runKey(t, key, "otp", "list", "--codes", "--keychain", kc)
	if sq := squash(out); code != exitOK || !regexp.MustCompile(`\| teleport \| \d{6} \|`).MatchString(sq) || !regexp.MustCompile(`\| vpn \| \d{6} \|`).MatchString(sq) || errs != "" {
		t.Fatalf("list --codes with the key: %d %q %q", code, out, errs)
	}
	code, out, _ = runKey(t, key, "otp", "key", "status", "--keychain", kc)
	if code != exitOK || !strings.Contains(out, "AUTOFLOW_OTP_KEY provides that key") || !strings.Contains(out, "2 account(s) encrypted, 0 not encrypted") {
		t.Fatalf("status with the key: %d %q", code, out)
	}

	// A flow's otp source needs the key too.
	cfg := writeConfig(t, "secrets: {mfa: {otp: {name: teleport, keychain: "+kc+"}}}\nflows: {a: {steps: [{run: \"true\"}]}}\n")
	if code, out, _ := run("secrets", "check", "mfa", "-c", cfg); code != exitFailed || !strings.Contains(out, "protected by a master key") {
		t.Fatalf("secrets check without the key: %d %q", code, out)
	}
	if code, out, errs := runKey(t, key, "secrets", "check", "mfa", "-c", cfg); code != exitOK || !strings.Contains(out, "length 6") {
		t.Fatalf("secrets check with the key: %d %q %q", code, out, errs)
	}

	// Rotation: both keys at hand, then only the new one works.
	if code, _, errs := runKey(t, key, "otp", "key", "rotate", "--keychain", kc); code != exitFailed || !strings.Contains(errs, "AUTOFLOW_OTP_KEY_NEW") {
		t.Fatalf("rotate without the new key: %d %q", code, errs)
	}
	t.Setenv(secret.MasterKeyNewEnv, other)
	code, out, errs = runKey(t, key, "otp", "key", "rotate", "--keychain", kc)
	if code != exitOK || strings.Count(out, "✅ re-encrypted") != 2 || !strings.Contains(out, "now use master key") {
		t.Fatalf("rotate: %d %q %q", code, out, errs)
	}
	noSecrets(out + errs)
	if code, _, errs := runKey(t, key, "otp", "code", "vpn", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "does not match") {
		t.Fatalf("the old key after rotating: %d %q", code, errs)
	}
	if code, out, errs := runKey(t, other, "otp", "code", "vpn", "--keychain", kc); code != exitOK || len(strings.TrimSpace(out)) != 6 {
		t.Fatalf("the new key after rotating: %d %q %q", code, out, errs)
	}
	if code, out, errs := runKey(t, other, "otp", "rm", "vpn", "--yes", "--keychain", kc); code != exitOK {
		t.Fatalf("rm with the key: %d %q %q", code, out, errs)
	}
}

// Without the key in the environment it is asked for on the terminal, once, before the
// command does anything, and only when the accounts involved are protected.
func TestCLIOTPMasterKeyPrompt(t *testing.T) {
	kc := newTestKeychain(t)
	key, other := newKeyText(t), newKeyText(t)
	withStdin(t, "otpauth://totp/Teleport:alice?"+"secret="+cliSeed+"&issuer=Teleport\n")
	if code, _, errs := run("otp", "add", "teleport", "--keychain", kc); code != exitOK {
		t.Fatalf("add: %d %s", code, errs)
	}
	cfg := writeConfig(t, `
secrets:
  mfa: {otp: {name: teleport, keychain: `+kc+`}}
  pw: {env: CLI_PW}
flows:
  plain: {steps: [{run: "echo plain-ran"}]}
  login:
    steps:
      - interact: {run: [`+os.Args[0]+`], answers: [{expect: 'Password: $', send: mfa}]}
`)

	// A plain store never asks, whatever the command.
	asked := typeKey(t, key, nil)
	for _, args := range [][]string{{"otp", "code", "teleport", "--keychain", kc}, {"otp", "list", "--keychain", kc}, {"secrets", "check", "mfa", "-c", cfg}, {"run", "plain", "-c", cfg}} {
		if code, _, errs := run(args...); code != exitOK || *asked != 0 {
			t.Fatalf("%v on a plain store: %d asked=%d %q", args, code, *asked, errs)
		}
	}
	// A mistyped action says so without asking, protected or not.
	if code, _, errs := run("otp", "lst", "--keychain", kc); code != exitUsage || *asked != 0 || !strings.Contains(errs, `unknown command "lst" for "autoflow otp"`) {
		t.Fatalf("an unknown action: %d asked=%d %q", code, *asked, errs)
	}
	// otp key migrate is about the key itself: it asks even though nothing is protected yet,
	// and twice, because nothing exists yet to check the key against.
	code, out, errs := run("otp", "key", "migrate", "--keychain", kc)
	if code != exitOK || *asked != 2 || !strings.Contains(out, "✅ encrypted teleport") {
		t.Fatalf("migrate with a typed key: %d asked=%d %q %q", code, *asked, out, errs)
	}

	if code, _, _ := run("otp", "lst", "--keychain", kc); code != exitUsage || *asked != 2 {
		t.Fatalf("an unknown action on a protected store must not ask: %d asked=%d", code, *asked)
	}
	// Protected: the commands that need the key ask for it, once each.
	for _, args := range [][]string{{"otp", "code", "teleport", "--keychain", kc}, {"otp", "list", "--codes", "--keychain", kc}, {"secrets", "check", "mfa", "-c", cfg}} {
		before := *asked
		if code, out, errs := run(args...); code != exitOK || *asked != before+1 {
			t.Fatalf("%v with a typed key: %d asked=%d %q %q", args, code, *asked-before, out, errs)
		}
	}
	// ... the ones that do not need it do not: a flow without OTP secrets, a secret of another
	// kind, a dry run, the status, and anything that already has the key.
	before := *asked
	t.Setenv("CLI_PW", "x")
	for _, args := range [][]string{{"run", "plain", "-c", cfg}, {"secrets", "check", "pw", "-c", cfg}, {"run", "login", "-c", cfg, "--dry-run"}, {"otp", "key", "status", "--keychain", kc}} {
		if code, out, errs := run(args...); *asked != before || (code != exitOK && args[1] != "key") {
			t.Fatalf("%v must not ask: %d asked=%d %q %q", args, code, *asked-before, out, errs)
		}
	}
	if code, _, _ := runKey(t, key, "otp", "code", "teleport", "--keychain", kc); code != exitOK || *asked != before {
		t.Fatalf("with the key in the environment nothing is asked: %d asked=%d", code, *asked-before)
	}
	// A flow that sends an OTP asks before it starts.
	t.Setenv("AUTOFLOW_FAKE", "repeat")
	code, _, errs = run("run", "login", "-c", cfg)
	if *asked != before+1 || strings.Contains(errs, "protected by a master key") {
		t.Fatalf("a flow with an OTP secret asks first: %d asked=%d %q", code, *asked-before, errs)
	}
	t.Setenv("AUTOFLOW_FAKE", "")

	// What was typed is checked at once: another key, something that is no key, nothing in time.
	typeKey(t, other, nil)
	if code, out, errs := run("otp", "code", "teleport", "--keychain", kc); code != exitUsage || out != "" || !strings.Contains(errs, "does not match") {
		t.Fatalf("another key typed: %d %q %q", code, out, errs)
	}
	typeKey(t, "hunter2", nil)
	if code, _, errs := run("otp", "code", "teleport", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "not a valid OTP master key") || strings.Contains(errs, "hunter2") {
		t.Fatalf("no key typed: %d %q", code, errs)
	}
	typeKey(t, "", term.ErrPromptTimeout)
	if code, out, errs := run("otp", "code", "teleport", "--keychain", kc); code != exitUsage || out != "" || !strings.Contains(errs, "no master key was entered within 1m0s") {
		t.Fatalf("nothing typed in time: %d %q %q", code, out, errs)
	}
	// No terminal at all: the command fails on its own and names the variables.
	typeKey(t, "", errNoTerminal)
	if code, _, errs := run("otp", "code", "teleport", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "AUTOFLOW_OTP_KEY") {
		t.Fatalf("no terminal: %d %q", code, errs)
	}
	// ... and a flow that needs the key does not start at all: it must not send a password
	// and then give up at the OTP prompt, which the server would count as a failed login.
	t.Setenv("AUTOFLOW_FAKE", "repeat")
	code, out, errs = run("run", "login", "-c", cfg)
	t.Setenv("AUTOFLOW_FAKE", "")
	if code != exitUsage || !strings.Contains(errs, "protected by a master key") || strings.Contains(out+errs, "Password") || strings.Contains(out+errs, "⏳") {
		t.Fatalf("a flow without the key and without a terminal must not start: %d %q %q", code, out, errs)
	}

	// Rotation asks for the key that is missing: here the new one, twice.
	asked = typeKey(t, other, nil)
	code, out, errs = runKey(t, key, "otp", "key", "rotate", "--keychain", kc)
	if code != exitOK || *asked != 2 || !strings.Contains(out, "✅ re-encrypted teleport") {
		t.Fatalf("rotate with a typed new key: %d asked=%d %q %q", code, *asked, out, errs)
	}
}

// The key is looked for in the environment first, then in the secret the config names as
// otp_key (only if it names one), and only then asked for on the terminal.
func TestCLIOTPMasterKeyFromConfig(t *testing.T) {
	kc := newTestKeychain(t)
	key, other := newKeyText(t), newKeyText(t)
	withStdin(t, "otpauth://totp/Teleport:alice?"+"secret="+cliSeed+"&issuer=Teleport\n")
	if code, _, errs := run("otp", "add", "teleport", "--keychain", kc); code != exitOK {
		t.Fatalf("add: %d %s", code, errs)
	}
	cfg := writeConfig(t, `
secrets:
  master: {env: TEST_MASTER}
  mfa: {otp: {name: teleport, keychain: `+kc+`}}
otp_key: master
flows: {a: {steps: [{run: "true"}]}}
`)
	byCommand := writeConfig(t, `
secrets: {master: {command: 'printf %s "$TEST_MASTER"'}}
otp_key: master
flows: {a: {steps: [{run: "true"}]}}
`)
	slow := writeConfig(t, "secrets: {master: {command: 'sleep 5'}}\notp_key: master\nflows: {a: {steps: [{run: \"true\"}]}}\n")
	broken := writeConfig(t, "flows: {a: {steps: [{run: \"true\"}]}}\notp_key: nope\n")
	asked := typeKey(t, key, nil)
	t.Setenv("TEST_MASTER", key)

	// Migrating with the configured key: it is the saved copy, so nothing is typed.
	code, out, errs := run("otp", "key", "migrate", "--keychain", kc, "-c", cfg)
	if code != exitOK || *asked != 0 || !strings.Contains(out, "✅ encrypted teleport") {
		t.Fatalf("migrate with the configured key: %d asked=%d %q %q", code, *asked, out, errs)
	}
	// With the config, the key comes from the secret it names, for otp commands and for flows.
	for _, args := range [][]string{{"otp", "code", "teleport", "--keychain", kc, "-c", cfg}, {"otp", "code", "teleport", "--keychain", kc, "-c", byCommand}, {"secrets", "check", "mfa", "-c", cfg}} {
		t.Setenv("TEST_MASTER", key)
		if code, out, errs := run(args...); code != exitOK || *asked != 0 || strings.Contains(out+errs, key) {
			t.Fatalf("%v with the configured key: %d asked=%d %q %q", args, code, *asked, out, errs)
		}
		// A variable that held the key (the env source) is gone once it was read.
		if args[len(args)-1] == cfg && os.Getenv("TEST_MASTER") != "" {
			t.Fatalf("%v left the key in the environment", args)
		}
	}
	t.Setenv("TEST_MASTER", key)
	code, out, _ = run("otp", "key", "status", "--keychain", kc, "-c", cfg)
	if code != exitOK || !strings.Contains(out, "otp_key (secret master) provides that key") {
		t.Fatalf("status with the configured key: %d %q", code, out)
	}
	// Without otp_key nothing is read: the same key in the same place is not found, and the
	// terminal is asked.
	if code, _, errs := run("otp", "code", "teleport", "--keychain", kc); code != exitOK || *asked != 1 {
		t.Fatalf("without otp_key the terminal is asked: %d asked=%d %q", code, *asked, errs)
	}
	// The environment comes first.
	t.Setenv("TEST_MASTER", other)
	if code, _, errs := runKey(t, key, "otp", "code", "teleport", "--keychain", kc, "-c", cfg); code != exitOK || *asked != 1 {
		t.Fatalf("the environment wins: %d asked=%d %q", code, *asked, errs)
	}

	// A configured key that is not the accounts' key, or is no key, is an error, not a reason
	// to ask.
	if code, _, errs := run("otp", "code", "teleport", "--keychain", kc, "-c", cfg); code != exitUsage || *asked != 1 || !strings.Contains(errs, "does not match") || !strings.Contains(errs, "otp_key (secret master)") {
		t.Fatalf("another key from the config: %d asked=%d %q", code, *asked, errs)
	}
	t.Setenv("TEST_MASTER", "hunter2")
	if code, _, errs := run("otp", "code", "teleport", "--keychain", kc, "-c", cfg); code != exitUsage || *asked != 1 || !strings.Contains(errs, "otp_key (secret master): not a valid OTP master key") || strings.Contains(errs, "hunter2") {
		t.Fatalf("no key from the config: %d asked=%d %q", code, *asked, errs)
	}
	// A source that has nothing says so, and the terminal is next.
	t.Setenv("TEST_MASTER", "")
	code, _, errs = run("otp", "code", "teleport", "--keychain", kc, "-c", cfg)
	if code != exitOK || *asked != 2 || !strings.Contains(errs, "🟡 otp_key (secret master) gave no master key") {
		t.Fatalf("an empty source: %d asked=%d %q", code, *asked, errs)
	}
	// So does a config that cannot be used, or is not where -c says: the otp commands still work.
	for i, c := range []string{broken, filepath.Join(t.TempDir(), "typo.yaml")} {
		code, _, errs = run("otp", "code", "teleport", "--keychain", kc, "-c", c)
		if code != exitOK || *asked != 3+i || !strings.Contains(errs, "🟡 the config cannot be used to find the master key") {
			t.Fatalf("an unusable config %s: %d asked=%d %q", c, code, *asked, errs)
		}
	}
	// A source that does not answer in time is an error: nothing is asked afterwards.
	oldWait := masterKeyWait
	masterKeyWait = 200 * time.Millisecond
	t.Cleanup(func() { masterKeyWait = oldWait })
	if code, _, errs := run("otp", "code", "teleport", "--keychain", kc, "-c", slow); code != exitUsage || *asked != 4 || !strings.Contains(errs, "otp_key (secret master) did not provide the master key within 200ms") {
		t.Fatalf("a source that does not answer: %d asked=%d %q", code, *asked, errs)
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
