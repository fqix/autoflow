package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/secret"
)

const cliGopassPass = "gopass test passphrase"

// isolateGopass gives the test its own, empty gopass home.
func isolateGopass(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("GOPASS_HOMEDIR", home)
	t.Setenv("GOPASS_CONFIG", "")
	t.Setenv("PASSWORD_STORE_DIR", "")
	t.Setenv("GOPASS_CONFIG_NOSYSTEM", "true")
	return home
}

// gopassInit sets up a store with the passphrase typed on the (fake) terminal.
func gopassInitStore(t *testing.T) {
	t.Helper()
	isolateGopass(t)
	n := typeKey(t, cliGopassPass, nil)
	code, out, errs := run("gopass", "init")
	if code != exitOK || out != "" || !strings.Contains(errs, "set up the gopass store") || !strings.Contains(errs, "new age identity age1") {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	if *n != 2 {
		t.Fatalf("a new passphrase is asked for twice, was %d", *n)
	}
}

// autoflow sets up a gopass store, writes entries and reads them in flows, without the gopass
// command; the passphrase comes from the terminal or from gopass_key and is checked first.
func TestCLIGopassLifecycle(t *testing.T) {
	gopassInitStore(t)
	if code, _, errs := run("gopass", "init"); code != exitFailed || !strings.Contains(errs, "already is a gopass store") {
		t.Fatalf("second init: %d %q", code, errs)
	}

	passInput(t, "s3cret-pw\n")
	if code, _, errs := run("gopass", "set", "work/vpn"); code != exitOK || !strings.Contains(errs, "wrote the password of gopass entry work/vpn") {
		t.Fatalf("set: %d %q", code, errs)
	}
	passInput(t, "alice\n")
	if code, _, errs := run("gopass", "set", "work/vpn", "--field", "user"); code != exitFailed || !strings.Contains(errs, "--force changes it") {
		t.Fatalf("set on an existing entry without --force: %d %q", code, errs)
	}
	passInput(t, "alice\n")
	if code, _, errs := run("gopass", "set", "work/vpn", "--field", "user", "--force"); code != exitOK {
		t.Fatalf("set --field: %d %q", code, errs)
	}
	if code, out, errs := run("gopass", "ls"); code != exitOK || out != "work/vpn\n" {
		t.Fatalf("ls: %d %q %q", code, out, errs)
	}

	t.Setenv("CLI_GOPASS_KEY", cliGopassPass)
	doc := `
secrets:
  pw:   {gopass: {name: work/vpn}}
  user: {gopass: {name: work/vpn, field: user}}
%s
flows:
  login:
    steps:
      - interact:
          run: ["$FAKE", "-test.run=^$"]
          answers: [{expect: 'Password:', send: pw}]
`
	keyed := writeConfig(t, strings.Replace(doc, "%s", "  gk: {env: CLI_GOPASS_KEY}\ngopass_key: gk", 1))
	plain := writeConfig(t, strings.Replace(doc, "%s", "", 1))

	// gopass_key: nothing is asked.
	asked := typeKey(t, "never typed", nil)
	if code, out, errs := run("secrets", "check", "pw", "user", "-c", keyed); code != exitOK || !strings.Contains(squash(out), "pw gopass, length 9") || !strings.Contains(squash(out), "user gopass, length 5") || *asked != 0 {
		t.Fatalf("secrets check with gopass_key: %d %q %q asked %d", code, out, errs, *asked)
	}
	if _, ok := os.LookupEnv("CLI_GOPASS_KEY"); ok {
		t.Fatal("the variable that holds the passphrase must not reach what autoflow starts")
	}

	// No gopass_key: asked on the terminal once, before anything is read.
	asked = typeKey(t, cliGopassPass, nil)
	if code, out, errs := run("secrets", "check", "-c", plain); code != exitOK || !strings.Contains(squash(out), "pw gopass, length 9") || *asked != 1 {
		t.Fatalf("secrets check with a typed passphrase: %d %q %q asked %d", code, out, errs, *asked)
	}
	// A wrong one stops the command before a flow could start.
	typeKey(t, "wrong", nil)
	if code, _, errs := run("run", "login", "-c", plain); code != exitUsage || !strings.Contains(errs, "the passphrase does not open") {
		t.Fatalf("run with a wrong passphrase: %d %q", code, errs)
	}
}

// gopass import copies autoflow's own entries (here from a store file) and config secrets;
// an existing entry is kept unless --force, and --dry-run writes nothing.
func TestCLIGopassImport(t *testing.T) {
	file := filepath.Join(t.TempDir(), "store.json")
	t.Setenv(secret.StoreFileEnv, file)
	key := newKeyText(t)
	passInput(t, cliPassword+"\n")
	if code, _, errs := runKey(t, key, "pass", "add", "teleport", "--user", "alice", "--url", "https://tp.example.com"); code != exitOK {
		t.Fatalf("pass add: %d %q", code, errs)
	}
	otpInput(t, "otpauth://totp/Teleport:alice?"+"secret="+cliSeed+"&issuer=Teleport\n")
	if code, _, errs := runKey(t, key, "otp", "add", "teleport"); code != exitOK {
		t.Fatalf("otp add: %d %q", code, errs)
	}
	otpInput(t, "otpauth://totp/GitHub:alice?"+"secret="+cliSeed+"&issuer=GitHub\n")
	if code, _, errs := runKey(t, key, "otp", "add", "github"); code != exitOK {
		t.Fatalf("otp add github: %d %q", code, errs)
	}
	gopassInitStore(t)
	t.Setenv("CLI_MASTER", key)
	cfg := writeConfig(t, `
secrets:
  master: {env: CLI_MASTER}
  code:   {otp: {name: teleport}}
flows: {x: {steps: [{run: "true"}]}}
`)

	if code, _, errs := runKey(t, key, "gopass", "import", "--all", "--prefix", "af/", "--secret", "master=af/otp-key", "--dry-run", "-c", cfg); code != exitOK ||
		!strings.Contains(errs, "would write gopass entry af/teleport: otpauth, password, url, user") || !strings.Contains(errs, "would write gopass entry af/github: otpauth\n") || !strings.Contains(errs, "would write gopass entry af/otp-key: password from secret master") {
		t.Fatalf("dry run: %d %q", code, errs)
	}
	if _, out, _ := run("gopass", "ls"); out != "" {
		t.Fatalf("a dry run wrote %q", out)
	}
	code, out, errs := runKey(t, key, "gopass", "import", "--all", "--prefix", "af/", "--secret", "master=af/otp-key", "-c", cfg)
	if code != exitOK || out != "" || !strings.Contains(errs, "📊 3 written, 0 skipped, 0 failed") || strings.Contains(errs, cliPassword) || strings.Contains(errs, key) {
		t.Fatalf("import: %d %q %q", code, out, errs)
	}
	if code, _, errs := runKey(t, key, "gopass", "import", "teleport", "--prefix", "af/"); code != exitOK || !strings.Contains(errs, "af/teleport exists; skipped") {
		t.Fatalf("again: %d %q", code, errs)
	}

	// What gopass now holds works as the sources it replaces: the password, the user, the
	// OTP account (otp: true on its otpauth line), and the master key behind otp_key.
	t.Setenv(secret.MasterKeyEnv, "")
	t.Setenv("CLI_GOPASS_KEY", cliGopassPass)
	moved := writeConfig(t, `
secrets:
  gk:     {env: CLI_GOPASS_KEY}
  pw:     {gopass: {name: af/teleport}}
  user:   {gopass: {name: af/teleport, field: user}}
  code:   {gopass: {name: af/teleport, otp: true}}
  ghcode: {gopass: {name: af/github, otp: true}}
  mk:     {gopass: {name: af/otp-key}}
  stored: {pass: {name: teleport}}
gopass_key: gk
otp_key: mk
flows: {x: {steps: [{run: "true"}]}}
`)
	code, out, errs = run("secrets", "check", "pw", "user", "code", "ghcode", "mk", "stored", "-c", moved)
	for _, want := range []string{"pw gopass, length", "user gopass, length 5", "code gopass, length 6", "ghcode gopass, length 6", "mk gopass, length", "stored pass, length"} {
		if !strings.Contains(squash(out), want) {
			t.Errorf("secrets check lacks %q: %d %q %q", want, code, out, errs)
		}
	}
	if code != exitOK {
		t.Fatalf("secrets check: %d %q %q", code, out, errs)
	}
}

func otpInput(t *testing.T, content string) {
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
