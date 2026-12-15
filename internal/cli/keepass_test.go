package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/secret"
)

const cliKeepassPass = "keepass test passphrase"

// newKeepassFile points the default KeePass database at a file in a temp dir, not created yet.
func newKeepassFile(t *testing.T) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "secrets.kdbx")
	t.Setenv(config.KeepassFileEnv, file)
	return file
}

// keepassInitDB creates the database with the passphrase typed on the (fake) terminal.
func keepassInitDB(t *testing.T) string {
	t.Helper()
	file := newKeepassFile(t)
	n := typeKey(t, cliKeepassPass, nil)
	code, out, errs := run("keepass", "init")
	if code != exitOK || out != "" || !strings.Contains(errs, "created the KeePass database "+file) {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	if *n != 2 {
		t.Fatalf("a new passphrase is asked for twice, was %d", *n)
	}
	return file
}

// autoflow creates a KeePass database, writes entries and reads them in flows; the passphrase
// comes from the terminal or from keepass.key and is checked first.
func TestCLIKeepassLifecycle(t *testing.T) {
	file := newKeepassFile(t)
	if code, _, errs := run("keepass", "ls"); code != exitUsage || !strings.Contains(errs, "autoflow keepass init") {
		t.Fatalf("ls before init: %d %q", code, errs)
	}
	keepassInitDB(t)
	if code, _, errs := run("keepass", "init"); code != exitFailed || !strings.Contains(errs, "already is a file") {
		t.Fatalf("second init: %d %q", code, errs)
	}

	passInput(t, "s3cret-pw\n")
	if code, _, errs := run("keepass", "set", "work/vpn"); code != exitOK || !strings.Contains(errs, "wrote the password of KeePass entry work/vpn") {
		t.Fatalf("set: %d %q", code, errs)
	}
	passInput(t, "alice\n")
	if code, _, errs := run("keepass", "set", "work/vpn", "--field", "UserName"); code != exitFailed || !strings.Contains(errs, "--force changes it") {
		t.Fatalf("set on an existing entry without --force: %d %q", code, errs)
	}
	passInput(t, "alice\n")
	if code, _, errs := run("keepass", "set", "work/vpn", "--field", "UserName", "--force"); code != exitOK {
		t.Fatalf("set --field: %d %q", code, errs)
	}
	passInput(t, "otpauth://totp/VPN:alice?secret="+cliSeed+"&issuer=VPN\n")
	if code, _, errs := run("keepass", "set", "work/vpn", "--field", "otp", "--force"); code != exitOK {
		t.Fatalf("set --field otp: %d %q", code, errs)
	}
	if code, out, errs := run("keepass", "ls"); code != exitOK || out != "work/vpn\n" {
		t.Fatalf("ls: %d %q %q", code, out, errs)
	}
	if raw, _ := os.ReadFile(file); bytes.Contains(raw, []byte("s3cret-pw")) || bytes.Contains(raw, []byte(cliSeed)) {
		t.Fatal("the database holds a value in the clear")
	}

	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	doc := `
secrets:
  pw:   {keepass: {entry: work/vpn}}
  user: {keepass: {entry: work/vpn, field: UserName}}
  code: {keepass: {entry: work/vpn, otp: true}}
%s
flows:
  login:
    steps:
      - interact:
          run: ["$FAKE", "-test.run=^$"]
          answers: [{expect: 'Password:', send: pw}]
`
	keyed := writeConfig(t, strings.Replace(doc, "%s", "  kk: {env: CLI_KEEPASS_KEY}\nkeepass: {key: kk}", 1))
	plain := writeConfig(t, strings.Replace(doc, "%s", "", 1))

	// keepass.key: nothing is asked.
	asked := typeKey(t, "never typed", nil)
	code, out, errs := run("secrets", "check", "pw", "user", "code", "-c", keyed)
	for _, want := range []string{"pw keepass, length 9", "user keepass, length 5", "code keepass, length 6"} {
		if !strings.Contains(squash(out), want) {
			t.Errorf("secrets check lacks %q", want)
		}
	}
	if code != exitOK || *asked != 0 {
		t.Fatalf("secrets check with keepass.key: %d %q %q asked %d", code, out, errs, *asked)
	}
	if _, ok := os.LookupEnv("CLI_KEEPASS_KEY"); ok {
		t.Fatal("the variable that holds the passphrase must not reach what autoflow starts")
	}

	// No keepass.key: asked on the terminal once, before anything is read.
	asked = typeKey(t, cliKeepassPass, nil)
	if code, out, errs := run("secrets", "check", "-c", plain); code != exitOK || !strings.Contains(squash(out), "pw keepass, length 9") || *asked != 1 {
		t.Fatalf("secrets check with a typed passphrase: %d %q %q asked %d", code, out, errs, *asked)
	}
	// A wrong one stops the command before a flow could start, and so does no terminal.
	typeKey(t, "wrong", nil)
	if code, _, errs := run("run", "login", "-c", plain); code != exitUsage || !strings.Contains(errs, "wrong passphrase") {
		t.Fatalf("run with a wrong passphrase: %d %q", code, errs)
	}
	typeKey(t, "", errNoTerminal)
	if code, _, errs := run("run", "login", "-c", plain); code != exitUsage || !strings.Contains(errs, "needs its passphrase") || !strings.Contains(errs, "keepass.key") {
		t.Fatalf("run without a terminal: %d %q", code, errs)
	}
	// --dry-run reads nothing, so it needs no passphrase.
	if code, _, errs := run("run", "login", "--dry-run", "-c", plain); code != exitOK {
		t.Fatalf("dry run: %d %q", code, errs)
	}
}

// keepass import copies autoflow's own entries (here from a store file) and config secrets;
// an existing entry is kept unless --force, and --dry-run writes nothing.
func TestCLIKeepassImport(t *testing.T) {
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
	keepassInitDB(t)
	t.Setenv("CLI_MASTER", key)
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	cfg := writeConfig(t, `
secrets:
  master: {env: CLI_MASTER}
  kk:     {env: CLI_KEEPASS_KEY}
  code:   {otp: {name: teleport}}
keepass: {key: kk}
flows: {x: {steps: [{run: "true"}]}}
`)
	if code, _, errs := runKey(t, key, "keepass", "import", "--secret", "code=x", "-c", cfg); code != exitUsage || !strings.Contains(errs, "only keychain, command and env sources") {
		t.Fatalf("import from an otp source: %d %q", code, errs)
	}
	if code, _, errs := runKey(t, key, "keepass", "import", "--secret", "master=x", "--secret", "master=x#Password", "-c", cfg); code != exitUsage || !strings.Contains(errs, "already gets its Password") {
		t.Fatalf("two sources for one field: %d %q", code, errs)
	}

	if code, _, errs := runKey(t, key, "keepass", "import", "--all", "--prefix", "af/", "--secret", "master=af/otp-key", "--dry-run", "-c", cfg); code != exitOK ||
		!strings.Contains(errs, "would write KeePass entry af/teleport: Password, URL, UserName, otp\n") || !strings.Contains(errs, "would write KeePass entry af/github: otp\n") || !strings.Contains(errs, "would write KeePass entry af/otp-key: Password from secret master\n") {
		t.Fatalf("dry run: %d %q", code, errs)
	}
	if _, out, _ := run("keepass", "ls", "-c", cfg); out != "" {
		t.Fatalf("a dry run wrote %q", out)
	}
	code, out, errs := runKey(t, key, "keepass", "import", "--all", "--prefix", "af/", "--secret", "master=af/otp-key", "-c", cfg)
	if code != exitOK || out != "" || !strings.Contains(errs, "📊 3 written, 0 skipped") || strings.Contains(errs, cliPassword) || strings.Contains(errs, key) {
		t.Fatalf("import: %d %q %q", code, out, errs)
	}
	if code, _, errs := runKey(t, key, "keepass", "import", "teleport", "--prefix", "af/", "-c", cfg); code != exitOK || !strings.Contains(errs, "af/teleport exists; skipped") {
		t.Fatalf("again: %d %q", code, errs)
	}

	// What KeePass now holds works as the sources it replaces: the password, the user, the
	// OTP account (otp: true on its otp field), and the master key behind otp_key.
	t.Setenv(secret.MasterKeyEnv, "")
	moved := writeConfig(t, `
secrets:
  kk:     {env: CLI_KEEPASS_KEY}
  pw:     {keepass: {entry: af/teleport}}
  user:   {keepass: {entry: af/teleport, field: UserName}}
  code:   {keepass: {entry: af/teleport, otp: true}}
  ghcode: {keepass: {entry: af/github, otp: true}}
  mk:     {keepass: {entry: af/otp-key}}
  stored: {pass: {name: teleport}}
keepass: {key: kk}
otp_key: mk
flows: {x: {steps: [{run: "true"}]}}
`)
	code, out, errs = run("secrets", "check", "pw", "user", "code", "ghcode", "mk", "stored", "-c", moved)
	for _, want := range []string{"pw keepass, length", "user keepass, length 5", "code keepass, length 6", "ghcode keepass, length 6", "mk keepass, length", "stored pass, length"} {
		if !strings.Contains(squash(out), want) {
			t.Errorf("secrets check lacks %q: %d %q %q", want, code, out, errs)
		}
	}
	if code != exitOK {
		t.Fatalf("secrets check: %d %q %q", code, out, errs)
	}

	// With the master key behind otp_key in KeePass, the database is first unlocked for the
	// config's entries only; import still sees every entry and skips those that exist.
	only := writeConfig(t, `
secrets:
  kk: {env: CLI_KEEPASS_KEY}
  mk: {keepass: {entry: af/otp-key}}
keepass: {key: kk}
otp_key: mk
flows: {x: {steps: [{run: "true"}]}}
`)
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass) // autoflow removed it after reading it
	typeKey(t, "", errNoTerminal)
	code, _, errs = run("keepass", "import", "--all", "--prefix", "af/", "-c", only)
	if code != exitOK || !strings.Contains(errs, "af/teleport exists; skipped") || !strings.Contains(errs, "af/github exists; skipped") {
		t.Fatalf("import with otp_key in KeePass: %d %q", code, errs)
	}
}

// A config that is there but cannot be loaded stops the keepass commands: the database it
// names may not be the default one. init checks the key file before asking.
func TestCLIKeepassConfigErrors(t *testing.T) {
	file := newKeepassFile(t)
	broken := writeConfig(t, "keepass: {file: /elsewhere.kdbx}\nsecrets: {a: {}}\n")
	for _, args := range [][]string{{"init"}, {"ls"}, {"set", "x"}, {"import", "--all"}} {
		if code, _, errs := run(append(append([]string{"keepass"}, args...), "-c", broken)...); code != exitUsage || !strings.Contains(errs, "set exactly one source") {
			t.Errorf("keepass %v with a broken config: %d %q", args, code, errs)
		}
	}
	missing := writeConfig(t, "keepass: {key_file: /no/such.key}\n")
	asked := typeKey(t, cliKeepassPass, nil)
	if code, _, errs := run("keepass", "init", "-c", missing); code != exitUsage || !strings.Contains(errs, "key_file") || *asked != 0 {
		t.Fatalf("init with a missing key file: %d %q asked %d", code, errs, *asked)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a database was created")
	}
}

// secrets check reports a locked database for each keepass secret and checks the others.
func TestCLIKeepassSecretsCheckLocked(t *testing.T) {
	newKeepassFile(t)
	t.Setenv("CLI_OTHER", "value")
	cfg := writeConfig(t, "secrets:\n  pw: {keepass: {entry: x}}\n  other: {env: CLI_OTHER}\n")
	code, out, errs := run("secrets", "check", "-c", cfg)
	if code == exitUsage || !strings.Contains(errs, "autoflow keepass init") || !strings.Contains(squash(out), "other env, length 5") || !strings.Contains(out, "pw") {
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

// keepass export writes what pass import reads: encrypted with the master key, a round trip
// through a store file gives the same values; --plain is in the clear; a path with / stops it.
func TestCLIKeepassExport(t *testing.T) {
	t.Setenv(secret.StoreFileEnv, filepath.Join(t.TempDir(), "store.json")) // never the real keychain
	keepassInitDB(t)
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	cfg := writeConfig(t, `
secrets:
  kk: {env: CLI_KEEPASS_KEY}
keepass: {key: kk}
`)
	passInput(t, cliPassword+"\n")
	if code, _, errs := run("keepass", "set", "teleport", "-c", cfg); code != exitOK {
		t.Fatalf("set: %d %q", code, errs)
	}
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	passInput(t, "otpauth://totp/Teleport:alice?secret="+cliSeed+"&issuer=Teleport\n")
	if code, _, errs := run("keepass", "set", "teleport", "--field", "otp", "--force", "-c", cfg); code != exitOK {
		t.Fatalf("set otp: %d %q", code, errs)
	}
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	passInput(t, "note\n")
	if code, _, errs := run("keepass", "set", "work/vpn", "--field", "Notes", "-c", cfg); code != exitOK {
		t.Fatalf("set work/vpn: %d %q", code, errs)
	}

	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	if code, _, errs := run("keepass", "export", "-c", cfg); code != exitUsage || !strings.Contains(errs, "or use --all") {
		t.Fatalf("no names: %d %q", code, errs)
	}
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	if code, out, errs := run("keepass", "export", "--all", "--plain", "-c", cfg); code != exitFailed || out != "" || !strings.Contains(errs, "work/vpn") {
		t.Fatalf("--all with a path: %d %q %q", code, out, errs)
	}
	// Encrypted needs the master key: none in the environment and no terminal.
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	t.Setenv(secret.MasterKeyEnv, "")
	_ = os.Unsetenv(secret.MasterKeyEnv) // t.Setenv restores it afterwards
	typeKey(t, "", errNoTerminal)
	if code, _, errs := run("keepass", "export", "teleport", "-c", cfg); code != exitUsage || !strings.Contains(errs, "--plain") {
		t.Fatalf("without a master key: %d %q", code, errs)
	}

	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	if code, _, errs := run("keepass", "export", "--all", "--prefix", "nope/", "--plain", "-c", cfg); code != exitOK || !strings.Contains(errs, "the export is empty") {
		t.Fatalf("an empty --all: %d %q", code, errs)
	}
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	code, out, errs := run("keepass", "export", "teleport", "--plain", "-c", cfg)
	var plain secret.Export
	if err := json.Unmarshal([]byte(out), &plain); code != exitOK || err != nil || plain.Format != secret.ExportFormat ||
		len(plain.Passwords) != 1 || plain.Passwords[0].Password != cliPassword || len(plain.OTP) != 1 || !strings.Contains(errs, "in the clear") {
		t.Fatalf("--plain: %d %q %q", code, out, errs)
	}

	key := newKeyText(t)
	file := filepath.Join(t.TempDir(), "backup.json")
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	code, out, errs = runKey(t, key, "keepass", "export", "teleport", "--out", file, "-c", cfg)
	if code != exitOK || out != "" || !strings.Contains(errs, "exported 1 password(s) and 1 OTP account(s) to "+file) {
		t.Fatalf("export: %d %q %q", code, out, errs)
	}
	raw, _ := os.ReadFile(file)
	if st, _ := os.Stat(file); bytes.Contains(raw, []byte(cliPassword)) || bytes.Contains(raw, []byte(cliSeed)) || st.Mode().Perm() != 0o600 {
		t.Fatalf("the export is not private and sealed: %s", raw)
	}
	t.Setenv("CLI_KEEPASS_KEY", cliKeepassPass)
	if code, _, errs := runKey(t, key, "keepass", "export", "teleport", "--out", file, "-c", cfg); code != exitFailed || !strings.Contains(errs, "exists already") {
		t.Fatalf("export over a file: %d %q", code, errs)
	}

	// Into autoflow's own store (the store file), and read back as pass and otp sources.
	if code, _, errs := runKey(t, key, "pass", "import", file); code != exitOK {
		t.Fatalf("pass import: %d %q", code, errs)
	}
	back := writeConfig(t, `
secrets:
  pw:   {pass: {name: teleport}}
  code: {otp: {name: teleport}}
flows: {x: {steps: [{run: "true"}]}}
`)
	code, out, errs = runKey(t, key, "secrets", "check", "pw", "code", "-c", back)
	if code != exitOK || !strings.Contains(squash(out), fmt.Sprintf("pw pass, length %d", len(cliPassword))) || !strings.Contains(squash(out), "code otp, length 6") {
		t.Fatalf("secrets check after the round trip: %d %q %q", code, out, errs)
	}
}
