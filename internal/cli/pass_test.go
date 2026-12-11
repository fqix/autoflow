package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/secret"
)

// passInput makes content the input of pass add and pass import -.
func passInput(t *testing.T, content string) {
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
	old := passStdin
	passStdin = f
	t.Cleanup(func() { passStdin = old; _ = f.Close() })
}

const cliPassword = `p@ss "w\ord 密码`

func TestCLIPassLifecycle(t *testing.T) {
	kc := newTestKeychain(t)
	key := newKeyText(t)
	pass := func(args ...string) (int, string, string) {
		t.Helper()
		return runKey(t, key, append(args, "--keychain", kc)...)
	}
	noSecrets := func(s string) {
		t.Helper()
		if strings.Contains(s, cliPassword) || strings.Contains(s, key) {
			t.Fatalf("a password or the key appeared in the output:\n%s", s)
		}
	}

	// A store without a master key takes no password, whether a key is at hand or not.
	passInput(t, cliPassword+"\n")
	if code, _, errs := run("pass", "add", "teleport", "--keychain", kc); code != exitUsage || !strings.Contains(errs, "otp key migrate") {
		t.Fatalf("add to an unprotected store: %d %q", code, errs)
	}
	passInput(t, cliPassword+"\n")
	if code, _, errs := pass("pass", "add", "teleport"); code != exitUsage || !strings.Contains(errs, "otp key migrate") {
		t.Fatalf("add to an unprotected store with a key: %d %q", code, errs)
	}
	if code, out, _ := run("pass", "list", "--keychain", kc); code != exitOK || !strings.Contains(out, "nothing stored yet") {
		t.Fatalf("empty list: %d %q", code, out)
	}
	if code, _, errs := pass("otp", "key", "migrate"); code != exitOK {
		t.Fatalf("migrate an empty store: %d %q", code, errs)
	}

	passInput(t, cliPassword+"\n")
	code, out, errs := pass("pass", "add", "teleport", "--user", "alice", "--url", "https://tp.example.com")
	if code != exitOK || out != "" || !strings.Contains(errs, "saved the password of teleport (user alice, URL https://tp.example.com)") {
		t.Fatalf("add: %d %q %q", code, out, errs)
	}
	noSecrets(out + errs)
	passInput(t, "other\n")
	if code, _, errs := pass("pass", "add", "teleport"); code != exitFailed || !strings.Contains(errs, "already exists") {
		t.Fatalf("add twice: %d %q", code, errs)
	}
	for name, input := range map[string]string{"bad name!": "x\n", "empty": "\n"} {
		passInput(t, input)
		if code, _, _ := pass("pass", "add", name); code != exitUsage {
			t.Fatalf("add %q should be a usage error: %d", name, code)
		}
	}
	// Without the key the password stays locked, and nothing is asked for (no terminal).
	if code, out, errs := run("pass", "show", "teleport", "--keychain", kc); code != exitUsage || out != "" || !strings.Contains(errs, "protected by a master key") {
		t.Fatalf("show without the key: %d %q %q", code, out, errs)
	}
	if code, out, errs := pass("pass", "show", "teleport"); code != exitOK || out != cliPassword+"\n" || errs != "" {
		t.Fatalf("show: %d %q %q", code, out, errs)
	}
	if code, _, errs := pass("pass", "show", "nope"); code != exitUsage || !strings.Contains(errs, "not found") {
		t.Fatalf("show a missing entry: %d %q", code, errs)
	}

	// gen prints the new password on stdout, and nothing else there.
	code, gen, errs := pass("pass", "gen", "vpn", "--length", "20", "--no-symbols")
	if code != exitOK || !regexp.MustCompile(`^[A-Za-z0-9]{20}\n$`).MatchString(gen) || strings.Contains(errs, strings.TrimSpace(gen)) {
		t.Fatalf("gen: %d %q %q", code, gen, errs)
	}
	if code, out, _ := pass("pass", "show", "vpn"); code != exitOK || out != gen {
		t.Fatalf("show the generated password: %d %q, want %q", code, out, gen)
	}
	if code, _, errs := pass("pass", "gen", "vpn2", "--length", "4"); code != exitUsage || !strings.Contains(errs, "--length") {
		t.Fatalf("gen with a short length: %d %q", code, errs)
	}

	// An OTP account of the same name belongs to the same login.
	withStdin(t, "otpauth://totp/Teleport:alice?"+"secret="+cliSeed+"&issuer=Teleport\n")
	if code, _, errs := pass("otp", "add", "teleport"); code != exitOK {
		t.Fatalf("otp add: %d %q", code, errs)
	}
	code, out, _ = pass("pass", "list")
	if code != exitOK || !strings.Contains(squash(out), "| teleport | alice | https://tp.example.com | yes | yes |") || !strings.Contains(squash(out), "| vpn | - | - | yes | - |") {
		t.Fatalf("list: %d\n%s", code, out)
	}
	noSecrets(out)
	if code, _, errs := pass("pass", "edit", "teleport"); code != exitUsage || !strings.Contains(errs, "nothing to change") {
		t.Fatalf("edit without a change: %d %q", code, errs)
	}
	if code, out, errs := pass("pass", "edit", "teleport", "--user", "bob", "--url", ""); code != exitOK || !strings.Contains(out, "user bob, URL -") {
		t.Fatalf("edit: %d %q %q", code, out, errs)
	}
	var logins []passLogin
	code, out, _ = pass("pass", "list", "--json")
	if err := json.Unmarshal([]byte(out), &logins); code != exitOK || err != nil || len(logins) != 2 ||
		logins[0] != (passLogin{Name: "teleport", User: "bob", Password: true, OTP: true}) || logins[1] != (passLogin{Name: "vpn", Password: true}) {
		t.Fatalf("list --json: %d %v\n%s", code, err, out)
	}
	if code, out, _ := pass("pass", "show", "teleport"); code != exitOK || out != cliPassword+"\n" {
		t.Fatalf("edit changed the password: %d %q", code, out)
	}
	if code, out, _ := pass("otp", "key", "status"); code != exitOK || !strings.Contains(out, "2 password(s), always encrypted") {
		t.Fatalf("status: %d %q", code, out)
	}

	// A flow sends the password and reads the user name.
	dir := t.TempDir()
	cfg := writeConfig(t, `
secrets:
  pw: {pass: {name: teleport, keychain: "`+kc+`"}}
flows:
  who:
    steps: [{run: "echo user={{.pass.teleport.user}} > `+dir+`/user"}]
  nope:
    steps: [{run: "echo {{.pass.missing.user}}"}]
  where:
    steps: [{run: "touch `+dir+`/started"}, {run: "echo {{.pass.teleport.url}}"}]
`)
	if code, out, _ := runKey(t, key, "secrets", "check", "pw", "-c", cfg); code != exitOK || !strings.Contains(out, "✅ pw  pass, length ") {
		t.Fatalf("secrets check: %d %q", code, out)
	}
	if code, out, _ := run("secrets", "check", "pw", "-c", cfg); code != exitFailed || !strings.Contains(out, "protected by a master key") {
		t.Fatalf("secrets check without the key: %d %q", code, out)
	}
	// Reading the user name needs no key.
	if code, _, errs := run("run", "who", "-c", cfg); code != exitOK {
		t.Fatalf("run who: %d %q", code, errs)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "user")); strings.TrimSpace(string(got)) != "user=bob" {
		t.Fatalf("the template rendered %q", got)
	}
	if code, _, errs := run("run", "nope", "-c", cfg, "--dry-run"); code != exitUsage || !strings.Contains(errs, "no such password entry") {
		t.Fatalf("a flow that reads a missing entry: %d %q", code, errs)
	}
	// The URL was cleared above: a flow that reads it stops before its first step.
	code, _, errs = run("run", "where", "-c", cfg)
	if _, err := os.Stat(filepath.Join(dir, "started")); code != exitUsage || !strings.Contains(errs, "the entry has no url") || err == nil {
		t.Fatalf("a flow that reads a field that is not set: %d %q (started: %v)", code, errs, err == nil)
	}

	// Rotation takes the passwords along.
	next := newKeyText(t)
	t.Setenv(secret.MasterKeyNewEnv, next)
	code, out, errs = pass("otp", "key", "rotate")
	if code != exitOK || strings.Count(out, "✅ re-encrypted") != 3 || !strings.Contains(out, "✅ re-encrypted password vpn") {
		t.Fatalf("rotate: %d %q %q", code, out, errs)
	}
	if code, _, errs := pass("pass", "show", "teleport"); code != exitUsage || !strings.Contains(errs, "does not match") {
		t.Fatalf("show with the old key: %d %q", code, errs)
	}
	key = next
	if code, out, _ := pass("pass", "show", "teleport"); code != exitOK || out != cliPassword+"\n" {
		t.Fatalf("show after rotation: %d %q", code, out)
	}

	if code, _, errs := pass("pass", "rm", "vpn"); code != exitUsage || !strings.Contains(errs, "--yes") {
		t.Fatalf("rm without --yes: %d %q", code, errs)
	}
	if code, out, _ := pass("pass", "rm", "vpn", "--yes"); code != exitOK || !strings.Contains(out, "deleted the password of vpn") {
		t.Fatalf("rm: %d %q", code, out)
	}
	// Deleting the password leaves the OTP account of the same name.
	if code, _, _ := pass("pass", "rm", "teleport", "--yes"); code != exitOK {
		t.Fatal("rm teleport")
	}
	if code, out, _ := pass("pass", "list"); code != exitOK || !strings.Contains(squash(out), "| teleport | - | - | - | yes |") || strings.Contains(out, "vpn") {
		t.Fatalf("list after rm: %d\n%s", code, out)
	}
	if code, _, errs := pass("pass", "bogus"); code != exitUsage || !strings.Contains(errs, `unknown command "bogus" for "autoflow pass"`) {
		t.Fatalf("unknown action: %d %q", code, errs)
	}
}

func TestCLIPassExportImport(t *testing.T) {
	kc, kc2 := newTestKeychain(t), newTestKeychain(t)
	key := newKeyText(t)
	on := func(kc string, args ...string) (int, string, string) {
		t.Helper()
		return runKey(t, key, append(args, "--keychain", kc)...)
	}
	for _, k := range []string{kc, kc2} {
		if code, _, errs := on(k, "otp", "key", "migrate"); code != exitOK {
			t.Fatalf("migrate: %d %q", code, errs)
		}
	}
	passInput(t, cliPassword+"\n")
	if code, _, errs := on(kc, "pass", "add", "teleport", "--user", "alice"); code != exitOK {
		t.Fatalf("add: %d %q", code, errs)
	}
	withStdin(t, "otpauth://totp/Teleport:alice?"+"secret="+cliSeed+"&issuer=Teleport\n")
	if code, _, errs := on(kc, "otp", "add", "teleport"); code != exitOK {
		t.Fatalf("otp add: %d %q", code, errs)
	}

	// Encrypted, into a file that only the user can read and that is not overwritten.
	file := filepath.Join(t.TempDir(), "export.json")
	code, out, errs := on(kc, "pass", "export", "--out", file)
	if code != exitOK || out != "" || !strings.Contains(errs, "exported 1 password(s) and 1 OTP account(s)") || !strings.Contains(errs, "needs master key") {
		t.Fatalf("export: %d %q %q", code, out, errs)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Fatalf("the export has mode %v", st.Mode().Perm())
	}
	if s := string(data); strings.Contains(s, cliPassword) || strings.Contains(s, cliSeed) || strings.Contains(s, key) || !strings.Contains(s, `"sealed": "autoflow-pass-v1:`) {
		t.Fatalf("the encrypted export:\n%s", s)
	}
	if code, _, errs := on(kc, "pass", "export", "--out", file); code != exitFailed || !strings.Contains(errs, "exists already") {
		t.Fatalf("export over an existing file: %d %q", code, errs)
	}
	if code, _, errs := on(kc, "pass", "export", "nope"); code != exitFailed || !strings.Contains(errs, "nothing is stored under") {
		t.Fatalf("export an unknown name: %d %q", code, errs)
	}

	if code, out, _ := on(kc2, "pass", "import", file, "--dry-run"); code != exitOK || !strings.Contains(out, "would import password teleport") || !strings.Contains(out, "would import OTP account teleport") {
		t.Fatalf("import --dry-run: %d %q", code, out)
	}
	if code, out, _ := on(kc2, "pass", "list"); code != exitOK || !strings.Contains(out, "nothing stored yet") {
		t.Fatalf("a dry-run wrote: %d %q", code, out)
	}
	if code, out, errs := on(kc2, "pass", "import", file); code != exitOK || !strings.Contains(out, "✅ imported password teleport") || !strings.Contains(out, "✅ imported OTP account teleport") {
		t.Fatalf("import: %d %q %q", code, out, errs)
	}
	if code, out, _ := on(kc2, "pass", "import", file); code != exitOK || strings.Count(out, "kept") != 2 {
		t.Fatalf("second import: %d %q", code, out)
	}
	if code, out, _ := on(kc2, "pass", "show", "teleport"); code != exitOK || out != cliPassword+"\n" {
		t.Fatalf("show the imported password: %d %q", code, out)
	}
	if code, out, _ := on(kc2, "otp", "code", "teleport"); code != exitOK || !regexp.MustCompile(`^\d{6}\n$`).MatchString(out) {
		t.Fatalf("code of the imported account: %d %q", code, out)
	}
	if code, out, _ := on(kc2, "pass", "list"); !strings.Contains(squash(out), "| teleport | alice | - | yes | yes |") {
		t.Fatalf("list after import: %d\n%s", code, out)
	}

	// Another key, or none, cannot read the encrypted export.
	other := newKeyText(t)
	kc3 := newTestKeychain(t)
	if code, _, errs := runKey(t, other, "otp", "key", "migrate", "--keychain", kc3); code != exitOK {
		t.Fatalf("migrate: %d %q", code, errs)
	}
	if code, _, errs := runKey(t, other, "pass", "import", file, "--keychain", kc3); code != exitUsage || !strings.Contains(errs, "the key at hand is") {
		t.Fatalf("import with another key: %d %q", code, errs)
	}
	if code, _, errs := run("pass", "import", file, "--keychain", kc3); code != exitUsage || !strings.Contains(errs, "protected by a master key") {
		t.Fatalf("import without a key: %d %q", code, errs)
	}

	// In the clear, on stdout, and from there into a store with another key.
	code, plain, errs := on(kc, "pass", "export", "--plain")
	if code != exitOK || !strings.Contains(plain, `"password": "p@ss \"w\\ord 密码"`) || !strings.Contains(plain, cliSeed) || !strings.Contains(errs, "in the clear") {
		t.Fatalf("export --plain: %d %q %q", code, plain, errs)
	}
	passInput(t, plain)
	if code, out, errs := runKey(t, other, "pass", "import", "-", "--keychain", kc3); code != exitOK || strings.Count(out, "✅ imported") != 2 {
		t.Fatalf("import a plain export: %d %q %q", code, out, errs)
	}
	if code, out, _ := runKey(t, other, "pass", "show", "teleport", "--keychain", kc3); code != exitOK || out != cliPassword+"\n" {
		t.Fatalf("show after a plain import: %d %q", code, out)
	}
	// A file that is not an export is refused without repeating its content.
	passInput(t, `{"format": "autoflow-export-v1", "passwords": [{"name": "x", "password": "s3cret-in-file", "bogus": 1}]}`)
	if code, out, errs := on(kc2, "pass", "import", "-"); code != exitUsage || strings.Contains(out+errs, "s3cret-in-file") {
		t.Fatalf("import of a malformed file: %d %q %q", code, out, errs)
	}
	passInput(t, `{"format": "something-else"}`)
	if code, _, errs := on(kc2, "pass", "import", "-"); code != exitUsage || !strings.Contains(errs, "not an autoflow export") {
		t.Fatalf("import of another format: %d %q", code, errs)
	}
}
