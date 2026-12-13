package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/secret"
)

// With AUTOFLOW_STORE_FILE the passwords (and OTP accounts) live in that file instead of the
// platform secret store: it takes nothing without a master key, records the first one it is
// written with, and flows read their pass sources from it.
func TestCLIStoreFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "store.json")
	t.Setenv(secret.StoreFileEnv, file)
	key := newKeyText(t)

	passInput(t, cliPassword+"\n")
	if code, _, errs := run("pass", "add", "teleport", "--user", "alice"); code != exitUsage || !strings.Contains(errs, "a store file only holds encrypted entries") {
		t.Fatalf("add without a key: %d %q", code, errs)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("nothing may be written without a key: %v", err)
	}

	passInput(t, cliPassword+"\n")
	if code, _, errs := runKey(t, key, "pass", "add", "teleport", "--user", "alice"); code != exitOK {
		t.Fatalf("add: %d %q", code, errs)
	}
	b, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(b), cliPassword) || !strings.Contains(string(b), "autoflow-pass") {
		t.Fatalf("store file: %v %s", err, b)
	}
	if code, out, errs := runKey(t, key, "pass", "show", "teleport"); code != exitOK || out != cliPassword+"\n" {
		t.Fatalf("show: %d %q %q", code, out, errs)
	}
	if code, out, errs := runKey(t, key, "otp", "key", "status"); code != exitOK || !strings.Contains(out, "store file "+file) || !strings.Contains(out, "1 password(s)") {
		t.Fatalf("key status: %d %q %q", code, out, errs)
	}

	// A flow reads the entry from the file: the user name in a template, the password as a secret.
	cfg := writeConfig(t, `
secrets:
  pw: {pass: {name: teleport}}
flows:
  who:
    steps:
      - run: [echo, "user {{.pass.teleport.user}}"]
`)
	if code, out, errs := runKey(t, key, "run", "who", "-c", cfg); code != exitOK || !strings.Contains(out, "user alice") {
		t.Fatalf("run: %d %q %q", code, out, errs)
	}
	if code, out, errs := runKey(t, key, "secrets", "check", "-c", cfg); code != exitOK || !strings.Contains(squash(out), "pw pass, length") {
		t.Fatalf("secrets check: %d %q %q", code, out, errs)
	}

	// A keychain file and a store file are two answers to the same question.
	if code, _, errs := runKey(t, key, "pass", "list", "--keychain", "/nonexistent.keychain"); code != exitUsage || !strings.Contains(errs, "cannot be combined") {
		t.Fatalf("--keychain with a store file: %d %q", code, errs)
	}
	// A config may be shared with a machine that has a keychain: the entry is read from the
	// store file all the same, and that is said.
	cfg = writeConfig(t, `
secrets:
  pw: {pass: {name: teleport, keychain: /nonexistent.keychain}}
flows:
  who:
    steps:
      - run: [echo, hi]
`)
	if code, out, errs := runKey(t, key, "secrets", "check", "-c", cfg); code != exitOK || !strings.Contains(squash(out), "pw pass, length") ||
		!strings.Contains(errs, "the keychain /nonexistent.keychain named in the config is not used") {
		t.Fatalf("secrets check with a keychain in the config: %d %q %q", code, out, errs)
	}
}

// The first write to a store file asks on the terminal for the key it will record, twice,
// since nothing exists yet to check it against. Reading a file that is not there asks for
// nothing.
func TestCLIStoreFileAsksForItsFirstKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "store.json")
	t.Setenv(secret.StoreFileEnv, file)
	asked := typeKey(t, newKeyText(t), nil)

	if code, _, errs := run("pass", "list"); code != exitOK || *asked != 0 {
		t.Fatalf("list of a new file: %d, asked %d times, %q", code, *asked, errs)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("reading may not create the file: %v", err)
	}
	passInput(t, cliPassword+"\n")
	if code, _, errs := run("pass", "add", "teleport"); code != exitOK || *asked != 2 {
		t.Fatalf("add: %d, asked %d times, %q", code, *asked, errs)
	}
	// From here on the file names its key: asked once, and checked against the file.
	if code, out, errs := run("pass", "show", "teleport"); code != exitOK || out != cliPassword+"\n" || *asked != 3 {
		t.Fatalf("show: %d %q, asked %d times, %q", code, out, *asked, errs)
	}
	typeKey(t, newKeyText(t), nil)
	if code, _, errs := run("pass", "show", "teleport"); code != exitUsage || !strings.Contains(errs, "does not match") {
		t.Fatalf("show with another key: %d %q", code, errs)
	}
}
