package flow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/secret"
)

// passStore is a Secret Service that holds one password entry, "teleport", for user alice.
// It records what was asked of it.
type passStore struct {
	sealed []byte
	calls  []string
}

func newPassStore(t *testing.T, key *secret.MasterKey, password string) *passStore {
	t.Helper()
	sealed, err := key.SealPass("teleport", []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	return &passStore{sealed: sealed}
}

func (p *passStore) run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	p.calls = append(p.calls, line)
	if line == "secret-tool lookup service "+secret.PassService+" account teleport" {
		return append([]byte{}, p.sealed...), nil
	}
	return nil, &secret.ExecError{Name: name, Code: 1, Err: errors.New("exit status 1")}
}

func (p *passStore) runStderr(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	p.calls = append(p.calls, line)
	if line == "secret-tool search --all service "+secret.PassService+" account teleport" {
		return fmt.Appendf(nil, "attribute.service = %s\nattribute.account = teleport\nattribute.meta = url=&user=alice\n", secret.PassService), nil
	}
	return nil, nil
}

func (p *passStore) use(key *secret.MasterKey) func(*Runner) {
	return func(r *Runner) {
		r.Secrets.Run, r.Secrets.RunStderr, r.Secrets.GOOS, r.Secrets.OTPKey = p.run, p.runStderr, "linux", key
	}
}

const passDoc = `
secrets:
  pw:  {pass: {name: teleport}}
  otp: {env: TEST_OTP}
flows:
  login:
    check: {run: "test -f $DIR/session"}
    steps:
      - run: "echo user={{.pass.teleport.user}} > $DIR/user"
      - interact:
          run: ["$FAKE", "-test.run=^$"]
          answers:
            - {expect: 'Password:', send: pw}
            - {expect: 'OTP:', send: otp}
          success: ['Logged in as alice']
      - run: "touch $DIR/session"
  done:
    check: {run: "true"}
    steps:
      - run: "echo {{.pass.nope.user}}"
  typo:
    steps:
      - run: "touch $DIR/started"
      - run: "echo {{.pass.nope.user}}"
  nourl:
    steps:
      - run: "touch $DIR/started"
      - run: "echo {{.pass.teleport.url}}"
`

// A stored password answers a prompt, and the entry's user name is available to templates.
func TestPassSourceAndTemplate(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "login")
	key, err := secret.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	store := newPassStore(t, key, "pw-123")
	r := e.runner(passDoc, store.use(key))
	if err := r.Run(context.Background(), "login", nil); err != nil {
		t.Fatalf("%v\nstderr:\n%s\nstdout:\n%s", err, e.stderr.String(), e.stdout.String())
	}
	all := e.stdout.String() + e.stderr.String()
	if strings.Contains(all, "pw-123") {
		t.Fatalf("the password leaked:\n%s", all)
	}
	if got, _ := os.ReadFile(filepath.Join(e.dir, "user")); strings.TrimSpace(string(got)) != "user=alice" {
		t.Fatalf("the template rendered %q", got)
	}
	searches := 0
	for _, c := range store.calls {
		if strings.Contains(c, "search") {
			searches++
		}
	}
	if searches != 1 {
		t.Fatalf("the entry's metadata was read %d times, want once:\n%s", searches, strings.Join(store.calls, "\n"))
	}
}

// Without the master key the password cannot be read; the user name still can.
func TestPassSourceLocked(t *testing.T) {
	e := newEnv(t)
	t.Setenv("AUTOFLOW_FAKE", "login")
	key, err := secret.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	store := newPassStore(t, key, "pw-123")
	r := e.runner(passDoc, store.use(nil))
	err = r.Run(context.Background(), "login", nil)
	if !errors.Is(err, secret.ErrOTPLocked) {
		t.Fatalf("run without the key: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(e.dir, "user")); strings.TrimSpace(string(got)) != "user=alice" {
		t.Fatalf("the template rendered %q", got)
	}
}

// A flow whose check passes is skipped without looking anything up: like its secrets, the
// logins it names are only needed when it runs.
func TestPassTemplateNotReadWhenSatisfied(t *testing.T) {
	e := newEnv(t)
	key, err := secret.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	store := newPassStore(t, key, "pw-123")
	r := e.runner(passDoc, store.use(nil))
	if out, err := r.RunOutcome(context.Background(), "done", nil); err != nil || !out.Skipped {
		t.Fatalf("a satisfied flow: %+v %v", out, err)
	}
	if len(store.calls) != 0 {
		t.Fatalf("the secret store was read for a flow that did not run:\n%s", strings.Join(store.calls, "\n"))
	}
}

// A template that reads an entry or a field that is not there stops the flow before its
// first step, as a usage error that says what is missing; the plan reports it too.
func TestPassTemplateMissing(t *testing.T) {
	for _, dry := range []bool{false, true} {
		for flow, want := range map[string]string{"typo": "no such password entry", "nourl": "the entry has no url (set it with autoflow pass edit teleport --url"} {
			e := newEnv(t)
			key, err := secret.NewMasterKey()
			if err != nil {
				t.Fatal(err)
			}
			r := e.runner(passDoc, newPassStore(t, key, "pw-123").use(key), func(r *Runner) { r.DryRun = dry })
			err = r.Run(context.Background(), flow, nil)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s (dry-run %v): %v", flow, dry, err)
			}
			if !errors.Is(err, ErrUsage) || e.exists("started") {
				t.Fatalf("%s (dry-run %v) should fail before the first step, as a usage error: %v", flow, dry, err)
			}
		}
	}
}
