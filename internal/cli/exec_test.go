package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const execDoc = `
flows:
  tp:
    params: {who: {default: me, allow: [me, you]}}
    check: {run: [test, -f, "$DIR/{{.params.who}}"]}
    steps: [{run: 'echo logging in; echo x >> "$DIR/{{.params.who}}"'}]
  broken:
    check: {run: "false"}
    steps: [{run: "exit 5"}]
  nocheck: {steps: [{run: "true"}]}
  shell:
    check: {run: "false"}
    steps: [{interact: {run: [cat], success: [x], handoff: true}}]
`

// fakeExec records what exec would have become, and fails the way syscall.Exec does.
func fakeExec(t *testing.T) *[]string {
	t.Helper()
	old, got := execProcess, new([]string)
	execProcess = func(path string, argv, _ []string) error {
		*got = append([]string{path}, argv...)
		return errors.New("not in a test")
	}
	t.Cleanup(func() { execProcess = old })
	return got
}

func TestExecLogsInOnlyWhenNeeded(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, strings.ReplaceAll(execDoc, "$DIR", dir))
	got := fakeExec(t)
	args := []string{"exec", "tp", "-c", cfg, "--state-dir", filepath.Join(dir, "state"), "-p", "who=you", "--", "echo", "-n", "--", "hi"}
	for i, wantLogin := range []bool{true, false} {
		*got = nil
		_, out, errs := run(args...)
		if len(*got) != 5 || !filepath.IsAbs((*got)[0]) || !slices.Equal((*got)[1:], []string{"echo", "-n", "--", "hi"}) {
			t.Fatalf("run %d: started %q\n%s", i, *got, errs)
		}
		if out != "" {
			t.Errorf("run %d: stdout belongs to the command, got %q", i, out)
		}
		if login := strings.Contains(errs, "logging in"); login != wantLogin {
			t.Errorf("run %d: login %v, want %v\n%s", i, login, wantLogin, errs)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "you")); string(b) != "x\n" {
		t.Errorf("the flow should have run once with who=you: %q", b)
	}
}

func TestExecRefuses(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, strings.ReplaceAll(execDoc, "$DIR", dir))
	got := fakeExec(t)
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"tp"}, exitUsage, "then -- and the command"},
		{[]string{"tp", "--"}, exitUsage, "then -- and the command"},
		{[]string{"tp", "echo", "hi"}, exitUsage, "then -- and the command"},
		{[]string{"--", "tp", "echo"}, exitUsage, "then -- and the command"},
		{[]string{"nope", "--", "echo"}, exitUsage, "does not exist"},
		{[]string{"nocheck", "--", "echo"}, exitUsage, "has no check"},
		{[]string{"shell", "--", "echo"}, exitUsage, "handoff"},
		{[]string{"tp", "-p", "who=eve", "--", "echo"}, exitUsage, "not one of"},
		{[]string{"tp", "--", "no-such-program"}, exitUsage, "no-such-program"},
		{[]string{"broken", "--", "echo"}, exitFailed, "rc=5"},
	} {
		code, _, errs := run(append([]string{"exec", "-c", cfg, "--state-dir", dir}, c.args...)...)
		if code != c.code || !strings.Contains(errs, c.want) {
			t.Errorf("%q: exit %d, want %d with %q\n%s", c.args, code, c.code, c.want, errs)
		}
	}
	if *got != nil {
		t.Errorf("nothing should have started: %q", *got)
	}
	if _, err := os.Stat(filepath.Join(dir, "me")); err == nil {
		t.Error("a command that does not exist must not cost a login")
	}
}

// Ctrl-C while the check runs ends exec there: no login, no on_fail, no command.
func TestExecStopsWhenTheCheckIsInterrupted(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, strings.ReplaceAll(`
flows:
  tp:
    check: {run: "kill -INT $PPID; sleep 5"}
    steps: [{run: "touch $DIR/step"}]
    on_fail: [{run: "touch $DIR/on_fail"}]
`, "$DIR", dir))
	got := fakeExec(t)
	code, _, errs := run("exec", "tp", "-c", cfg, "--state-dir", filepath.Join(dir, "state"), "--", "echo")
	if code != exitFailed || *got != nil || strings.Contains(errs, "flow tp") {
		t.Errorf("exit %d, started %q\n%s", code, *got, errs)
	}
	for _, f := range []string{"step", "on_fail"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s ran after the interrupt", f)
		}
	}
}
