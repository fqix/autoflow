package keep

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

// notifyTo appends one line per notification to $DIR/notes.
const notifyTo = `'printf "%s|%s|%s|%s\n" "$AUTOFLOW_EVENT" "$AUTOFLOW_ENTRY" "$AUTOFLOW_STATUS" "$AUTOFLOW_FAILURES" >> $DIR/notes'`

func (h *harness) notes() []string {
	b, _ := os.ReadFile(filepath.Join(h.dir, "notes"))
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func (h *harness) touch(name string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.dir, name), nil, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func TestNotifyDefaultOnlyDisabled(t *testing.T) {
	h := newHarness(t, "keep: [{flow: bad, interval: 30m, max_failures: 2}]\nnotify: {run: "+notifyTo+"}\n")
	k := h.keeper()
	mustInit(t, k, false)
	h.now = k.Pass(context.Background(), false) // 1st failure: retried, no notification by default
	if n := h.notes(); len(n) != 0 {
		t.Fatalf("a retried failure should not notify by default: %v", n)
	}
	k.Pass(context.Background(), false) // 2nd failure: disabled
	want := []string{"disabled|bad|disabled|2"}
	if n := h.notes(); strings.Join(n, "\n") != strings.Join(want, "\n") {
		t.Fatalf("notes = %v, want %v\n%s", n, want, h.log.String())
	}
	if !h.state(k, "bad").Alerted || !strings.Contains(h.log.String(), "[bad] sent disabled notification") {
		t.Fatalf("the alert should be recorded: %+v\n%s", h.state(k, "bad"), h.log.String())
	}
	// A disabled entry is not handled again, so it is not announced again either.
	h.now = h.now.Add(time.Hour)
	k.Pass(context.Background(), true)
	// Fixed and reset: recovered is not subscribed, so nothing more is sent, and the flag clears.
	h.touch("never")
	k.resetAll()
	k.Pass(context.Background(), true)
	if n := h.notes(); len(n) != 1 {
		t.Fatalf("notes = %v, want only the disabled one", n)
	}
	if st := h.state(k, "bad"); st.Status != StatusOK || st.Alerted {
		t.Fatalf("after the fix: %+v", st)
	}
}

func TestNotifyFailedRecoveredRenewed(t *testing.T) {
	h := newHarness(t, "keep: [{flow: bad, interval: 30m, max_failures: 5}, {flow: sess, interval: 30m}]\n"+
		"notify: {run: "+notifyTo+", on: [failed, recovered, renewed]}\n")
	t.Setenv("NEWEXP", h.now.Add(time.Hour).Format(time.RFC3339))
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false) // bad fails once; sess is invalid and gets renewed
	h.touch("never")                    // bad's session is valid again
	h.now = h.now.Add(2 * time.Minute)
	k.Pass(context.Background(), true)
	h.now = h.now.Add(2 * time.Minute)
	k.Pass(context.Background(), true) // nothing changed: no more notifications
	want := []string{"failed|bad|failed|1", "renewed|sess|renewed|0", "recovered|bad|ok|0"}
	if n := h.notes(); strings.Join(n, "\n") != strings.Join(want, "\n") {
		t.Fatalf("notes = %v, want %v\n%s", n, want, h.log.String())
	}
	if h.state(k, "bad").Alerted {
		t.Fatal("recovered should clear the alert")
	}
}

// The alert survives a restart (it lives in the state file), so recovered still follows it.
func TestNotifyRecoveredAfterRestartAndReset(t *testing.T) {
	doc := "keep: [{flow: bad, max_failures: 1}]\nnotify: {run: " + notifyTo + ", on: [disabled, recovered]}\n"
	h := newHarness(t, doc)
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	h.touch("never")
	k2 := h.keeper()
	mustInit(t, k2, true) // autoflow keep --reset after the fix
	k2.Pass(context.Background(), false)
	want := []string{"disabled|bad|disabled|1", "recovered|bad|ok|0"}
	if n := h.notes(); strings.Join(n, "\n") != strings.Join(want, "\n") {
		t.Fatalf("notes = %v, want %v\n%s", n, want, h.log.String())
	}
}

// Error text reaches the command only as environment variables, so it is never run as shell code.
func TestNotifyDoesNotEvaluateErrorText(t *testing.T) {
	h := newHarness(t, `
  inj:
    check: {run: "test -f $DIR/never4"}
    steps: [{name: "$(touch $DIR/pwned) `+"`touch $DIR/pwned`"+`", run: "exit 1"}]
keep: [{flow: inj, max_failures: 1}]
notify: {run: 'echo "$AUTOFLOW_MESSAGE" > $DIR/msg; echo "$AUTOFLOW_ERROR" > $DIR/err'}
`)
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	msg, _ := os.ReadFile(filepath.Join(h.dir, "msg"))
	errText, _ := os.ReadFile(filepath.Join(h.dir, "err"))
	if !strings.Contains(string(msg), "inj disabled: ") || !strings.Contains(string(msg), "autoflow keep --reset") {
		t.Fatalf("message = %q\n%s", msg, h.log.String())
	}
	if !strings.Contains(string(errText), "$(touch") {
		t.Fatalf("the error text should arrive verbatim: %q", errText)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "pwned")); err == nil {
		t.Fatal("error text was evaluated by the shell")
	}
}

func TestNotifyFailureAndTimeoutOnlyLogged(t *testing.T) {
	for name, tc := range map[string]struct{ notify, want string }{
		"exit code": {`{run: "echo boom; exit 3"}`, "disabled notification not sent: notify command failed"},
		"timeout":   {`{run: "sleep 30", timeout: 200ms}`, "notify command timed out after 200ms"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, "keep: [{flow: bad, max_failures: 1}]\nnotify: "+tc.notify+"\n")
			k := h.keeper()
			mustInit(t, k, false)
			start := time.Now()
			k.Pass(context.Background(), false)
			if d := time.Since(start); d > 10*time.Second {
				t.Fatalf("the pass waited %s for the notify command", d)
			}
			// Alerted stays clear: recovered must only follow an alert that went out.
			if st := h.state(k, "bad"); st.Status != StatusDisabled || st.Alerted {
				t.Fatalf("a failing notify command must not change the entry: %+v", st)
			}
			if !strings.Contains(h.log.String(), tc.want) {
				t.Fatalf("log should contain %q:\n%s", tc.want, h.log.String())
			}
			if name == "exit code" && !strings.Contains(h.log.String(), "[bad] notify: boom") {
				t.Fatalf("the command's output should be logged:\n%s", h.log.String())
			}
		})
	}
}

func TestSendTestNotice(t *testing.T) {
	doc := `
vars: {title: autoflow}
notify:
  run: [/bin/sh, -c, 'echo "$0: $AUTOFLOW_EVENT: $AUTOFLOW_MESSAGE"', "{{.vars.title}}"]
`
	cfg, err := config.Parse([]byte(doc), "test")
	if err != nil {
		t.Fatal(err)
	}
	if errs := config.Lint(cfg); len(errs) > 0 {
		t.Fatal(errs)
	}
	var out bytes.Buffer
	if err := Send(context.Background(), cfg, TestNotice(), &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != "autoflow: test: test notification from autoflow keep" {
		t.Fatalf("output = %q", got)
	}
	cfg.Notify = nil
	if err := Send(context.Background(), cfg, TestNotice(), &out); err == nil {
		t.Fatal("Send without a notify command should fail")
	}
}

// Error text can be anything a failed program printed: it must still reach the command.
func TestSendSanitizesEventText(t *testing.T) {
	cfg, err := config.Parse([]byte(`notify: {run: 'printf "%s|%s" "$AUTOFLOW_MESSAGE" "$AUTOFLOW_ERROR"'}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	n := Notice{Event: "disabled", Message: "a disabled:\n  line two\r\n\tline\x00 three",
		Entry: EntryState{ID: "a", LastError: "bin\x00ary"}}
	if err := Send(context.Background(), cfg, n, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "a disabled: line two line three|binary" {
		t.Fatalf("output = %q", got)
	}
}

// A command that leaves something running in the background still counts as sent.
func TestSendIgnoresBackgroundChild(t *testing.T) {
	cfg, err := config.Parse([]byte(`notify: {run: 'echo sent; sleep 20 &'}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	start := time.Now()
	if err := Send(context.Background(), cfg, TestNotice(), &out); err != nil {
		t.Fatalf("Send = %v", err)
	}
	if d := time.Since(start); d > 10*time.Second || !strings.Contains(out.String(), "sent") {
		t.Fatalf("took %s, output %q", d, out.String())
	}
}
