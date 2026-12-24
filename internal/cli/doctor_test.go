package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/flow"
)

const sessionsDoc = `
inventory: {hosts: [b, c]}
secrets:
  pw: {env: CLI_PW}
flows:
  good:
    check: {run: "echo valid 90m", ok: valid, expires_in: '(\d+m)'}
    steps: [{run: "false"}]
  per-host:
    params: {host: {allow: [a], allow_from: hosts}, note: {}}
    check: {run: [test, "{{.params.host}}", "!=", b]}
    steps: [{run: "false"}]
  ask:
    params: {user: {required: true}}
    check: {run: "true"}
    steps: [{run: "true"}]
  no-check: {steps: [{run: "true"}]}
`

func TestCheckAll(t *testing.T) {
	cfg := writeConfig(t, sessionsDoc)
	code, out, errs := run("check", "--all", "-c", cfg)
	if code != exitFailed {
		t.Fatalf("exit %d, want %d (per-host b is not satisfied)\n%s%s", code, exitFailed, out, errs)
	}
	for _, want := range []string{
		`\| ask +\| ⏩ skipped +\| - +\| needs -p user +\|`,
		`\| good +\| ✅ satisfied +\| \d\d-\d\d \d\d:\d\d \(1h(29|30)m left\) \| valid +\|`,
		`\| per-host host=a \| ✅ satisfied`,
		`\| per-host host=b \| 🟡 unsatisfied \| - +\| check exit code 1`,
		`\| per-host host=c \| ✅ satisfied`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("no row %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "no-check") {
		t.Errorf("a flow without a check has no row:\n%s", out)
	}

	code, out, _ = run("check", "--all", "--json", "-c", cfg)
	var got []flow.Session
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != exitFailed || len(got) != 5 {
		t.Fatalf("json: exit %d, %v, %d rows\n%s", code, err, len(got), out)
	}
	if s := got[1]; s.Flow != "good" || !s.OK || !s.HasExpires || s.Status != flow.StatusSatisfied {
		t.Errorf("json row: %+v", s)
	}

	// Everything satisfied; a check that cannot run; no checks at all.
	ok := writeConfig(t, `flows: {a: {check: {run: "true"}, steps: [{run: x}]}}`)
	if code, out, _ := run("check", "--all", "-c", ok); code != exitOK {
		t.Errorf("all satisfied: exit %d\n%s", code, out)
	}
	bad := writeConfig(t, `flows: {a: {check: {run: [no-such-program]}, steps: [{run: x}]}}`)
	if code, out, _ := run("check", "--all", "-c", bad); code != exitFailed || !strings.Contains(out, "❌ failed") {
		t.Errorf("a check that cannot run: exit %d\n%s", code, out)
	}
	none := writeConfig(t, `flows: {a: {steps: [{run: x}]}}`)
	if code, out, _ := run("check", "--all", "--json", "-c", none); code != exitOK || strings.TrimSpace(out) != "[]" {
		t.Errorf("no checks: exit %d %q", code, out)
	}
	for _, args := range [][]string{{"good"}, {"-p", "a=b"}, {"--targets", "x"}, {"--parallel", "0"}} {
		if code, _, _ := run(append([]string{"check", "--all", "-c", cfg}, args...)...); code != exitUsage {
			t.Errorf("check --all %q: exit %d, want %d", args, code, exitUsage)
		}
	}
}

func TestDoctor(t *testing.T) {
	t.Setenv("CLI_PW", "hunter2")
	cfg := writeConfig(t, sessionsDoc)
	code, out, errs := run("doctor", "-c", cfg)
	if code != exitOK || strings.Contains(out+errs, "hunter2") {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	for _, want := range []string{"✅ config is valid", "✅ programs: test\n", "✅ pw  env, length 7",
		"✅ good is satisfied", "⏩ per-host host=b is not satisfied", "⏩ ask: not checked, it needs -p user"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "clock") {
		t.Errorf("no one-time code is used, so the clock does not matter:\n%s", out)
	}
	if _, out, _ := run("doctor", "ask", "-p", "user=x", "-c", cfg); !strings.Contains(out, "✅ ask user=x is satisfied") || strings.Contains(out, "good") {
		t.Errorf("one flow with its parameter:\n%s", out)
	}

	// What is missing is named, with the flow that needs it, also when that flow is ensured.
	t.Setenv("CLI_PW", "")
	broken := writeConfig(t, `
secrets: {pw: {env: CLI_PW}}
flows:
  outer: {steps: [{ensure: inner}, {run: "no-such-shell-word"}, {run: ["./relative"]}]}
  inner:
    check: {run: "false"}
    steps: [{interact: {run: [no-such-program], answers: [{expect: x, send: pw}]}}]
`)
	code, out, _ = run("doctor", "outer", "-c", broken)
	if code != exitFailed || !strings.Contains(out, "❌ no-such-program is not installed or not on PATH (used by inner)") ||
		!strings.Contains(out, "❌ pw") || strings.Contains(out, "relative") || strings.Contains(out, "no-such-shell-word") {
		t.Errorf("exit %d\n%s", code, out)
	}
	for _, args := range [][]string{{"nope"}, {"-p", "a=b"}, {"a", "b"}} {
		if code, _, _ := run(append([]string{"doctor", "-c", cfg}, args...)...); code != exitUsage {
			t.Errorf("doctor %q: exit %d, want %d", args, code, exitUsage)
		}
	}
}

func TestCheckClock(t *testing.T) {
	for _, c := range []struct {
		goos, out string
		err       error
		ok        bool
		want      string
	}{
		{"darwin", "+0.002359 +/- 0.098915 time.apple.com 17.253.4.45\n", nil, true, "✅ the clock is right"},
		{"darwin", "-42.5 +/- 0.09 time.apple.com 17.253.4.45\n", nil, false, "❌ the clock is 42 seconds off"},
		{"darwin", "something else\n", nil, true, "🟡"},
		{"darwin", "", errors.New("no network"), true, "🟡 the clock could not be checked: no network"},
		{"linux", "yes\n", nil, true, "✅ the clock is synchronized"},
		{"linux", "no\n", nil, true, "🟡 the clock is not synchronized"},
		{"linux", "", errors.New("no timedatectl"), true, "🟡 the clock could not be checked"},
	} {
		var b bytes.Buffer
		var tool string
		run := func(_ context.Context, _ []byte, name string, _ ...string) ([]byte, error) {
			tool = name
			return []byte(c.out), c.err
		}
		ok := checkClock(context.Background(), &b, c.goos, run)
		if ok != c.ok || !strings.HasPrefix(b.String(), c.want) || (tool == "sntp") != (c.goos == "darwin") {
			t.Errorf("%s %q: %v %q with %s, want %v %q", c.goos, c.out, ok, b.String(), tool, c.ok, c.want)
		}
	}
}
