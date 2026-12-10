package flow

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseOutputs(t *testing.T) {
	got, err := parseOutputs([]byte("a=1\nb=x=y\r\n\nmulti<<EOF\nline 1\nline 2\nEOF\na=2\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a": "2", "b": "x=y", "multi": "line 1\nline 2"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for k, v := range want {
		if string(got[k]) != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, bad := range []string{"novalue\n", "=x\n", "1a=x\n", "m<<EOF\nnever closed\n", "m<<\n"} {
		if _, err := parseOutputs([]byte(bad)); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestOutputsSequential(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - id: build
        run: |
          echo "tag=v1.2" >> "$AUTOFLOW_OUTPUT"
          printf 'notes<<END\nfirst\nsecond\nEND\n' >> "$AUTOFLOW_OUTPUT"
          echo "extra=1" >> "$AUTOFLOW_OUTPUT"
          echo visible
        outputs: [tag, notes]
      - run: 'printf "%s|%s|%s|%s" {{quote .steps.build.outputs.tag}} {{quote .steps.build.outputs.notes}} {{.steps.build.outcome}} {{.steps.build.rc}} > $DIR/got'
`)
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "got"))
	if string(b) != "v1.2|first\nsecond|success|0" {
		t.Fatalf("got %q", b)
	}
	if !strings.Contains(e.stdout.String(), "visible") {
		t.Errorf("stdout still shows the command output:\n%s", e.stdout.String())
	}
	if !strings.Contains(e.stderr.String(), `output "extra" is not declared`) {
		t.Errorf("an undeclared output should be reported:\n%s", e.stderr.String())
	}
}

func TestOutputsMissingFailsStep(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: a, run: "echo nothing", outputs: [tag]}
      - run: "touch $DIR/after"
`)
	err := r.Run(context.Background(), "g", nil)
	if err == nil || !strings.Contains(err.Error(), "declared outputs not written to $AUTOFLOW_OUTPUT: tag") {
		t.Fatalf("want a missing-output error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "after")); err == nil {
		t.Fatal("later steps must not run")
	}
}

func TestOutputsFailedAndSkippedSteps(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: a, run: 'echo "tag=x" >> "$AUTOFLOW_OUTPUT"; exit 3', outputs: [tag], ignore_error: true}
      - {id: b, when: "false", run: "true", outputs: [tag]}
      - run: 'echo "{{.steps.a.outcome}} {{.steps.a.rc}} {{.steps.a.outputs.tag}} {{.steps.b.outcome}} [{{.steps.b.outputs.tag}}]" > $DIR/got'
`)
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "got"))
	// Like GitHub, outputs a failed step wrote before failing are kept.
	if strings.TrimSpace(string(b)) != "failure 3 x skipped []" {
		t.Fatalf("got %q", b)
	}
}

func TestSensitiveOutputToInteract(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
secrets:
  otp: {env: TEST_OTP}
flows:
  g:
    steps:
      - id: creds
        run: 'echo "user=alice" >> "$AUTOFLOW_OUTPUT"; echo "pw=$TEST_PW" >> "$AUTOFLOW_OUTPUT"'
        outputs: [user]
        sensitive_outputs: [pw]
      - interact:
          run: ["$FAKE", "-test.run=^$"]
          answers:
            - {expect: "Password: ", send_reg: creds.pw}
            - {expect: "OTP: ", send: otp}
          success: ["Logged in"]
      - run: "echo {{.steps.creds.outputs.user}} > $DIR/user"
`)
	t.Setenv("AUTOFLOW_FAKE", "login")
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if strings.Contains(e.stderr.String()+e.stdout.String(), "pw-123") {
		t.Fatalf("the sensitive output leaked:\nSTDERR:\n%s\nSTDOUT:\n%s", e.stderr.String(), e.stdout.String())
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "user")); strings.TrimSpace(string(b)) != "alice" {
		t.Fatalf("user = %q", b)
	}
}

func TestInteractWritesOutputs(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - id: ask
        interact:
          run: ["sh", "-c", "printf 'Name: '; read n; echo \"name=$n\" >> \"$AUTOFLOW_OUTPUT\"; echo bye"]
          answers:
            - {expect: "Name: ", text: "bob"}
        outputs: [name]
      - run: "echo {{.steps.ask.outputs.name}} > $DIR/got"
`)
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "got")); strings.TrimSpace(string(b)) != "bob" {
		t.Fatalf("got %q", b)
	}
}

func TestOutputsInDAG(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: a, run: 'echo "v=A" >> "$AUTOFLOW_OUTPUT"', outputs: [v]}
      - {id: b, run: 'echo "v=B" >> "$AUTOFLOW_OUTPUT"', outputs: [v]}
      - {id: c, needs: [a, b], run: "echo {{.steps.a.outputs.v}}{{.steps.b.outputs.v}} > $DIR/c"}
`)
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "c")); strings.TrimSpace(string(b)) != "AB" {
		t.Fatalf("c = %q", b)
	}
}

// A background process that keeps $AUTOFLOW_OUTPUT open must not hang the step.
func TestOutputsBackgroundChildDoesNotBlock(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: a, run: 'echo "v=1" >> "$AUTOFLOW_OUTPUT"; (sleep 5 >/dev/null 2>&1 &)', outputs: [v]}
`)
	t0 := time.Now()
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("the step waited for the background process: %s", d)
	}
}

func TestOutputsDryRunPlaceholders(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: a, run: "make tag", outputs: [tag]}
      - run: "deploy {{.steps.a.outputs.tag}}"
`, func(r *Runner) { r.DryRun = true })
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if !strings.Contains(e.stderr.String(), "dry-run: /bin/sh -c deploy ‹a.tag›") {
		t.Fatalf("dry-run should show the placeholder:\n%s", e.stderr.String())
	}
}
