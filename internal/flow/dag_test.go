package flow

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

func TestDAGRunsIndependentStepsInParallel(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: a, run: "sleep 1; echo A", register: ra}
      - {id: b, run: "sleep 1; echo B", register: rb}
      - {id: c, needs: [a, b], run: "echo {{.reg.ra.out}}{{.reg.rb.out}} > $DIR/c"}
`)
	t0 := time.Now()
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if d := time.Since(t0); d > 1800*time.Millisecond {
		t.Fatalf("a and b should run in parallel, took %s", d)
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "c")); strings.TrimSpace(string(b)) != "AB" {
		t.Fatalf("c should see both registers: %q", b)
	}
	log := e.stderr.String()
	for _, want := range []string{"[a] ⏳ a › ", "[b] ✅ b › ", "[c] ✅ c › ", "📊 graph: 3 steps in 2 levels, up to 4 at a time", "L1  a\n", "L2  c  <- a, b\n"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
}

func TestDAGMaxParallelOne(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    max_parallel: 1
    steps:
      - {id: a, run: "sleep 0.6"}
      - {id: b, run: "sleep 0.6"}
      - {id: c, needs: [a, b], run: "true"}
`)
	t0 := time.Now()
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d < 1100*time.Millisecond {
		t.Fatalf("max_parallel 1 should serialise a and b, took %s", d)
	}
}

func TestDAGFailureCancelsOthersAndRunsOnFail(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: slow, run: "sleep 5; touch $DIR/slow-finished"}
      - {id: bad, run: "sleep 0.2; exit 7"}
      - {id: after, needs: [slow], run: "touch $DIR/after"}
    on_fail:
      - run: "echo {{quote .fail.step}} > $DIR/onfail"
      - run: "echo {{.steps.slow.outcome}} {{.steps.bad.outcome}} [{{.steps.after.outcome}}] > $DIR/outcomes"
`)
	t0 := time.Now()
	err := r.Run(context.Background(), "g", nil)
	if err == nil || ExitCode(err) != 1 {
		t.Fatalf("want a failure, got %v", err)
	}
	if d := time.Since(t0); d > 3*time.Second {
		t.Fatalf("the failure should cancel the slow step at once, took %s", d)
	}
	time.Sleep(200 * time.Millisecond)
	if e.exists("slow-finished") || e.exists("after") {
		t.Fatal("cancelled and dependent steps must not complete")
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "onfail")); !strings.HasPrefix(string(b), "bad") {
		t.Fatalf("on_fail should name the failed step: %q\n%s", b, e.stderr.String())
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "outcomes")); strings.TrimSpace(string(b)) != "cancelled failure []" {
		t.Fatalf("outcomes: %q", b)
	}
	log := e.stderr.String()
	if !strings.Contains(log, "[slow] 🛑") || !strings.Contains(log, "not run after the failure: after") {
		t.Fatalf("log:\n%s", log)
	}
}

func TestDAGIgnoredFailureAndSkippedStepsUnblockDependents(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: try, run: "exit 3", register: t, ignore_error: true}
      - {id: skip, run: "touch $DIR/skipped", when: "false"}
      - {id: next, needs: [try, skip], run: "echo rc={{.reg.t.rc}} > $DIR/next"}
      - {id: after, needs: [try], run: "touch $DIR/after", when: 'steps.try.outcome == "failure" && reg.t.rc == 3'}
`)
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "next")); strings.TrimSpace(string(b)) != "rc=3" {
		t.Fatalf("next: %q", b)
	}
	if e.exists("skipped") {
		t.Fatal("when false must skip the step")
	}
	if !e.exists("after") {
		t.Fatalf("when reading the outcome and rc of an ignored failure should be true:\n%s", e.stderr.String())
	}
}

// A sensitive register produced in one branch reaches an interact step that needs it.
func TestDAGSensitiveRegisterToDependentInteract(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
secrets:
  otp: {env: TEST_OTP}
flows:
  g:
    steps:
      - {id: pw, run: 'printf %s "$TEST_PW"', register: tok, sensitive: true}
      - {id: other, run: "echo unrelated"}
      - id: login
        needs: [pw]
        interact:
          run: ["$FAKE", "-test.run=^$"]
          answers:
            - {expect: "Password: ", send_reg: tok}
            - {expect: "OTP: ", send: otp}
          success: ["Logged in"]
`)
	t.Setenv("AUTOFLOW_FAKE", "login")
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr.String())
	}
	if strings.Contains(e.stderr.String()+e.stdout.String(), "pw-123") {
		t.Fatalf("the sensitive value leaked:\nSTDERR:\n%s\nSTDOUT:\n%s", e.stderr.String(), e.stdout.String())
	}
}

func TestDAGDryRunShowsLevels(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  g:
    steps:
      - {id: a, run: "echo a"}
      - {id: b, run: "echo b"}
      - {id: c, needs: [a, b], run: "echo c"}
      - {id: d, needs: [c], run: "echo d"}
`, func(r *Runner) { r.DryRun = true })
	if err := r.Run(context.Background(), "g", nil); err != nil {
		t.Fatal(err)
	}
	log := e.stderr.String()
	for _, want := range []string{"📊 graph: 4 steps in 3 levels", "▸ level 1 (in parallel): a, b", "▸ level 2 (alone): c", "▸ level 3 (alone): d", "L3  d  <- c\n"} {
		if !strings.Contains(log, want) {
			t.Errorf("dry-run lacks %q:\n%s", want, log)
		}
	}
}

// A step's level follows its longest chain of needs; within a level steps keep flow order,
// also when a step is listed before the steps it needs.
func TestDAGLevels(t *testing.T) {
	steps := []config.Step{
		{ID: "z", Needs: []string{"a", "c"}},
		{ID: "c", Needs: []string{"b"}},
		{ID: "b", Needs: []string{"a"}},
		{ID: "y"},
		{ID: "a"},
		{ID: "x", Needs: []string{"a"}},
	}
	got := fmt.Sprint(dagLevels(steps))
	if want := "[[3 4] [2 5] [1] [0]]"; got != want {
		t.Fatalf("levels %s, want %s", got, want)
	}
}

// Dry-run gives registered steps a placeholder, so later commands render (sequential and graph).
func TestDryRunPlaceholderRegisters(t *testing.T) {
	for _, doc := range []string{`
flows:
  g:
    steps:
      - {run: "echo hi", register: x}
      - {run: "echo got {{.reg.x.out}}"}
      - {run: "echo maybe", when: 'reg.x.rc == 0', register: y}
      - {run: "echo then {{.reg.y.out}}"}
`, `
flows:
  g:
    steps:
      - {id: a, run: "echo hi", register: x}
      - {id: b, needs: [a], run: "echo got {{.reg.x.out}}"}
      - {id: c, needs: [a], run: "echo maybe", when: 'reg.x.rc == 0', register: y}
      - {id: d, needs: [c], run: "echo then {{.reg.y.out}}"}
`} {
		e := newEnv(t)
		r := e.runner(doc, func(r *Runner) { r.DryRun = true })
		if err := r.Run(context.Background(), "g", nil); err != nil {
			t.Fatalf("%v\n%s", err, e.stderr.String())
		}
		log := e.stderr.String()
		if !strings.Contains(log, "echo got ‹x output›") || !strings.Contains(log, "when depends on runtime results") ||
			!strings.Contains(log, "echo then ‹y output›") {
			t.Fatalf("log:\n%s", log)
		}
	}
}
