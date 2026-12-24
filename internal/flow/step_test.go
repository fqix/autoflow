package flow

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bothExecutors runs a test on a flow whose steps run in order, and on the same flow as a
// dependency graph: $NEEDS becomes the needs of the second step, which makes it one.
func bothExecutors(t *testing.T, doc string, test func(t *testing.T, doc string)) {
	t.Run("ordered", func(t *testing.T) { test(t, strings.ReplaceAll(doc, "$NEEDS", "")) })
	t.Run("graph", func(t *testing.T) { test(t, strings.ReplaceAll(doc, "$NEEDS", "needs: [a],")) })
}

// Ctrl-C stops the flow, also when the step it hits has ignore_error.
func TestCancelIsNotAnIgnoredFailure(t *testing.T) {
	bothExecutors(t, `
flows:
  g:
    steps:
      - {id: a, run: "sleep 5", ignore_error: true}
      - {id: b, $NEEDS run: "true", when: "false"}
    on_fail:
      - run: "echo {{.steps.a.outcome}} [{{.steps.b.outcome}}] > $DIR/outcomes"
`, func(t *testing.T, doc string) {
		e := newEnv(t)
		r := e.runner(doc)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		time.AfterFunc(300*time.Millisecond, cancel)
		if err := r.Run(ctx, "g", nil); err == nil {
			t.Errorf("a cancelled flow must not succeed")
		}
		if b, _ := os.ReadFile(filepath.Join(e.dir, "outcomes")); strings.TrimSpace(string(b)) != "cancelled []" {
			t.Errorf("outcomes seen by on_fail: %q", b)
		}
		if log := e.stderr.String(); !strings.Contains(log, "🛑") || strings.Contains(log, "failure ignored") {
			t.Errorf("log:\n%s", log)
		}
	})
}

// A step that dry-run knows is skipped is planned as skipped.
func TestDryRunSkippedStep(t *testing.T) {
	bothExecutors(t, `
flows:
  g:
    steps:
      - {id: a, run: "make tag", when: "false", outputs: [tag]}
      - {id: b, $NEEDS run: "echo {{.steps.a.outcome}} [{{.steps.a.outputs.tag}}]"}
`, func(t *testing.T, doc string) {
		e := newEnv(t)
		r := e.runner(doc, func(r *Runner) { r.DryRun = true })
		if err := r.Run(context.Background(), "g", nil); err != nil {
			t.Fatal(err)
		}
		if log := e.stderr.String(); !strings.Contains(log, "echo skipped []") {
			t.Errorf("log:\n%s", log)
		}
	})
}

// A when that cannot be evaluated fails the flow, and the error names the flow and the step once.
func TestWhenErrorNamesFlowAndStep(t *testing.T) {
	bothExecutors(t, `
flows:
  g:
    steps:
      - {id: a, run: "true", when: "false", register: x}
      - {id: b, $NEEDS name: second, run: "true", when: "reg.x.rc == 0"}
`, func(t *testing.T, doc string) {
		e := newEnv(t)
		err := e.runner(doc).Run(context.Background(), "g", nil)
		if err == nil {
			t.Fatal("want an error")
		}
		if msg := err.Error(); !strings.HasPrefix(msg, "flow g ") || strings.Count(msg, "second") != 1 ||
			!strings.Contains(msg, `› second: when: register "x" has not been set`) {
			t.Errorf("error: %s", msg)
		}
	})
}
