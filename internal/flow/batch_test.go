package flow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const batchDoc = `
inventory:
  g: [a, b, c, d]
flows:
  login:
    check: {run: "test -f $DIR/login"}
    steps:
      - run: "echo x >> $DIR/count; sleep 0.3; touch $DIR/login"
  work:
    params:
      host: {allow_from: g}
    steps:
      - ensure: login
      - run: "touch $DIR/start-{{.params.host}}; sleep 0.4; ls $DIR | grep -c '^start-' > $DIR/seen-{{.params.host}}; echo hi-{{.params.host}}"
  flaky:
    params:
      host: {allow_from: g}
    steps:
      - run: '[ {{.params.host}} != b ] && touch $DIR/ran-{{.params.host}}'
  probe:
    params:
      host: {allow_from: g}
    check: {run: "test -f $DIR/sat-{{.params.host}}"}
    steps: [{run: "touch $DIR/sat-{{.params.host}}"}]
  slow:
    params:
      host: {allow_from: g}
    steps: [{run: "sleep 5", timeout: 100ms}]
`

func TestBatchParallelEnsureOnceAndOutput(t *testing.T) {
	e := newEnv(t)
	r := e.runner(batchDoc)
	res, err := r.Batch(context.Background(), BatchOptions{Flow: "work", Param: "host", Targets: []string{"a", "b", "c", "d"}, Parallel: 4})
	if err != nil {
		t.Fatal(err)
	}
	// login must run once: 4 targets ensure it concurrently; the rest wait and skip on the check.
	count, _ := os.ReadFile(filepath.Join(e.dir, "count"))
	if n := strings.Count(string(count), "x"); n != 1 {
		t.Fatalf("the ensure target ran %d times, want 1\n%s", n, e.stderr.String())
	}
	// Parallelism: each target sleeps 0.4s and then counts the started targets. Run serially, the
	// first target would see 1; run concurrently, it sees several.
	maxSeen := 0
	for _, h := range []string{"a", "b", "c", "d"} {
		b, _ := os.ReadFile(filepath.Join(e.dir, "seen-"+h))
		var n int
		if _, err := fmt.Sscan(strings.TrimSpace(string(b)), &n); err != nil {
			t.Fatalf("seen-%s: %v", h, err)
		}
		if h == "a" && n < 2 {
			t.Fatalf("not run concurrently: when target a finished only %d targets had started", n)
		}
		maxSeen = max(maxSeen, n)
	}
	if maxSeen != 4 {
		t.Fatalf("maxSeen=%d", maxSeen)
	}
	if !res.OK() || res.Counts[StatusOK] != 4 {
		t.Fatalf("counts=%v", res.Counts)
	}
	for _, tr := range res.Results {
		if !strings.Contains(tr.Output, "hi-"+tr.Target) {
			t.Errorf("output of %s not captured: %q", tr.Target, tr.Output)
		}
		if !strings.Contains(e.stdout.String(), "["+tr.Target+"] hi-"+tr.Target) {
			t.Errorf("stdout is missing prefixed output lines [%s]", tr.Target)
		}
	}
	var sum bytes.Buffer
	PrintSummary(&sum, res)
	if !strings.Contains(strings.Join(strings.Fields(sum.String()), " "), "| a | ✅ ok | 0 |") || !strings.Contains(sum.String(), "4 target(s)") {
		t.Fatalf("summary table:\n%s", sum.String())
	}
}

func TestBatchFailFast(t *testing.T) {
	e := newEnv(t)
	r := e.runner(batchDoc)
	res, err := r.Batch(context.Background(), BatchOptions{Flow: "flaky", Param: "host", Targets: []string{"a", "b", "c"}, Parallel: 1, FailFast: true})
	if err != nil {
		t.Fatal(err)
	}
	got := []string{res.Results[0].Status, res.Results[1].Status, res.Results[2].Status}
	if strings.Join(got, ",") != "ok,failed,not_run" || res.OK() {
		t.Fatalf("statuses=%v", got)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "ran-c")); err == nil {
		t.Fatal("c should not start after fail-fast")
	}
	if res.Results[1].ExitCode != ExitFailed || res.Results[1].Error == "" {
		t.Fatalf("a failed target should carry its exit code and error: %+v", res.Results[1])
	}
}

func TestBatchWithoutFailFastRunsAll(t *testing.T) {
	e := newEnv(t)
	r := e.runner(batchDoc)
	res, _ := r.Batch(context.Background(), BatchOptions{Flow: "flaky", Param: "host", Targets: []string{"a", "b", "c"}, Parallel: 2})
	if res.Counts[StatusOK] != 2 || res.Counts[StatusFailed] != 1 {
		t.Fatalf("counts=%v", res.Counts)
	}
}

func TestBatchValidatesAllTargetsFirst(t *testing.T) {
	e := newEnv(t)
	r := e.runner(batchDoc)
	_, err := r.Batch(context.Background(), BatchOptions{Flow: "flaky", Param: "host", Targets: []string{"a", "zzz"}, Parallel: 2})
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "zzz") {
		t.Fatalf("want ErrUsage mentioning zzz, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "ran-a")); err == nil {
		t.Fatal("no target should run when any target is invalid")
	}
	for name, o := range map[string]BatchOptions{
		"param not exist": {Flow: "flaky", Param: "nope", Targets: []string{"a"}},
		"param dup":       {Flow: "flaky", Param: "host", Targets: []string{"a"}, Params: map[string]string{"host": "b"}},
		"no targets":      {Flow: "flaky", Param: "host"},
		"no flow":         {Flow: "nope", Param: "host", Targets: []string{"a"}},
		"check no check":  {Flow: "flaky", Param: "host", Targets: []string{"a"}, CheckOnly: true},
	} {
		if _, err := r.Batch(context.Background(), o); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: want ErrUsage, got %v", name, err)
		}
	}
}

func TestBatchCheckOnlyAndSkipped(t *testing.T) {
	e := newEnv(t)
	r := e.runner(batchDoc)
	if err := os.WriteFile(filepath.Join(e.dir, "sat-a"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := r.Batch(context.Background(), BatchOptions{Flow: "probe", Param: "host", Targets: []string{"a", "b"}, CheckOnly: true, Parallel: 2})
	if err != nil {
		t.Fatal(err)
	}
	if res.Results[0].Status != StatusSatisfied || res.Results[1].Status != StatusUnsatisfied || res.OK() {
		t.Fatalf("results=%+v", res.Results)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "sat-b")); err == nil {
		t.Fatal("CheckOnly should not run steps")
	}
	res, _ = r.Batch(context.Background(), BatchOptions{Flow: "probe", Param: "host", Targets: []string{"a", "b"}, Parallel: 2})
	if res.Results[0].Status != StatusSkipped || res.Results[1].Status != StatusOK || !res.OK() {
		t.Fatalf("run results=%+v", res.Results)
	}
}

func TestBatchTimeoutExitCodeAndCapture(t *testing.T) {
	e := newEnv(t)
	r := e.runner(batchDoc)
	res, err := r.Batch(context.Background(), BatchOptions{Flow: "slow", Param: "host", Targets: []string{"a"}, Capture: true})
	if err != nil {
		t.Fatal(err)
	}
	if tr := res.Results[0]; tr.Status != StatusFailed || tr.ExitCode != ExitTimeout {
		t.Fatalf("result=%+v", tr)
	}
	if e.stdout.Len() != 0 {
		t.Fatalf("Capture mode should not forward stdout: %q", e.stdout.String())
	}
}

func TestPrefixWriter(t *testing.T) {
	var out bytes.Buffer
	var mu sync.Mutex
	p := &prefixWriter{mu: &mu, w: &out, prefix: "[x] "}
	_, _ = p.Write([]byte("one\r\ntw"))
	_, _ = p.Write([]byte("o\nthree"))
	p.Flush()
	if got, want := out.String(), "[x] one\n[x] two\n[x] three\n"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestTailBuffer(t *testing.T) {
	b := &tailBuffer{max: 5}
	_, _ = b.Write([]byte("abc"))
	_, _ = b.Write([]byte("defg"))
	if b.String() != "cdefg" {
		t.Fatalf("got %q", b.String())
	}
}

func TestBatchDryRunIsPlanned(t *testing.T) {
	e := newEnv(t)
	r := e.runner(batchDoc, func(r *Runner) { r.DryRun = true })
	res, err := r.Batch(context.Background(), BatchOptions{Flow: "flaky", Param: "host", Targets: []string{"a", "b"}, Parallel: 2})
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts[StatusPlanned] != 2 || !res.OK() {
		t.Fatalf("dry-run should be marked as planned: %v", res.Counts)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "ran-a")); err == nil {
		t.Fatal("dry-run should not execute")
	}
}

func TestBatchRejectsOptionLikeTargets(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  open:
    params: {host: {}}
    steps: [{run: "echo {{.params.host}}"}]
`)
	for _, bad := range []string{"-oProxyCommand=id", "a b", "x\ty", ""} {
		if _, err := r.Batch(context.Background(), BatchOptions{Flow: "open", Param: "host", Targets: []string{bad}}); !errors.Is(err, ErrUsage) {
			t.Errorf("target %q should be refused: %v", bad, err)
		}
	}
}

func TestBatchFailureLoggedOnce(t *testing.T) {
	e := newEnv(t)
	r := e.runner(batchDoc)
	_, _ = r.Batch(context.Background(), BatchOptions{Flow: "flaky", Param: "host", Targets: []string{"b"}})
	if n := strings.Count(e.stderr.String(), "❌"); n != 1 {
		t.Fatalf("a failure should print exactly one ❌ line, got %d:\n%s", n, e.stderr.String())
	}
}
