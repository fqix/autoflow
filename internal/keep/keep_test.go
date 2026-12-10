package keep

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/secret"
)

const keepDoc = `
flows:
  sess:
    check: {run: "cat $DIR/exp", ok: valid, expires: 'expires: (\S+)'}
    steps:
      - run: 'echo x >> $DIR/renews; printf "valid expires: %s\n" "$NEWEXP" > $DIR/exp'
  bad:
    check: {run: "test -f $DIR/never"}
    steps: [{run: "echo y >> $DIR/badruns; exit 1"}]
  slow:
    check: {run: "test -f $DIR/never3"}
    steps: [{run: "sleep 5"}]
  cred:
    check: {run: "test -f $DIR/never2"}
    steps:
      - interact:
          run: [/bin/sh, -c, "echo Password:; read x; echo access denied; sleep 5"]
          answers: [{expect: 'Password:', text: x}]
          fail: [denied]
`

type harness struct {
	t   *testing.T
	dir string
	now time.Time
	log bytes.Buffer
	doc string
}

func newHarness(t *testing.T, keepYAML string) *harness {
	h := &harness{t: t, dir: t.TempDir(), now: time.Now().Truncate(time.Second)}
	h.doc = strings.ReplaceAll(keepDoc+keepYAML, "$DIR", h.dir)
	return h
}

func (h *harness) keeper() *Keeper {
	return &Keeper{
		ConfigPath: "test",
		StatePath:  filepath.Join(h.dir, "state", "keep.json"),
		Load: func() (*config.Config, error) {
			cfg, err := config.Parse([]byte(h.doc), "test")
			if err != nil {
				return nil, err
			}
			if errs := config.Lint(cfg); len(errs) > 0 {
				h.t.Fatalf("lint: %v", errs)
			}
			return cfg, nil
		},
		NewRunner: func(cfg *config.Config, w io.Writer) *flow.Runner {
			return &flow.Runner{Cfg: cfg, Secrets: secret.NewResolver(cfg.Secrets), Exec: secret.ExecRunner,
				Stdout: w, Stderr: w, Now: func() time.Time { return h.now }}
		},
		Now: func() time.Time { return h.now },
		Log: &h.log,
	}
}

func (h *harness) setExp(d time.Duration) {
	h.t.Helper()
	body := "valid expires: " + h.now.Add(d).Format(time.RFC3339) + "\n"
	if err := os.WriteFile(filepath.Join(h.dir, "exp"), []byte(body), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) count(name string) int {
	b, _ := os.ReadFile(filepath.Join(h.dir, name))
	return strings.Count(string(b), "\n")
}

func (h *harness) state(k *Keeper, id string) EntryState {
	h.t.Helper()
	st, ok := k.entries[id]
	if !ok {
		h.t.Fatalf("no entry %s", id)
	}
	return *st
}

func mustInit(t *testing.T, k *Keeper, reset bool) {
	t.Helper()
	if err := k.Init(reset); err != nil {
		t.Fatal(err)
	}
}

func TestNoRenewWhenFarFromExpiry(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess, renew_before: 30m, interval: 5m}]\n")
	h.setExp(2 * time.Hour)
	k := h.keeper()
	mustInit(t, k, false)
	next := k.Pass(context.Background(), false)
	st := h.state(k, "sess")
	if st.Status != StatusOK || h.count("renews") != 0 {
		t.Fatalf("should not renew: %+v\n%s", st, h.log.String())
	}
	if !next.Equal(h.now.Add(5*time.Minute)) || !st.Expires.Equal(h.now.Add(2*time.Hour)) {
		t.Fatalf("next=%v expires=%v", next.Sub(h.now), st.Expires.Sub(h.now))
	}
}

func TestNextCheckBeforeRenewWindow(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess, renew_before: 30m, interval: 1h}]\n")
	h.setExp(40 * time.Minute)
	k := h.keeper()
	mustInit(t, k, false)
	if next := k.Pass(context.Background(), false); !next.Equal(h.now.Add(10 * time.Minute)) {
		t.Fatalf("should check again when the renewal window opens, next=%v", next.Sub(h.now))
	}
}

func TestRenewNearExpiry(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess, renew_before: 30m, interval: 5m}]\n")
	h.setExp(10 * time.Minute)
	t.Setenv("NEWEXP", h.now.Add(12*time.Hour).Format(time.RFC3339))
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	st := h.state(k, "sess")
	if st.Status != StatusRenewed || h.count("renews") != 1 {
		t.Fatalf("should renew once (the check still passes, so force is needed): %+v\n%s", st, h.log.String())
	}
	if !st.Expires.Equal(h.now.Add(12*time.Hour)) || !st.LastRenew.Equal(h.now) {
		t.Fatalf("the new expiry should be recorded after renewal: %+v", st)
	}
	if !strings.Contains(h.log.String(), "🔁 [sess] renewing: 10m0s left") {
		t.Fatalf("log:\n%s", h.log.String())
	}
}

func TestRenewWhenInvalid(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess}]\n")
	t.Setenv("NEWEXP", h.now.Add(time.Hour).Format(time.RFC3339))
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	if st := h.state(k, "sess"); st.Status != StatusRenewed || h.count("renews") != 1 {
		t.Fatalf("should renew when the session is invalid: %+v\n%s", st, h.log.String())
	}
}

func TestMinRenewGap(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess, renew_before: 30m, interval: 5m, min_renew_gap: 10m}]\n")
	h.setExp(10 * time.Minute)
	// The expiry moves but stays inside the renewal window (e.g. short-lived certs): do not log in on every pass.
	t.Setenv("NEWEXP", h.now.Add(20*time.Minute).Format(time.RFC3339))
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	renewedAt := h.now
	h.now = h.now.Add(6 * time.Minute)
	k.Pass(context.Background(), false)
	st := h.state(k, "sess")
	if h.count("renews") != 1 || st.Status != StatusWaiting || !st.NextCheck.Equal(renewedAt.Add(10*time.Minute)) {
		t.Fatalf("should not renew again within min_renew_gap: renews=%d %+v", h.count("renews"), st)
	}
	h.now = renewedAt.Add(10 * time.Minute)
	k.Pass(context.Background(), false)
	if h.count("renews") != 2 {
		t.Fatalf("should renew again after min_renew_gap, renews=%d", h.count("renews"))
	}
}

func TestBackoffThenDisable(t *testing.T) {
	h := newHarness(t, "keep: [{flow: bad, interval: 30m, max_failures: 3}]\n")
	k := h.keeper()
	mustInit(t, k, false)
	wantBackoff := []time.Duration{time.Minute, 2 * time.Minute}
	for i, d := range wantBackoff {
		next := k.Pass(context.Background(), false)
		st := h.state(k, "bad")
		if st.Status != StatusFailed || st.Failures != i+1 || !next.Equal(h.now.Add(d)) {
			t.Fatalf("attempt %d: %+v next=%v", i+1, st, next.Sub(h.now))
		}
		h.now = next
	}
	k.Pass(context.Background(), false)
	if st := h.state(k, "bad"); st.Status != StatusDisabled || !strings.Contains(st.DisabledReason, "3 failures in a row") {
		t.Fatalf("should be disabled after the 3rd failure: %+v", st)
	}
	h.now = h.now.Add(time.Hour)
	k.Pass(context.Background(), false)
	if n := h.count("badruns"); n != 3 {
		t.Fatalf("should not run after being disabled, ran %d times", n)
	}
}

func TestCredentialFailureDisablesImmediately(t *testing.T) {
	h := newHarness(t, "keep: [{flow: cred, max_failures: 5}]\n")
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	st := h.state(k, "cred")
	if st.Status != StatusDisabled || !strings.Contains(st.DisabledReason, "exit code 4") {
		t.Fatalf("a fail-pattern hit should disable immediately: %+v\n%s", st, h.log.String())
	}
}

func TestStatePersistsAndReset(t *testing.T) {
	h := newHarness(t, "keep: [{flow: cred}]\n")
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)

	k2 := h.keeper()
	mustInit(t, k2, false)
	if st := h.state(k2, "cred"); st.Status != StatusDisabled {
		t.Fatalf("the disabled state should survive a restart: %+v", st)
	}
	h.log.Reset()
	k2.Pass(context.Background(), false)
	if strings.Contains(h.log.String(), "renew") {
		t.Fatalf("a disabled entry should not run:\n%s", h.log.String())
	}
	k3 := h.keeper()
	mustInit(t, k3, true)
	if st := h.state(k3, "cred"); st.Status != StatusUnknown || st.Failures != 0 {
		t.Fatalf("--reset should clear the disabled state: %+v", st)
	}
	f, err := ReadState(k.StatePath)
	if err != nil || len(f.Entries) != 1 || f.Entries[0].ID != "cred" {
		t.Fatalf("state file: %+v %v", f, err)
	}
	if info, _ := os.Stat(k.StatePath); info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode should be 0600: %v", info.Mode())
	}
}

func TestSyncDropsRemovedEntries(t *testing.T) {
	h := newHarness(t, "keep: [{flow: bad}, {flow: sess}]\n")
	h.setExp(2 * time.Hour)
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	h.doc = strings.Replace(h.doc, "keep: [{flow: bad}, {flow: sess}]", "keep: [{flow: sess}]", 1)
	k.Pass(context.Background(), false)
	if _, ok := k.entries["bad"]; ok || len(k.entries) != 1 {
		t.Fatalf("entries removed from the config should be dropped: %v", k.entries)
	}
}

func TestLockIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keep.json")
	if Running(path) {
		t.Fatal("should not be considered running without a lock file")
	}
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(path); err == nil || !strings.Contains(err.Error(), "another autoflow keep is already running") {
		t.Fatalf("a second instance should not get the lock: %v", err)
	}
	if !Running(path) {
		t.Fatal("Running should be true while the lock is held")
	}
	unlock()
	if Running(path) {
		t.Fatal("Running should be false after release")
	}
}

func TestLoopStopsOnCancel(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess}]\n")
	h.setExp(2 * time.Hour)
	k := h.keeper()
	mustInit(t, k, false)
	ctx, cancel := context.WithCancel(context.Background())
	passes := 0
	k.Sleep = func(ctx context.Context, d time.Duration) error {
		passes++
		if d > time.Minute {
			t.Errorf("a single sleep should not exceed 1 minute: %v", d)
		}
		if passes == 2 {
			cancel()
			return ctx.Err()
		}
		h.now = h.now.Add(d)
		return nil
	}
	if err := k.Loop(ctx); err != nil || passes != 2 {
		t.Fatalf("err=%v passes=%d", err, passes)
	}
}

func TestInitRequiresKeepEntries(t *testing.T) {
	h := newHarness(t, "")
	if err := h.keeper().Init(false); err == nil {
		t.Fatal("no keep entries should be an error")
	}
}

func TestPlist(t *testing.T) {
	spec := LaunchdSpec{Executable: "/opt/a&b/autoflow", Config: "/Users/x/.config/autoflow", State: "/Users/x/.local/state/autoflow/keep.json",
		LogFile: "/Users/x/Library/Logs/autoflow/keep.log", PathEnv: "/usr/bin:/opt/homebrew/bin", Home: "/Users/x"}
	p, err := Plist(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<string>" + Label + "</string>", "<string>/opt/a&amp;b/autoflow</string>", "<string>keep</string>",
		"<string>--state</string>", "/opt/homebrew/bin", "<key>SuccessfulExit</key>"} {
		if !strings.Contains(p, want) {
			t.Errorf("plist is missing %q", want)
		}
	}
	if _, err := exec.LookPath("plutil"); err == nil {
		f := filepath.Join(t.TempDir(), "x.plist")
		if err := os.WriteFile(f, []byte(p), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("plutil", "-lint", f).CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint: %v\n%s", err, out)
		}
	}
	spec.Config = "relative"
	if _, err := Plist(spec); err == nil {
		t.Fatal("a relative path should be an error")
	}
	dst := filepath.Join(t.TempDir(), "LaunchAgents", "x.plist")
	if changed, err := InstallPlist(dst, p, false); err != nil || !changed {
		t.Fatalf("first write: %v %v", changed, err)
	}
	if changed, err := InstallPlist(dst, p, false); err != nil || changed {
		t.Fatalf("identical content should not change anything: %v %v", changed, err)
	}
	if _, err := InstallPlist(dst, p+"<!-- x -->", false); err == nil {
		t.Fatal("different content without --force should refuse to overwrite")
	}
}

func TestPassAllIgnoresSchedule(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess, renew_before: 30m, interval: 1h}]\n")
	h.setExp(2 * time.Hour)
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	h.setExp(10 * time.Minute) // the session nears expiry externally, before the scheduled check
	t.Setenv("NEWEXP", h.now.Add(12*time.Hour).Format(time.RFC3339))
	k.Pass(context.Background(), false)
	if h.count("renews") != 0 {
		t.Fatal("on schedule, an entry should not be checked before its check time")
	}
	k.Pass(context.Background(), true)
	if h.count("renews") != 1 {
		t.Fatalf("all=true (--once) should check every entry now, renews=%d", h.count("renews"))
	}
}

func TestRenewThatDoesNotExtendExpiryIsAFailure(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess, renew_before: 13h, interval: 5m, min_renew_gap: 10m, max_failures: 2}]\n")
	exp := h.now.Add(11 * time.Hour)
	h.setExp(11 * time.Hour)
	t.Setenv("NEWEXP", exp.Format(time.RFC3339)) // the expiry is unchanged after logging in again
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	st := h.state(k, "sess")
	if st.Status != StatusFailed || st.Failures != 1 || !st.NextCheck.Equal(h.now.Add(10*time.Minute)) ||
		!strings.Contains(st.LastError, "the expiry did not move after renewal") {
		t.Fatalf("first attempt: %+v", st)
	}
	h.now = st.NextCheck
	k.Pass(context.Background(), false)
	if st := h.state(k, "sess"); st.Status != StatusDisabled || h.count("renews") != 2 {
		t.Fatalf("should be disabled after max_failures renewals that did not extend the expiry: %+v renews=%d", st, h.count("renews"))
	}
}

func TestShutdownDuringRenewIsNotAFailure(t *testing.T) {
	h := newHarness(t, "keep: [{flow: slow, max_failures: 1}]\n")
	k := h.keeper()
	mustInit(t, k, false)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	start := time.Now()
	k.Pass(ctx, false)
	st := h.state(k, "slow")
	if st.Failures != 0 || st.Status == StatusDisabled || !st.NextCheck.IsZero() {
		t.Fatalf("a renewal interrupted by a shutdown signal should not count as a failure: %+v", st)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("should return promptly after cancellation")
	}
}

func TestFailuresResetWhenHealthy(t *testing.T) {
	h := newHarness(t, "keep: [{flow: bad, max_failures: 3, interval: 1h}]\n")
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	if st := h.state(k, "bad"); st.Failures != 1 {
		t.Fatalf("should record 1 failure: %+v", st)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "never"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	k.Pass(context.Background(), true)
	if st := h.state(k, "bad"); st.Failures != 0 || st.Status != StatusOK || st.LastError != "" {
		t.Fatalf("the failure count should reset once the session is healthy again: %+v", st)
	}
}

func TestExpiresClearedWhenInvalid(t *testing.T) {
	h := newHarness(t, "keep: [{flow: sess, renew_before: 30m, min_renew_gap: 1h}]\n")
	h.setExp(2 * time.Hour)
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	k.entries["sess"].LastRenew = h.now // keep the next pass within min_renew_gap: check only, no renewal
	if err := os.Remove(filepath.Join(h.dir, "exp")); err != nil {
		t.Fatal(err)
	}
	k.Pass(context.Background(), true)
	if st := h.state(k, "sess"); !st.Expires.IsZero() || st.Status != StatusWaiting {
		t.Fatalf("the old expiry should not be shown after the session becomes invalid: %+v", st)
	}
}

func TestResetMarkerWhileRunning(t *testing.T) {
	h := newHarness(t, "keep: [{flow: bad, max_failures: 1}]\n")
	k := h.keeper()
	mustInit(t, k, false)
	k.Pass(context.Background(), false)
	if st := h.state(k, "bad"); st.Status != StatusDisabled {
		t.Fatalf("should be disabled: %+v", st)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "never"), nil, 0o600); err != nil { // fix the problem
		t.Fatal(err)
	}
	if err := RequestReset(k.StatePath); err != nil {
		t.Fatal(err)
	}
	k.Pass(context.Background(), false)
	if st := h.state(k, "bad"); st.Status != StatusOK || st.Failures != 0 {
		t.Fatalf("a running keep should handle the reset marker: %+v\n%s", st, h.log.String())
	}
	if _, err := os.Stat(ResetMarker(k.StatePath)); !os.IsNotExist(err) {
		t.Fatal("the reset marker should be removed after handling")
	}
}
