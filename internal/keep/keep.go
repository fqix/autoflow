// Package keep keeps sessions alive: it runs each keep entry's check on a schedule and renews it when invalid or close to expiry.
//
// Safety rules:
//   - only entries explicitly listed under keep are handled;
//   - credential failures (repeated prompt, fail pattern) and config errors disable the entry at once, with no retry, to avoid lockouts;
//   - other failures back off exponentially and disable the entry after MaxFailures in a row; renewals are at least MinRenewGap apart;
//   - only one keep process runs at a time (flock).
package keep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
)

// Entry statuses.
const (
	StatusOK       = "ok"       // session valid
	StatusRenewed  = "renewed"  // renewed in this pass
	StatusWaiting  = "waiting"  // renewal due, but within min_renew_gap of the last one
	StatusFailed   = "failed"   // renewal failed; retry after backoff
	StatusDisabled = "disabled" // disabled; needs a human, then --reset
	StatusUnknown  = "unknown"  // not checked yet
)

// EntryState is the persisted state of one keep entry.
type EntryState struct {
	ID             string            `json:"id"`
	Flow           string            `json:"flow"`
	Params         map[string]string `json:"params,omitempty"`
	Status         string            `json:"status"`
	Reason         string            `json:"reason,omitempty"`
	Expires        time.Time         `json:"expires,omitzero"`
	LastCheck      time.Time         `json:"last_check,omitzero"`
	NextCheck      time.Time         `json:"next_check,omitzero"`
	LastRenew      time.Time         `json:"last_renew,omitzero"`
	LastError      string            `json:"last_error,omitempty"`
	Failures       int               `json:"failures"`
	DisabledReason string            `json:"disabled_reason,omitempty"`
	// Alerted: a disabled / failed notification was sent and no recovered one yet.
	Alerted bool `json:"alerted,omitempty"`
}

// File is the content of the state file.
type File struct {
	PID     int          `json:"pid"`
	Config  string       `json:"config"`
	Started time.Time    `json:"started"`
	Updated time.Time    `json:"updated"`
	Entries []EntryState `json:"entries"`
}

// Keeper keeps sessions alive. Fields are replaceable for tests.
type Keeper struct {
	ConfigPath string
	StatePath  string
	Load       func() (*config.Config, error)               // reloaded every pass (with lint)
	NewRunner  func(*config.Config, io.Writer) *flow.Runner // output goes to the given writer
	Now        func() time.Time
	Sleep      func(context.Context, time.Duration) error
	Log        io.Writer

	cfg     *config.Config
	started time.Time
	entries map[string]*EntryState
}

const (
	minNext    = 30 * time.Second
	maxBackoff = 30 * time.Minute
)

// DefaultStatePath returns $XDG_STATE_HOME/autoflow/keep.json, else ~/.local/state/autoflow/keep.json.
func DefaultStatePath() string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "keep.json"
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "autoflow", "keep.json")
}

func (k *Keeper) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k *Keeper) logf(format string, a ...any) {
	if k.Log == nil {
		return
	}
	fmt.Fprintf(k.Log, "%s %s\n", k.now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
}

// Lock takes the single-instance lock and returns its release function; it fails if another keep is running.
func Lock(statePath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	f, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another autoflow keep is already running (lock %s.lock)", statePath)
		}
		return nil, fmt.Errorf("lock: %w", err)
	}
	var once sync.Once // release may be called more than once
	return func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}, nil
}

// Running reports whether a keep process holds the lock (without holding it itself).
func Running(statePath string) bool {
	f, err := os.OpenFile(statePath+".lock", os.O_RDWR, 0o600)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// ReadState reads the state file; it returns os.ErrNotExist when there is none.
func ReadState(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse state file %s: %w", path, err)
	}
	return &f, nil
}

// Init loads the config and previous state. With reset, disabled flags and failure counts are cleared.
func (k *Keeper) Init(reset bool) error {
	cfg, err := k.Load()
	if err != nil {
		return err
	}
	if len(cfg.Keep) == 0 {
		return errors.New("the config has no keep entries, so there are no sessions to keep")
	}
	k.cfg = cfg
	k.started = k.now()
	k.entries = map[string]*EntryState{}
	if old, err := ReadState(k.StatePath); err == nil {
		for i := range old.Entries {
			e := old.Entries[i]
			k.entries[e.ID] = &e
		}
		if reset {
			k.resetAll()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		k.logf("🟡 ignoring unreadable old state: %v", err)
	}
	k.sync()
	return nil
}

// sync aligns state with the config: new entries are added, removed ones dropped.
func (k *Keeper) sync() {
	want := map[string]config.KeepEntry{}
	for _, e := range k.cfg.Keep {
		want[e.ID()] = e
	}
	for id := range k.entries {
		if _, ok := want[id]; !ok {
			delete(k.entries, id)
		}
	}
	for id, e := range want {
		if _, ok := k.entries[id]; !ok {
			k.entries[id] = &EntryState{ID: id, Flow: e.Flow, Params: e.Params, Status: StatusUnknown}
		}
	}
}

// reload reloads the config every pass, keeping the old one on failure.
func (k *Keeper) reload() {
	cfg, err := k.Load()
	if err != nil {
		k.logf("🟡 reloading the config failed; keeping the previous one: %v", err)
		return
	}
	k.cfg = cfg
	k.sync()
}

// ResetMarker is the file that asks a running keep to clear disabled states.
func ResetMarker(statePath string) string { return statePath + ".reset" }

// RequestReset writes the reset marker; a running keep handles it on its next pass (within a minute).
func RequestReset(statePath string) error {
	return os.WriteFile(ResetMarker(statePath), []byte("reset\n"), 0o600)
}

func (k *Keeper) resetAll() {
	for _, e := range k.entries {
		e.Failures, e.DisabledReason, e.LastError = 0, "", ""
		e.Status, e.NextCheck = StatusUnknown, time.Time{}
	}
}

// Pass handles due entries (with all, every enabled entry regardless of schedule) and returns the next check time.
func (k *Keeper) Pass(ctx context.Context, all bool) time.Time {
	k.reload()
	if err := os.Remove(ResetMarker(k.StatePath)); err == nil {
		k.resetAll()
		k.logf("🔁 reset requested: cleared disabled states and failure counts of all entries")
	}
	next := time.Time{}
	for _, entry := range k.cfg.Keep {
		if ctx.Err() != nil {
			break
		}
		e := entry.KeepDefaults()
		st := k.entries[e.ID()]
		if st.Status != StatusDisabled && (all || !k.now().Before(st.NextCheck)) {
			k.handle(ctx, e, st)
			if ctx.Err() == nil { // interrupted by shutdown: handle left the state alone
				k.announce(ctx, e, st)
			}
		}
		if st.Status != StatusDisabled && (next.IsZero() || st.NextCheck.Before(next)) {
			next = st.NextCheck
		}
	}
	if err := k.save(); err != nil {
		k.logf("🟡 writing the state file failed: %v", err)
	}
	return next
}

func (k *Keeper) handle(ctx context.Context, e config.KeepEntry, st *EntryState) {
	var out lineLog
	out.k, out.prefix = k, "["+e.ID()+"] "
	r := k.NewRunner(k.cfg, &out)
	defer out.flush()

	now := k.now()
	st.LastCheck = now
	state, err := r.Inspect(ctx, e.Flow, e.Params)
	if ctx.Err() != nil {
		return // shutting down: the check was interrupted and cannot be trusted; leave state alone
	}
	if err != nil {
		k.disable(st, "check error: "+err.Error())
		return
	}
	need, why := false, ""
	switch {
	case !state.OK:
		need, why = true, "session invalid ("+state.Reason+")"
	case state.HasExpires && state.Expires.Sub(now) < e.RenewBefore.D():
		need, why = true, fmt.Sprintf("%s left, less than renew_before %s", round(state.Expires.Sub(now)), e.RenewBefore.D())
	}
	if state.ExpiryErr != "" {
		k.logf("🟡 [%s] cannot parse the expiry time: %s", e.ID(), state.ExpiryErr)
	}
	if state.HasExpires {
		st.Expires = state.Expires
	} else {
		st.Expires = time.Time{} // do not keep showing an old expiry for an invalid or unparsable session
	}
	if !need {
		st.Failures, st.LastError = 0, "" // max_failures counts consecutive failures
		st.Status, st.Reason = StatusOK, state.Reason
		st.NextCheck = k.nextAfterOK(e, state, now)
		return
	}
	if !st.LastRenew.IsZero() && now.Sub(st.LastRenew) < e.MinRenewGap.D() {
		st.Status, st.Reason = StatusWaiting, why+"; less than min_renew_gap since the last renewal, not renewing yet"
		st.NextCheck = st.LastRenew.Add(e.MinRenewGap.D())
		k.logf("⏩ [%s] %s", e.ID(), st.Reason)
		return
	}

	k.logf("🔁 [%s] renewing: %s", e.ID(), why)
	r.Force = state.OK // still valid but near expiry: the check would pass, so force the run
	_, err = r.RunOutcome(ctx, e.Flow, e.Params)
	now = k.now()
	if ctx.Err() != nil {
		// Renewal interrupted by shutdown: not a failure; check again right after the next start.
		st.NextCheck = time.Time{}
		k.logf("⏩ [%s] renewal interrupted by a shutdown signal; not counted as a failure", e.ID())
		return
	}
	if err != nil {
		st.Failures++
		st.LastError = firstLine(err.Error())
		code := flow.ExitCode(err)
		switch {
		case code == flow.ExitRepeated || code == flow.ExitFail || code == flow.ExitUsage:
			k.disable(st, fmt.Sprintf("renewal failed (exit code %d: a credential or config problem; retrying automatically could lock the account): %s", code, st.LastError))
		case st.Failures >= e.MaxFailures:
			k.disable(st, fmt.Sprintf("%d failures in a row: %s", st.Failures, st.LastError))
		default:
			backoff := min(time.Minute<<(st.Failures-1), maxBackoff, e.Interval.D())
			st.Status, st.Reason, st.NextCheck = StatusFailed, "renewal failed, retrying in "+round(backoff).String(), now.Add(backoff)
			k.logf("❌ [%s] %s: %s", e.ID(), st.Reason, st.LastError)
		}
		return
	}
	st.LastRenew = now
	after, err := r.Inspect(ctx, e.Flow, e.Params)
	if err == nil && after.HasExpires {
		st.Expires = after.Expires
	}
	// The renewal "succeeded" but the expiry did not move (e.g. tsh login is a no-op while the profile is still valid):
	// renewing on schedule would only log in every min_renew_gap and burn OTPs, so treat it as a failure.
	if state.OK && state.HasExpires && err == nil && after.HasExpires && !after.Expires.After(state.Expires) {
		st.Failures++
		st.LastError = fmt.Sprintf("the expiry did not move after renewal (still %s); renew_before %s may exceed the longest validity the server allows",
			after.Expires.Format("2006-01-02 15:04:05"), e.RenewBefore.D())
		if st.Failures >= e.MaxFailures {
			k.disable(st, st.LastError)
			return
		}
		st.Status, st.Reason = StatusFailed, st.LastError
		st.NextCheck = now.Add(e.MinRenewGap.D())
		k.logf("🟡 [%s] %s; retrying in %s (%d/%d failures in a row)", e.ID(), st.LastError, e.MinRenewGap.D(), st.Failures, e.MaxFailures)
		return
	}
	st.Failures, st.LastError = 0, ""
	st.Status, st.Reason = StatusRenewed, why
	st.NextCheck = k.nextAfterOK(e, after, now)
	if !st.Expires.IsZero() {
		k.logf("✅ [%s] renewed, valid until %s", e.ID(), st.Expires.Format("2006-01-02 15:04:05"))
	} else {
		k.logf("✅ [%s] renewed", e.ID())
	}
}

// nextAfterOK computes the next check for a valid session: no later than interval, nor than expiry - renew_before.
func (k *Keeper) nextAfterOK(e config.KeepEntry, s flow.State, now time.Time) time.Time {
	wait := e.Interval.D()
	if s.HasExpires {
		if until := s.Expires.Sub(now) - e.RenewBefore.D(); until < wait {
			wait = until
		}
	}
	return now.Add(max(wait, minNext))
}

func (k *Keeper) disable(st *EntryState, reason string) {
	st.Status, st.DisabledReason, st.Reason = StatusDisabled, reason, reason
	st.NextCheck = time.Time{}
	k.logf("🛑 [%s] disabled: %s. Fix it, then run autoflow keep --reset", st.ID, reason)
}

func (k *Keeper) save() error {
	f := File{PID: os.Getpid(), Config: k.ConfigPath, Started: k.started, Updated: k.now()}
	for _, st := range k.entries {
		f.Entries = append(f.Entries, *st)
	}
	sort.Slice(f.Entries, func(i, j int) bool { return f.Entries[i].ID < f.Entries[j].ID })
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.StatePath), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(k.StatePath), ".keep-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), k.StatePath)
}

// Loop runs until ctx is cancelled.
func (k *Keeper) Loop(ctx context.Context) error {
	k.logf("▶ autoflow keep started: %d entries, state file %s", len(k.cfg.Keep), k.StatePath)
	for {
		next := k.Pass(ctx, false)
		if ctx.Err() != nil {
			k.logf("🛑 shutdown signal received")
			return nil
		}
		wait := time.Minute // wake up periodically even when all entries are disabled, to pick up config edits
		if !next.IsZero() {
			wait = max(next.Sub(k.now()), time.Second)
		}
		// Sleep at most a minute so checks resume soon after a laptop wakes up.
		wait = min(wait, time.Minute)
		sleep := k.Sleep
		if sleep == nil {
			sleep = sleepCtx
		}
		if err := sleep(ctx, wait); err != nil {
			k.logf("🛑 shutdown signal received")
			return nil
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func round(d time.Duration) time.Duration { return d.Round(time.Second) }

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}

// lineLog writes renewal output to the log line by line, with a timestamp and the entry prefix.
type lineLog struct {
	mu     sync.Mutex
	k      *Keeper
	prefix string
	buf    []byte
}

func (l *lineLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		l.k.logf("%s%s", l.prefix, bytes.TrimRight(l.buf[:i], "\r"))
		l.buf = l.buf[i+1:]
	}
	return len(p), nil
}

func (l *lineLog) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) > 0 {
		l.k.logf("%s%s", l.prefix, strings.TrimRight(string(l.buf), "\r\n"))
		l.buf = nil
	}
}
