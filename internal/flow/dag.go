package flow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/tmpl"
)

const defaultMaxParallel = 4

// dagResult is the outcome of one step of a dependency-graph flow.
type dagResult struct {
	idx    int
	reg    *tmpl.Reg
	secret map[string][]byte // sensitive registers the step added
	err    error             // nil also for skipped steps and ignored failures
	label  string
}

// stepLabel names a step in logs: its ID, else its position.
func stepLabel(i int, s config.Step) string {
	if s.ID != "" {
		return s.ID
	}
	return fmt.Sprintf("step%d", i+1)
}

// dagLevels groups steps by depth: level 1 needs nothing, level n needs something from n-1.
func dagLevels(steps []config.Step) [][]int {
	ids := config.StepIDs(steps)
	depth := make([]int, len(steps))
	var level func(i int, seen map[int]bool) int
	level = func(i int, seen map[int]bool) int {
		if depth[i] > 0 {
			return depth[i]
		}
		if seen[i] {
			return 1 // a cycle; lint rejects it
		}
		seen[i] = true
		d := 1
		for _, n := range steps[i].Needs {
			if j, ok := ids[n]; ok {
				d = max(d, level(j, seen)+1)
			}
		}
		depth[i] = d
		return d
	}
	var levels [][]int
	for i := range steps {
		d := level(i, map[int]bool{})
		for len(levels) < d {
			levels = append(levels, nil)
		}
		levels[d-1] = append(levels[d-1], i)
	}
	return levels
}

// copyData gives a step its own view of the flow data: steps run concurrently, and a step
// only reads registers of steps it needs (lint enforces this), which have all finished.
func copyData(d tmpl.Data) tmpl.Data {
	c := d
	c.Reg = maps.Clone(d.Reg)
	c.Secret = maps.Clone(d.Secret)
	if c.Reg == nil {
		c.Reg = map[string]tmpl.Reg{}
	}
	if c.Secret == nil {
		c.Secret = map[string][]byte{}
	}
	return c
}

// runDAG runs the steps of a dependency-graph flow: each step starts once the steps it needs
// have finished, at most MaxParallel at a time. The first failure cancels the steps still
// running and starts no more; it is returned with the failed step's label.
func (r *Runner) runDAG(ctx context.Context, f *config.Flow, data tmpl.Data, stack []string, name string, depth int) (string, error) {
	steps := f.Steps
	levels := dagLevels(steps)
	if r.DryRun {
		for li, lv := range levels {
			labels := make([]string, len(lv))
			for k, i := range lv {
				labels[k] = stepLabel(i, steps[i])
			}
			mode := "in parallel"
			if len(lv) == 1 {
				mode = "alone"
			}
			r.logf(depth, "📊 level %d (%s): %s", li+1, mode, strings.Join(labels, ", "))
			for _, i := range lv {
				res := r.dagStep(ctx, i, steps[i], copyData(data), stack, name, depth, r.Stdout, r.Stderr)
				if res.err != nil {
					return res.label, res.err
				}
				if steps[i].Register != "" {
					data.Reg[steps[i].Register] = dryRunReg(steps[i])
				}
			}
		}
		return "", nil
	}

	limit := f.MaxParallel
	if limit <= 0 {
		limit = defaultMaxParallel
	}
	ids := config.StepIDs(steps)
	children := make([][]int, len(steps))
	pending := make([]int, len(steps))
	for i, s := range steps {
		for _, n := range s.Needs {
			if j, ok := ids[n]; ok {
				children[j] = append(children[j], i)
				pending[i]++
			}
		}
	}
	r.logf(depth, "📊 %d steps as a graph, up to %d at a time", len(steps), limit)

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var outMu sync.Mutex // shared by every step's prefixed output, so lines never interleave
	sem := make(chan struct{}, limit)
	results := make(chan dagResult)
	var dataMu sync.Mutex
	started := make([]bool, len(steps))
	running := 0
	start := func(i int) {
		started[i] = true
		running++
		dataMu.Lock()
		snap := copyData(data)
		dataMu.Unlock()
		go func() {
			select {
			case sem <- struct{}{}:
			case <-cctx.Done():
				results <- dagResult{idx: i, err: cctx.Err(), label: stepLabel(i, steps[i])}
				return
			}
			defer func() { <-sem }()
			prefix := "[" + stepLabel(i, steps[i]) + "] "
			out := &prefixWriter{mu: &outMu, w: r.Stdout, prefix: prefix}
			errw := &prefixWriter{mu: &outMu, w: r.Stderr, prefix: prefix}
			res := r.dagStep(cctx, i, steps[i], snap, stack, name, depth, out, errw)
			out.Flush()
			errw.Flush()
			results <- res
		}()
	}
	for i := range steps {
		if pending[i] == 0 {
			start(i)
		}
	}
	var firstErr error
	var firstLabel string
	for running > 0 {
		res := <-results
		running--
		dataMu.Lock()
		// Keep sensitive values of every step, failed ones included, so the flow wipes them.
		for k, v := range res.secret {
			if old, ok := data.Secret[k]; ok {
				wipe(old)
			}
			data.Secret[k] = v
		}
		if res.err == nil && steps[res.idx].Register != "" && res.reg != nil {
			data.Reg[steps[res.idx].Register] = *res.reg
		}
		dataMu.Unlock()
		if res.err != nil {
			if firstErr == nil {
				firstErr, firstLabel = res.err, res.label
				cancel() // stop the steps still running; start no more
			}
			continue
		}
		if firstErr != nil {
			continue
		}
		for _, c := range children[res.idx] {
			if pending[c]--; pending[c] == 0 {
				start(c)
			}
		}
	}
	if firstErr != nil {
		var notRun []string
		for i, s := range steps {
			if !started[i] {
				notRun = append(notRun, stepLabel(i, s))
			}
		}
		if len(notRun) > 0 {
			sort.Strings(notRun)
			r.logf(depth, "⏩ not run after the failure: %s", strings.Join(notRun, ", "))
		}
		return firstLabel, firstErr
	}
	return "", nil
}

// dagStep evaluates when and runs one step with its own data copy and output writers.
func (r *Runner) dagStep(ctx context.Context, i int, s config.Step, d tmpl.Data, stack []string, name string, depth int, stdout, stderr io.Writer) dagResult {
	rr := r.fork(stdout, stderr)
	label := stepLabel(i, s) + " › " + stepName(s, d)
	res := dagResult{idx: i, label: label}
	before := maps.Clone(d.Secret)
	if r.DryRun && dryRunUnknown(s.When) {
		rr.logf(depth, "❓ %s (when depends on runtime results; dry-run cannot tell)", label)
		return res
	}
	if s.When != "" {
		w, err := tmpl.Render(s.When, d)
		if err != nil {
			if r.DryRun {
				rr.logf(depth, "❓ %s (when depends on runtime results; dry-run cannot tell)", label)
				return res
			}
			res.err = fmt.Errorf("%s: when: %w", label, err)
			return res
		}
		if !tmpl.Truthy(w) {
			rr.logf(depth, "⏩ %s (when is false)", label)
			return res
		}
	}
	t0 := time.Now()
	rr.logf(depth, "⏳ %s ...", label)
	reg, err := rr.step(ctx, s, d, stack, name, depth)
	dur := time.Since(t0).Round(100 * time.Millisecond)
	res.reg = reg
	res.secret = map[string][]byte{}
	for k, v := range d.Secret {
		if _, had := before[k]; !had {
			res.secret[k] = v
		}
	}
	switch {
	case err == nil:
		rr.logf(depth, "✅ %s  %s", label, dur)
	case ctx.Err() != nil: // cancelled (another step failed, or the run was interrupted)
		rr.logf(depth, "🛑 %s  %s (cancelled)", label, dur)
		res.err = err
	case s.IgnoreError && !errors.Is(err, ErrUsage):
		rr.logf(depth, "🟡 %s  %s (failure ignored: %v)", label, dur, err)
	default:
		rr.logf(depth, "❌ %s  %s", label, dur)
		res.err = loggedError{fmt.Errorf("flow %s %s: %w", name, label, err)}
	}
	return res
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
