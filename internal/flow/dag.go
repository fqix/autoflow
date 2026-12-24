package flow

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"

	"github.com/heimdalr/dag"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/tmpl"
)

const defaultMaxParallel = 4

// dagResult is the result of one step of a dependency-graph flow.
type dagResult struct {
	stepResult
	idx    int
	label  string
	secret map[string][]byte // sensitive registers the step added
}

// stepLabel names a step in logs: its ID, else its position.
func stepLabel(i int, s config.Step) string {
	if s.ID != "" {
		return s.ID
	}
	return fmt.Sprintf("step%d", i+1)
}

// dagLevels groups steps by depth: level 1 needs nothing, level n needs something from n-1.
// Within a level steps keep their order in the flow.
func dagLevels(steps []config.Step) [][]int {
	g, _ := config.NeedsGraph(steps) // lint rejects cycles
	depth := make([]int, len(steps))
	g.OrderedWalk(visitFunc(func(v dag.Vertexer) { // parents before children
		id, i := v.Vertex()
		d := 1
		parents, _ := g.GetParents(id)
		for _, p := range parents {
			d = max(d, depth[p.(int)]+1)
		}
		depth[i.(int)] = d
	}))
	var levels [][]int
	for i, d := range depth {
		for len(levels) < d {
			levels = append(levels, nil)
		}
		levels[d-1] = append(levels[d-1], i)
	}
	return levels
}

// visitFunc adapts a function to dag.Visitor.
type visitFunc func(dag.Vertexer)

func (f visitFunc) Visit(v dag.Vertexer) { f(v) }

// graphLines draws the graph as text, one step per line, grouped by level:
//
//	L1  cluster-a
//	L1  cluster-b
//	L2  summary    <- cluster-a, cluster-b
//	L3  notify     <- summary  [when]
func graphLines(steps []config.Step, levels [][]int) []string {
	width := 0
	for i, st := range steps {
		width = max(width, len(stepLabel(i, st)))
	}
	var lines []string
	for li, lv := range levels {
		for _, i := range lv {
			st := steps[i]
			line := fmt.Sprintf("L%d  %s", li+1, stepLabel(i, st))
			if len(st.Needs) > 0 {
				line = fmt.Sprintf("L%d  %-*s  <- %s", li+1, width, stepLabel(i, st), strings.Join(st.Needs, ", "))
			}
			var marks []string
			if st.When != "" {
				marks = append(marks, "when")
			}
			if st.IgnoreError {
				marks = append(marks, "ignore_error")
			}
			if len(marks) > 0 {
				line += "  [" + strings.Join(marks, ", ") + "]"
			}
			lines = append(lines, line)
		}
	}
	return lines
}

// logGraph prints the graph before a run, so the order and the parallelism are visible.
func (r *Runner) logGraph(steps []config.Step, levels [][]int, limit, depth int) {
	r.logf(depth, "📊 graph: %d steps in %d levels, up to %d at a time", len(steps), len(levels), limit)
	for _, l := range graphLines(steps, levels) {
		r.logf(depth+1, "%s", l)
	}
}

// copyData gives a step its own view of the flow data: steps run concurrently, and a step
// only reads registers of steps it needs (lint enforces this), which have all finished.
func copyData(d tmpl.Data) tmpl.Data {
	c := d
	c.Reg = maps.Clone(d.Reg)
	c.Secret = maps.Clone(d.Secret)
	c.Steps = maps.Clone(d.Steps)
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
	limit := f.MaxParallel
	if limit <= 0 {
		limit = defaultMaxParallel
	}
	r.logGraph(steps, levels, limit, depth)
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
			r.logf(depth, "▸ level %d (%s): %s", li+1, mode, strings.Join(labels, ", "))
			for _, i := range lv {
				label := dagLabel(i, steps[i], data)
				res := r.runStep(ctx, steps[i], data, stack, name, label, depth)
				if res.err != nil {
					return label, res.err
				}
				recordStep(data, steps[i], res)
			}
		}
		return "", nil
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
				label := stepLabel(i, steps[i])
				results <- dagResult{idx: i, label: label, err: fmt.Errorf("flow %s %s: %w", name, label, cctx.Err())}
				return
			}
			defer func() { <-sem }()
			prefix := "[" + stepLabel(i, steps[i]) + "] "
			out := &prefixWriter{mu: &outMu, w: r.Stdout, prefix: prefix}
			errw := &prefixWriter{mu: &outMu, w: r.Stderr, prefix: prefix}
			res := r.fork(out, errw).dagStep(cctx, i, steps[i], snap, stack, name, depth)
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
		recordStep(data, steps[res.idx], res.stepResult)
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

// dagLabel names a step of the graph in progress lines and errors.
func dagLabel(i int, s config.Step, d tmpl.Data) string {
	return stepLabel(i, s) + " › " + stepName(s, d)
}

// dagStep runs one step on its own copy of the flow data, and collects the sensitive registers
// it added there.
func (r *Runner) dagStep(ctx context.Context, i int, s config.Step, d tmpl.Data, stack []string, name string, depth int) dagResult {
	before := maps.Clone(d.Secret)
	label := dagLabel(i, s, d)
	res := dagResult{idx: i, label: label, secret: map[string][]byte{},
		stepResult: r.runStep(ctx, s, d, stack, name, label, depth)}
	for k, v := range d.Secret {
		if _, had := before[k]; !had {
			res.secret[k] = v
		}
	}
	return res
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
