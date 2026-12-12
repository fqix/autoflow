package config

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/fqix/autoflow/internal/tmpl"
)

// regRefRe finds register references in templates: {{.reg.NAME.out}}, {{.reg.NAME.rc}}.
var regRefRe = regexp.MustCompile(`\.reg\.([A-Za-z][A-Za-z0-9_]*)`)

// StepIDs maps step IDs to their index in steps.
func StepIDs(steps []Step) map[string]int {
	ids := map[string]int{}
	for i, s := range steps {
		if s.ID != "" {
			ids[s.ID] = i
		}
	}
	return ids
}

// Ancestors returns, for each step of a dependency-graph flow, the set of steps it needs
// directly or indirectly (by index). Unknown needs are ignored here; lint reports them.
func Ancestors(steps []Step) []map[int]bool {
	ids := StepIDs(steps)
	memo := make([]map[int]bool, len(steps))
	var visit func(i int, seen map[int]bool) map[int]bool
	visit = func(i int, seen map[int]bool) map[int]bool {
		if memo[i] != nil {
			return memo[i]
		}
		out := map[int]bool{}
		if seen[i] { // cycle: lint reports it
			return out
		}
		seen[i] = true
		for _, n := range steps[i].Needs {
			j, ok := ids[n]
			if !ok {
				continue
			}
			out[j] = true
			for k := range visit(j, seen) {
				out[k] = true
			}
		}
		delete(seen, i)
		memo[i] = out
		return out
	}
	for i := range steps {
		visit(i, map[int]bool{})
	}
	return memo
}

// stepRegRefs lists the registers a step reads: in templates and through send_reg.
func stepRegRefs(s Step) []string {
	var refs []string
	for _, t := range stepTexts(s) {
		for _, m := range regRefRe.FindAllStringSubmatch(t, -1) {
			refs = append(refs, m[1])
		}
	}
	add := func(sendReg string) {
		if sendReg != "" && !strings.Contains(sendReg, ".") {
			refs = append(refs, sendReg)
		}
	}
	if in := s.Interact; in != nil {
		for _, a := range in.Answers {
			add(a.SendReg)
		}
	}
	if b := s.Browser; b != nil {
		for _, a := range b.Actions {
			if a.Fill != nil {
				add(a.Fill.SendReg)
			}
		}
	}
	return refs
}

// findStepCycle returns a needs cycle such as "a -> b -> a", or "".
func findStepCycle(steps []Step) string {
	ids := StepIDs(steps)
	state := make([]int, len(steps)) // 0 new, 1 on stack, 2 done
	var path []string
	var walk func(i int) string
	walk = func(i int) string {
		state[i] = 1
		path = append(path, steps[i].ID)
		for _, n := range steps[i].Needs {
			j, ok := ids[n]
			if !ok {
				continue
			}
			if state[j] == 1 {
				return strings.Join(append(path, n), " -> ")
			}
			if state[j] == 0 {
				if c := walk(j); c != "" {
					return c
				}
			}
		}
		path = path[:len(path)-1]
		state[i] = 2
		return ""
	}
	for i := range steps {
		if state[i] == 0 {
			if c := walk(i); c != "" {
				return c
			}
		}
	}
	return ""
}

// lintDAG checks a dependency-graph flow: IDs, needs references, cycles, steps that need the
// terminal, and that every register a step reads comes from a step it needs (otherwise the
// value could still be missing when the step runs in parallel).
func lintDAG(c *Config, name string, f *Flow, add func(string, ...any)) {
	where := "flow " + name
	seen := map[string]bool{}
	for i, s := range f.Steps {
		if s.ID == "" {
			continue
		}
		if !nameRe.MatchString(s.ID) {
			add("%s: steps[%d].id %q must start with a letter and contain only letters, digits, _ and -", where, i, s.ID)
		}
		if seen[s.ID] {
			add("%s: duplicate step id %q", where, s.ID)
		}
		seen[s.ID] = true
	}
	ids := StepIDs(f.Steps)
	for i, s := range f.Steps {
		for _, n := range s.Needs {
			if n == s.ID {
				add("%s: steps[%d] needs itself", where, i)
			} else if _, ok := ids[n]; !ok {
				add("%s: steps[%d].needs refers to unknown step id %q", where, i, n)
			}
		}
	}
	if cyc := findStepCycle(f.Steps); cyc != "" {
		add("%s: needs cycle: %s", where, cyc)
	}
	if f.MaxParallel < 0 {
		add("%s: max_parallel must not be negative", where)
	}
	if c.UsesHandoff(name) || f.HasProxy() {
		add("%s: steps with needs run in parallel, so the flow cannot use handoff or proxy (they need the terminal / stdin)", where)
	}
	producer := map[string]int{}
	for i, s := range f.Steps {
		if s.Register == "" {
			continue
		}
		if j, dup := producer[s.Register]; dup {
			// Parallel steps writing one name would race for its value.
			add("%s: steps[%d] and steps[%d] both register %q; register names must be unique when steps use needs", where, j, i, s.Register)
			continue
		}
		producer[s.Register] = i
	}
	anc := Ancestors(f.Steps)
	for i, s := range f.Steps {
		for _, ref := range StepIDRefs(s) {
			j, ok := ids[ref]
			if !ok {
				continue // lint reports unknown ids elsewhere
			}
			if j == i || !anc[i][j] {
				add("%s: steps[%d] uses step %q, which it does not need (add %s to its needs)", where, i, ref, ref)
			}
		}
		for _, ref := range stepRegRefs(s) {
			j, ok := producer[ref]
			if !ok {
				add("%s: steps[%d] uses register %q, which no step registers", where, i, ref)
				continue
			}
			if j == i || !anc[i][j] {
				label := fmt.Sprintf("steps[%d]", j)
				if f.Steps[j].ID != "" {
					label = f.Steps[j].ID
				}
				add("%s: steps[%d] uses register %q from %s, which it does not need (add %s to its needs)", where, i, ref, label, label)
			}
		}
	}
}

// stepTexts returns every template string of a step.
func stepTexts(s Step) []string {
	texts := []string{s.When, s.Run.Shell, s.Cwd}
	texts = append(texts, s.Run.Argv...)
	for _, k := range sortedKeys(s.Env) { // sorted: lint reports in this order
		texts = append(texts, s.Env[k])
	}
	if in := s.Interact; in != nil {
		texts = append(texts, in.Run.Shell)
		texts = append(texts, in.Run.Argv...)
		for _, a := range in.Answers {
			texts = append(texts, a.Text)
		}
	}
	if b := s.Browser; b != nil {
		texts = append(texts, b.State)
		for _, a := range b.Actions {
			texts = append(texts, a.Goto, a.Click, a.WaitFor)
			if a.Fill != nil {
				texts = append(texts, a.Fill.Selector, a.Fill.Text)
			}
			if a.Press != nil {
				texts = append(texts, a.Press.Selector)
			}
			if a.Select != nil {
				texts = append(texts, a.Select.Selector, a.Select.Value, a.Select.Label)
			}
			if a.Read != nil {
				texts = append(texts, a.Read.Selector)
			}
			if a.Frame != nil {
				texts = append(texts, *a.Frame)
			}
		}
	}
	if e := s.Ensure; e != nil {
		for _, v := range e.Params {
			texts = append(texts, v)
		}
	}
	return texts
}

// stepsIDRe finds {{.steps.ID...}} references.
var stepsIDRe = regexp.MustCompile(`\.steps\.([A-Za-z][A-Za-z0-9_-]*)`)

// StepIDRefs lists the step ids a step reads: {{.steps.<id>...}} in templates and
// send_reg: <id>.<key>.
func StepIDRefs(s Step) []string {
	var refs []string
	for _, t := range stepTexts(s) {
		for _, m := range stepsIDRe.FindAllStringSubmatch(t, -1) {
			refs = append(refs, m[1])
		}
	}
	sendRegs := []string{}
	if in := s.Interact; in != nil {
		for _, a := range in.Answers {
			sendRegs = append(sendRegs, a.SendReg)
		}
	}
	if b := s.Browser; b != nil {
		for _, a := range b.Actions {
			if a.Fill != nil {
				sendRegs = append(sendRegs, a.Fill.SendReg)
			}
		}
	}
	for _, sr := range sendRegs {
		if id, _, dotted := strings.Cut(sr, "."); dotted {
			refs = append(refs, id)
		}
	}
	return refs
}

// PassRefs lists what the flow's templates read of the password entries
// ({{.pass.<name>.<field>}}), sorted, so that the runner can check it before the first step.
// A template in a field that is not listed here still works: the entry is then read when
// the template is rendered.
func (f *Flow) PassRefs() []tmpl.PassRef {
	var texts []string
	for _, g := range f.Guards {
		texts = append(texts, g.SSHDirect)
	}
	if c := f.Check; c != nil {
		texts = append(append(texts, c.Run.Shell), c.Run.Argv...)
		if b := c.Browser; b != nil {
			texts = append(texts, b.State, b.Goto)
		}
	}
	for _, s := range append(append([]Step{}, f.Steps...), f.OnFail...) {
		texts = append(texts, stepTexts(s)...)
	}
	seen := map[tmpl.PassRef]bool{}
	var all []tmpl.PassRef
	for _, t := range texts {
		refs, _ := tmpl.PassRefs(t) // a template that does not parse is lint's to report
		for _, ref := range refs {
			if !seen[ref] {
				seen[ref] = true
				all = append(all, ref)
			}
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Name != all[j].Name {
			return all[i].Name < all[j].Name
		}
		return all[i].Field < all[j].Field
	})
	return all
}
