package flow

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/fqix/autoflow/internal/config"
)

// Session is what the check of a flow says about one set of parameters: mostly, whether a
// login is still valid.
type Session struct {
	Flow   string            `json:"flow"`
	Params map[string]string `json:"params,omitempty"`
	// Status is satisfied, unsatisfied, failed (the check could not run) or skipped (the
	// flow has parameters that only the caller can choose).
	Status string `json:"status"`
	State
	Error string `json:"error,omitempty"`
}

// Title names the session as the logs name a flow: "jms host=a".
func (s Session) Title() string {
	return strings.TrimSpace(s.Flow + " " + formatParams(s.Params))
}

// Result is the status with its icon.
func (s Session) Result() string { return statusIcon[s.Status] + " " + s.Status }

// Sessions runs the checks of the named flows that have one, at most parallel at a time, and
// nothing else: no step, no login. A flow with exactly one parameter that has a list of allowed
// values is checked for each of them, unless given sets it.
func (r *Runner) Sessions(ctx context.Context, names []string, given map[string]string, parallel int) ([]Session, error) {
	var res []Session
	for _, name := range names {
		if f := r.Cfg.Flows[name]; f != nil && f.Check != nil {
			res = append(res, r.sessionsOf(name, f, given)...)
		}
	}
	sem := make(chan struct{}, max(parallel, 1))
	var wg sync.WaitGroup
	for i := range res {
		s := &res[i]
		if s.Status == StatusSkipped {
			continue
		}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			st, err := r.Inspect(ctx, s.Flow, s.Params)
			s.State = st
			switch {
			case err != nil:
				s.Status, s.Error = StatusFailed, firstLineErr(err)
			case st.OK:
				s.Status = StatusSatisfied
			default:
				s.Status = StatusUnsatisfied
			}
		})
	}
	wg.Wait()
	return res, ctx.Err()
}

// sessionsOf lists the sessions of one flow, not checked yet.
func (r *Runner) sessionsOf(name string, f *config.Flow, given map[string]string) []Session {
	var listed, missing []string
	for _, k := range slices.Sorted(maps.Keys(f.Params)) {
		if _, ok := given[k]; ok {
			continue
		}
		p := f.Params[k]
		if p.Restricted() {
			listed = append(listed, k)
		}
		if p.Default == "" && (p.Required || len(r.Cfg.Allowed(p)) > 1) {
			missing = append(missing, k)
		}
	}
	if len(listed) == 1 {
		k := listed[0]
		missing = slices.DeleteFunc(missing, func(m string) bool { return m == k })
	}
	if len(missing) > 0 {
		s := Session{Flow: name, Params: given, Status: StatusSkipped}
		s.Reason = "needs -p " + strings.Join(missing, ", -p ")
		return []Session{s}
	}
	if len(listed) != 1 {
		return []Session{{Flow: name, Params: given}}
	}
	var res []Session
	for _, v := range r.Cfg.Allowed(f.Params[listed[0]]) {
		params := map[string]string{listed[0]: v}
		maps.Copy(params, given)
		res = append(res, Session{Flow: name, Params: params})
	}
	return res
}
