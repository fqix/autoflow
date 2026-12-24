package cli

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/config"
)

// Shell completion is cobra's: `autoflow completion <shell>` prints the script, and the
// script calls the hidden `autoflow __complete` with the words typed so far. cobra knows the
// commands and options; the functions here add what only the config knows: flows,
// parameters and their values, batch targets and secret names.
//
// The config is read with config.Load only, without lint: completion only looks up names,
// and it has to keep working while the config is being edited. Nothing below may rely on
// what lint guarantees.

// cand is one completion candidate.
type cand struct{ value, desc string }

const noFiles = cobra.ShellCompDirectiveNoFileComp

// noFileCompletion says that the named options take free text: without it cobra offers file
// names for every option that has no completion of its own.
func noFileCompletion(c *cobra.Command, names ...string) {
	for _, n := range names {
		_ = c.RegisterFlagCompletionFunc(n, cobra.NoFileCompletions)
	}
}

// comps renders candidates the way cobra wants them: value<TAB>description. A tab or a
// line break inside a description would be read as a separator, so they become spaces.
func comps(cands []cand) []string {
	clean := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		if c.desc == "" {
			out = append(out, c.value)
		} else {
			out = append(out, c.value+"\t"+clean.Replace(c.desc))
		}
	}
	return out
}

// compConfig loads the config named by -c (or the default). A config that cannot be read
// completes nothing, silently.
func (a *app) compConfig() *config.Config {
	cfg, err := config.Load(expandHome(a.o.config))
	if err != nil {
		return &config.Config{}
	}
	return cfg
}

// Which flows a command can run.
const (
	flowsToRun     = iota // every flow without a proxy step
	flowsWithCheck        // those that also have a check
	flowsToProxy          // flows with a proxy step
	flowsAll
)

// completeFlows completes the flow name, the first positional argument of the commands that take one.
func (a *app) completeFlows(kind int) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, cur string) ([]cobra.Completion, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, noFiles
		}
		cfg := a.compConfig()
		var out []cand
		for _, name := range cfg.FlowNames() {
			f := cfg.Flows[name]
			if f == nil || (kind != flowsAll && f.HasProxy() != (kind == flowsToProxy)) || (kind == flowsWithCheck && f.Check == nil) {
				continue
			}
			out = append(out, cand{name, f.Desc})
		}
		return comps(filterCands(out, cur)), noFiles
	}
}

// compFlow returns the config and the flow already on the command line, or a nil flow.
func (a *app) compFlow(args []string) (*config.Config, *config.Flow) {
	if len(args) == 0 {
		return nil, nil
	}
	cfg := a.compConfig()
	return cfg, cfg.Flows[args[0]]
}

// completeParam completes the value of -p: "name=" first, then the allowed values of that name.
func (a *app) completeParam(_ *cobra.Command, args []string, cur string) ([]cobra.Completion, cobra.ShellCompDirective) {
	cfg, f := a.compFlow(args)
	if f == nil {
		return nil, noFiles
	}
	name, val, hasValue := strings.Cut(cur, "=")
	if !hasValue {
		var out []cand
		for _, c := range paramCands(f, "=") {
			if _, used := a.o.params[strings.TrimSuffix(c.value, "=")]; !used {
				out = append(out, c)
			}
		}
		return comps(filterCands(out, cur)), noFiles | cobra.ShellCompDirectiveNoSpace
	}
	p, ok := f.Params[name]
	if !ok {
		return nil, noFiles
	}
	var out []cand
	for _, v := range cfg.Allowed(p) {
		if strings.HasPrefix(v, val) {
			out = append(out, cand{name + "=" + v, ""})
		}
	}
	return comps(out), noFiles
}

// completeTargetParam completes --target-param with the flow's parameters.
func (a *app) completeTargetParam(_ *cobra.Command, args []string, cur string) ([]cobra.Completion, cobra.ShellCompDirective) {
	_, f := a.compFlow(args)
	if f == nil {
		return nil, noFiles
	}
	return comps(filterCands(paramCands(f, ""), cur)), noFiles
}

// paramCands lists a flow's parameters, sorted, each with suffix appended.
func paramCands(f *config.Flow, suffix string) []cand {
	names := make([]string, 0, len(f.Params))
	for n := range f.Params {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]cand, 0, len(names))
	for _, n := range names {
		out = append(out, cand{n + suffix, f.Params[n].Desc})
	}
	return out
}

// completeTargets completes the last item of a comma-separated --targets list with
// inventory groups and members. When the flow's target parameter has an allow list, only
// its values (and the group it reads them from) are offered.
func (a *app) completeTargets(_ *cobra.Command, args []string, cur string) ([]cobra.Completion, cobra.ShellCompDirective) {
	cfg, f := a.compFlow(args)
	if cfg == nil {
		cfg = a.compConfig()
	}
	head, item := "", cur
	if i := strings.LastIndexByte(cur, ','); i >= 0 {
		head, item = cur[:i+1], cur[i+1:]
	}
	used := strings.Split(strings.TrimSuffix(head, ","), ",")

	var groups, members []string
	restricted := false
	if f != nil {
		if name, err := targetParam(f, a.o.targetParam); err == nil && f.Params[name].Restricted() {
			p := f.Params[name]
			restricted = true
			members = cfg.Allowed(p)
			if _, ok := cfg.Inventory[p.AllowFrom]; ok {
				groups = []string{p.AllowFrom}
			}
		}
	}
	if !restricted {
		groups = cfg.GroupNames()
		for _, g := range groups {
			members = append(members, cfg.Inventory[g]...)
		}
	}
	var out []cand
	seen := map[string]bool{}
	add := func(v, desc string) {
		if seen[v] || slices.Contains(used, v) || !strings.HasPrefix(v, item) {
			return
		}
		seen[v] = true
		out = append(out, cand{head + v, desc})
	}
	for _, g := range groups {
		add(g, fmt.Sprintf("group of %d", len(cfg.Inventory[g])))
	}
	for _, m := range members {
		add(m, "")
	}
	return comps(out), noFiles
}

// completeSecrets completes the names for secrets check, leaving out those already given.
func (a *app) completeSecrets(_ *cobra.Command, args []string, cur string) ([]cobra.Completion, cobra.ShellCompDirective) {
	cfg := a.compConfig()
	names := make([]string, 0, len(cfg.Secrets))
	for n := range cfg.Secrets {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []cand
	for _, n := range names {
		if !slices.Contains(args, n) {
			out = append(out, cand{n, cfg.Secrets[n].Source()})
		}
	}
	return comps(filterCands(out, cur)), noFiles
}

func filterCands(all []cand, prefix string) []cand {
	var out []cand
	for _, c := range all {
		if strings.HasPrefix(c.value, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// expandHome expands a leading ~/ : the shell hands completion the words as typed.
func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return home + p[1:]
		}
	}
	return p
}
