package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

const defaultParallel = 4

type paramFlag map[string]string

func (p paramFlag) String() string { return "" }
func (p paramFlag) Type() string   { return "key=value" }
func (p paramFlag) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("parameter must be key=value: %q", v)
	}
	if _, dup := p[k]; dup {
		return fmt.Errorf("parameter %s given twice", k)
	}
	p[k] = val
	return nil
}

// paramValue is the value of -p. While a command line is being completed cobra reads the
// options twice, so a pair that is there already is not a repeat then.
type paramValue struct {
	paramFlag
	completing bool
}

func (v paramValue) Set(s string) error {
	if k, val, ok := strings.Cut(s, "="); ok && v.completing {
		if old, dup := v.paramFlag[k]; dup && old == val {
			return nil
		}
	}
	return v.paramFlag.Set(s)
}

// paramFlagVar declares -p for a command that runs a flow.
func (a *app) paramFlagVar(c *cobra.Command) {
	c.Flags().VarP(paramValue{a.o.params, a.completing}, "param", "p", "flow parameter key=value (repeatable)")
	_ = c.RegisterFlagCompletionFunc("param", a.completeParam)
}

type opts struct {
	config      string
	params      paramFlag
	dryRun      bool
	force       bool
	targets     string
	targetParam string
	parallel    int
	failFast    bool
	json        bool
	all         bool
	stateDir    string
	otpKey      *secret.MasterKey // from AUTOFLOW_OTP_KEY / AUTOFLOW_OTP_KEY_FILE
	otpKeySrc   string            // the variable otpKey came from
	otpKeyNew   *secret.MasterKey // from AUTOFLOW_OTP_KEY_NEW(_FILE), for otp key rotate
	otpCfg      *config.Config    // otp commands: the config, if it could be loaded (for otp_key)
	otpCfgNote  string            // otp commands: why it could not
	keychain    string
	storeFile   string          // from AUTOFLOW_STORE_FILE: OTP accounts and passwords live in this file
	keepass     *secret.Keepass // the unlocked KeePass database, see needKeepassKey
	keepassSrc  string
	yes         bool
	codes       bool
	qr          string
	issuer      string
	account     string
	algorithm   string
	digits      int
	period      int
	cotpMaster  string
	verbose     bool
	withDeps    bool
	user        string
	url         string
	length      int
	noSymbols   bool
	plain       bool
	out         string
}

func cmdBatch(ctx context.Context, r *flow.Runner, cfg *config.Config, name string, checkOnly bool, o *opts, stdout, stderr io.Writer) int {
	f, ok := cfg.Flows[name]
	if !ok {
		fmt.Fprintf(stderr, "❌ flow %q does not exist (see autoflow list)\n", name)
		return exitUsage
	}
	param, err := targetParam(f, o.targetParam)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	targets, err := expandTargets(cfg, o.targets)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	if o.parallel < 1 {
		fmt.Fprintln(stderr, "❌ --parallel must be >= 1")
		return exitUsage
	}
	res, err := r.Batch(ctx, flow.BatchOptions{
		Flow: name, Param: param, Targets: targets, Params: o.params,
		Parallel: o.parallel, FailFast: o.failFast, CheckOnly: checkOnly, Capture: o.json,
	})
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return flow.ExitCode(err)
	}
	if o.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(stderr, "❌ write JSON:", err)
			return exitFailed
		}
	} else {
		flow.PrintSummary(stdout, res)
	}
	if res.OK() {
		return exitOK
	}
	return exitFailed
}

// targetParam picks the parameter that receives each target: an explicit name wins; otherwise the
// flow's only parameter, or its only parameter with allow_from.
func targetParam(f *config.Flow, explicit string) (string, error) {
	if explicit != "" {
		if _, ok := f.Params[explicit]; !ok {
			return "", fmt.Errorf("flow %s has no parameter %q", f.Name, explicit)
		}
		return explicit, nil
	}
	if len(f.Params) == 1 {
		for k := range f.Params {
			return k, nil
		}
	}
	var fromInv []string
	for k, p := range f.Params {
		if p.AllowFrom != "" {
			fromInv = append(fromInv, k)
		}
	}
	if len(fromInv) == 1 {
		return fromInv[0], nil
	}
	if len(f.Params) == 0 {
		return "", fmt.Errorf("flow %s has no parameters, so it cannot run in batch", f.Name)
	}
	return "", fmt.Errorf("flow %s has several parameters; use --target-param to choose the one that receives targets", f.Name)
}

// expandTargets expands --targets: group names become their members, other items are literal values; duplicates are dropped, order is kept.
func expandTargets(cfg *config.Config, spec string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for item := range strings.SplitSeq(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		members, isGroup := cfg.Inventory[item]
		if !isGroup {
			members = []string{item}
		}
		for _, m := range members {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--targets %q expands to nothing", spec)
	}
	return out, nil
}

func cmdList(cfg *config.Config, w io.Writer) int {
	for _, name := range cfg.FlowNames() {
		f := cfg.Flows[name]
		check := ""
		if f.Check != nil {
			check = "  [has check]"
		}
		fmt.Fprintf(w, "%-20s %s%s\n", name, f.Desc, check)
		pnames := make([]string, 0, len(f.Params))
		for p := range f.Params {
			pnames = append(pnames, p)
		}
		sort.Strings(pnames)
		for _, pn := range pnames {
			p := f.Params[pn]
			var attrs []string
			if p.Required {
				attrs = append(attrs, "required")
			}
			if p.Default != "" {
				attrs = append(attrs, "default "+p.Default)
			}
			if len(p.Allow) > 0 {
				attrs = append(attrs, "one of "+strings.Join(p.Allow, " | "))
			}
			if p.AllowFrom != "" {
				attrs = append(attrs, "from inventory "+p.AllowFrom)
			}
			fmt.Fprintf(w, "  -p %-16s %s %s\n", pn+"=", p.Desc, strings.Join(attrs, ", "))
		}
	}
	if len(cfg.Inventory) > 0 {
		fmt.Fprintln(w, "\ninventory:")
		for _, g := range cfg.GroupNames() {
			fmt.Fprintf(w, "  %-18s %s\n", g, strings.Join(cfg.Inventory[g], ", "))
		}
	}
	return exitOK
}

// secretsCheck is `secrets check`: it resolves each named secret, or all of them.
func secretsCheck(ctx context.Context, cfg *config.Config, names []string, o *opts, stdout io.Writer) int {
	if len(names) == 0 {
		for n := range cfg.Secrets {
			names = append(names, n)
		}
		sort.Strings(names)
	}
	res := secret.NewResolver(cfg.Secrets)
	res.OTPKey = o.otpKey
	res.StoreFile = o.storeFile
	res.Keepass = o.keepass
	failed := 0
	for _, n := range names {
		s, ok := cfg.Secrets[n]
		if !ok {
			fmt.Fprintf(stdout, "❌ %s  not defined\n", n)
			failed++
			continue
		}
		v, err := res.Resolve(ctx, n)
		if err != nil {
			fmt.Fprintf(stdout, "❌ %s  %v\n", n, err)
			failed++
			continue
		}
		fmt.Fprintf(stdout, "✅ %s  %s, length %d\n", n, s.Source(), len(v))
		secret.Wipe(v)
	}
	if failed > 0 {
		return exitFailed
	}
	return exitOK
}

// loadLinted loads and lints the config, returning one combined error on problems.
func loadLinted(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if errs := config.Lint(cfg); len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Error()
		}
		return nil, fmt.Errorf("%d config problem(s): %s", len(errs), strings.Join(msgs, "; "))
	}
	return cfg, nil
}

// left renders the time until an expiry for people: "45s left", "12m left", "1h30m left".
func left(d time.Duration) string {
	if d < 0 {
		return "expired " + span(-d) + " ago"
	}
	return span(d) + " left"
}

// span renders a duration in seconds below a minute, else in hours and minutes.
func span(d time.Duration) string {
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	d = d.Round(time.Minute)
	if h, m := int(d/time.Hour), int(d%time.Hour/time.Minute); h > 0 {
		return fmt.Sprintf("%dh%02dm", h, m)
	} else {
		return fmt.Sprintf("%dm", m)
	}
}

// loadConfig loads and lints the config, reporting every problem on stderr.
func (a *app) loadConfig() (*config.Config, error) {
	cfg, err := config.Load(a.o.config)
	if err != nil {
		fmt.Fprintln(a.stderr, "❌", err)
		return nil, exit(exitUsage)
	}
	if errs := config.Lint(cfg); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(a.stderr, "❌", e)
		}
		fmt.Fprintf(a.stderr, "📊 %d config problem(s) in %s\n", len(errs), a.o.config)
		return nil, exit(exitUsage)
	}
	return cfg, nil
}

func newLintCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "lint",
		Short: "validate the config",
		Long:  "Validate the config: references, regexps, templates, when expressions (compiled and type-checked), the shell syntax of string commands (parsed as bash), parameter constraints, and needs and ensure cycles.",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			fmt.Fprintf(a.stdout, "✅ config is valid: %d flow(s), %d secret(s), %d inventory group(s) (%s)\n",
				len(cfg.Flows), len(cfg.Secrets), len(cfg.Inventory), a.o.config)
			return nil
		},
	}
}

func newListCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "list flows, parameters and inventory groups",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			return exit(cmdList(cfg, a.stdout))
		},
	}
}

func newSecretsCmd(a *app) *cobra.Command {
	c := &cobra.Command{Use: "secrets", Short: "verify secret sources"}
	group(a, c)
	c.AddCommand(&cobra.Command{
		Use:               "check [name ...]",
		Short:             "verify each secret source (prints the source and the length, never the value)",
		ValidArgsFunction: a.completeSecrets,
		RunE: func(_ *cobra.Command, names []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return exit(a.checkSecrets(ctx, cfg, names))
		},
	})
	return c
}

// checkSecrets unlocks what the named secrets (all of them, without names) need, and reads
// each of them.
func (a *app) checkSecrets(ctx context.Context, cfg *config.Config, names []string) int {
	all := names
	if len(all) == 0 {
		for n := range cfg.Secrets {
			all = append(all, n)
		}
	}
	// A passphrase or key that cannot be had is not fatal here: nothing is sent
	// anywhere, and the check below reports it for each secret that needs it.
	if usesKeepass(cfg, cfg.ExpandSecrets(all)) {
		if err := a.o.needKeepassKey(ctx, cfg, false, a.stderr); err != nil {
			fmt.Fprintln(a.stderr, "🟡", err)
		}
	}
	if err := a.o.needMasterKey(ctx, cfg, otpKeychains(cfg, cfg.ExpandSecrets(all)), false, a.stderr); err != nil && !errors.Is(err, secret.ErrOTPLocked) {
		fmt.Fprintln(a.stderr, "❌", err)
		return exitUsage
	}
	return secretsCheck(ctx, cfg, names, a.o, a.stdout)
}

// flowFlags declares the options run and check share.
func (a *app) flowFlags(c *cobra.Command) {
	o, fs := a.o, c.Flags()
	a.paramFlagVar(c)
	fs.StringVar(&o.targets, "targets", "", "batch: comma-separated targets, each an inventory group (expanded) or a single target")
	fs.StringVar(&o.targetParam, "target-param", "", "batch: parameter that receives the target; optional when the flow has one parameter")
	fs.IntVar(&o.parallel, "parallel", defaultParallel, "batch: concurrency")
	fs.BoolVar(&o.failFast, "fail-fast", false, "batch: start no new targets after a failure (running ones finish)")
	fs.BoolVar(&o.json, "json", false, "batch: print results as JSON on stdout (command output goes only into the results)")
	a.stateDirFlag(c)
	_ = c.RegisterFlagCompletionFunc("targets", a.completeTargets)
	_ = c.RegisterFlagCompletionFunc("target-param", a.completeTargetParam)
	_ = c.RegisterFlagCompletionFunc("parallel", cobra.NoFileCompletions)
}

func (a *app) stateDirFlag(c *cobra.Command) {
	c.Flags().StringVar(&a.o.stateDir, "state-dir", flow.DefaultStateDir(), "directory for browser sessions, the OTP ledger and proxy locks")
	_ = c.MarkFlagDirname("state-dir")
}

func newCheckCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "check <flow> | --all",
		Short: "run only the flow's check, or the checks of all flows",
		Long: `Run only the flow's check: exit 0 when it is satisfied, 1 otherwise. When the check has
expires / expires_in, it also shows when the session expires.

--all runs the check of every flow that has one, side by side, and prints a table: which
logins are valid and until when. It never logs in. A flow with one parameter that lists its
allowed values is checked for each of them; one that needs a parameter only you can choose is
skipped. Exit 0 when every check that ran is satisfied, 1 otherwise.`,
		Example: `  autoflow check teleport
  autoflow check --all
  autoflow check kube-api --targets kube-all --json`,
		Args: func(c *cobra.Command, args []string) error {
			if a.o.all {
				return cobra.NoArgs(c, args)
			}
			return cobra.ExactArgs(1)(c, args)
		},
		ValidArgsFunction: a.completeFlows(flowsWithCheck),
		RunE: func(_ *cobra.Command, args []string) error {
			if a.o.all {
				return exit(a.checkAll())
			}
			return exit(a.runFlow(args[0], true))
		},
	}
	a.flowFlags(c)
	c.Flags().BoolVar(&a.o.all, "all", false, "run the checks of all flows (with --parallel and --json)")
	return c
}

// checkAll is check --all.
func (a *app) checkAll() int {
	o, stdout, stderr := a.o, a.stdout, a.stderr
	if len(o.params) > 0 || o.targets != "" || o.targetParam != "" || o.failFast {
		fmt.Fprintln(stderr, "❌ --all does not go with -p, --targets, --target-param or --fail-fast")
		return exitUsage
	}
	if o.parallel < 1 {
		fmt.Fprintln(stderr, "❌ --parallel must be >= 1")
		return exitUsage
	}
	cfg, err := a.loadConfig()
	if err != nil {
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := a.sessions(ctx, cfg, cfg.FlowNames())
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	if o.json {
		if res == nil {
			res = []flow.Session{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(stderr, "❌ write JSON:", err)
			return exitFailed
		}
	} else if len(res) == 0 {
		fmt.Fprintln(stdout, "⏩ no flow has a check")
	} else {
		rows := make([][]string, len(res))
		for i, s := range res {
			expires := "-"
			if s.HasExpires {
				expires = fmt.Sprintf("%s (%s)", s.Expires.Local().Format("01-02 15:04"), left(time.Until(s.Expires)))
			}
			rows[i] = []string{s.Title(), s.Result(), expires, strings.ReplaceAll(sessionNote(s), "|", `\|`)}
		}
		term.WriteTable(stdout, []string{"Flow", "Status", "Expires", "Note"}, rows)
	}
	for _, s := range res {
		if s.Status == flow.StatusUnsatisfied || s.Status == flow.StatusFailed {
			return exitFailed
		}
	}
	return exitOK
}

// sessions runs the checks of the named flows.
func (a *app) sessions(ctx context.Context, cfg *config.Config, names []string) ([]flow.Session, error) {
	r := &flow.Runner{Cfg: cfg, Secrets: newResolver(cfg, a.o), Exec: secret.ExecRunner, StateDir: a.o.stateDir, Stdout: a.stderr, Stderr: a.stderr}
	return r.Sessions(ctx, names, a.o.params, max(a.o.parallel, 1))
}

// sessionNote says what the check went by, or what is wrong with it.
func sessionNote(s flow.Session) string {
	switch {
	case s.Error != "":
		return s.Error
	case s.ExpiryErr != "":
		return "cannot read the expiry: " + s.ExpiryErr
	}
	return s.Reason
}

func newRunCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "run <flow>",
		Short: "run a flow (skipped when its check already passes)",
		Example: `  autoflow run teleport
  autoflow run deploy -p env=staging --dry-run
  autoflow run uptime --targets dev,db-1 --parallel 8 --json`,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeFlows(flowsToRun),
		RunE:              func(_ *cobra.Command, args []string) error { return exit(a.runFlow(args[0], false)) },
	}
	a.flowFlags(c)
	c.Flags().BoolVar(&a.o.dryRun, "dry-run", false, "show the plan: runs guards and checks, fetches no secret, runs no step")
	c.Flags().BoolVar(&a.o.force, "force", false, "ignore the top-level check")
	return c
}

// runFlow is run and, with checkOnly, check.
func (a *app) runFlow(name string, checkOnly bool) int {
	o, stdout, stderr := a.o, a.stdout, a.stderr
	cfg, err := a.loadConfig()
	if err != nil {
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !checkOnly && !o.dryRun {
		if err := o.unlockFor(ctx, cfg, name, stderr); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
	}
	r := &flow.Runner{
		Cfg:      cfg,
		Secrets:  newResolver(cfg, o),
		Exec:     secret.ExecRunner,
		StateDir: o.stateDir,
		Stdout:   stdout,
		Stderr:   stderr,
		DryRun:   o.dryRun,
		Force:    o.force,
		Stdin:    a.stdin,
	}
	if o.targets != "" {
		return cmdBatch(ctx, r, cfg, name, checkOnly, o, stdout, stderr)
	}
	if o.json || o.failFast || o.targetParam != "" {
		fmt.Fprintln(stderr, "❌ --json / --fail-fast / --target-param only work together with --targets")
		return exitUsage
	}
	if checkOnly {
		st, err := r.Inspect(ctx, name, o.params)
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return flow.ExitCode(err)
		}
		if !st.OK {
			fmt.Fprintf(stdout, "⏩ %s is not satisfied (%s)\n", name, st.Reason)
			return exitFailed
		}
		expiry := ""
		if st.HasExpires {
			expiry = fmt.Sprintf(", expires %s (%s)", st.Expires.Local().Format("01-02 15:04"), left(time.Until(st.Expires)))
		}
		fmt.Fprintf(stdout, "✅ %s is satisfied (%s)%s\n", name, st.Reason, expiry)
		if st.ExpiryErr != "" {
			fmt.Fprintln(stderr, "🟡 cannot read the expiry:", st.ExpiryErr)
		}
		return exitOK
	}
	if err := r.Run(ctx, name, o.params); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return flow.ExitCode(err)
	}
	return exitOK
}
