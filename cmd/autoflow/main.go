// autoflow is a config-driven terminal automation tool: auto-answering interactive commands, multi-step flows, batch runs and session keepalive.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/keep"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

// version is injected at build time with -ldflags "-X main.version=...".
var version = "dev"

// buildVersion returns the injected version, or else the module version Go records for
// `go install github.com/fqix/autoflow/cmd/autoflow@<version>` (release builds use -ldflags).
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// Exit codes, shared with the flow package.
const (
	exitOK       = flow.ExitOK
	exitFailed   = flow.ExitFailed
	exitUsage    = flow.ExitUsage
	exitRepeated = flow.ExitRepeated
	exitFail     = flow.ExitFail
	exitTimeout  = flow.ExitTimeout
)

const defaultParallel = 4

const usage = `autoflow - config-driven terminal automation

Usage:
  autoflow list                         list flows, parameters and inventory groups
  autoflow lint                         validate the config
  autoflow check <flow> [-p k=v ...]    run only the check: exit 0 when satisfied, 1 otherwise
  autoflow run <flow> [-p k=v ...]      run a flow (skipped when its check already passes)
        --dry-run                       show the plan: runs guards and checks, fetches no secret, runs no step
        --force                         ignore the top-level check
  autoflow secrets check [name ...]     verify each secret source (prints lengths only, never values)
  autoflow proxy <flow> [-p k=v ...] [-v]
                                        run as an ssh ProxyCommand: answers the jump host's prompts,
                                        then passes the stream through (flow's last step has proxy: true)
  autoflow browser install [--with-deps] | status
                                        download / check the Chromium used by browser steps (web logins)
  autoflow otp add|list|code|rm|import|import-cotp
                                        manage OTP accounts in the OS secret store (replaces cotp)
  autoflow completion bash|zsh|fish     print a shell completion script (flows, parameters, targets, options)
  autoflow version

Session keepalive (only entries listed under keep in the config):
  autoflow keep [--once] [--reset]      daemon: run checks on schedule, renew sessions that expired or are about to
        --once                          run one pass and exit
        --reset                         clear disabled states and failure counts (after fixing a credential problem)
        --test-notify                   run the config's notify command with a test event and exit
  autoflow status [--json]              keep status: running or not, expiry and next check of each entry
  autoflow service print|install|uninstall [--force]
                                        write / remove the background service: launchd LaunchAgent on macOS,
                                        systemd user unit on Linux (never calls launchctl / systemctl)
        --state <path>                  state file (default ~/.local/state/autoflow/keep.json)

Batch (run and check):
  --targets <list>       comma-separated; each item is an inventory group (expanded) or a single target
  --target-param <name>  parameter that receives the target; optional when the flow has one parameter
  --parallel <N>         concurrency, default 4
  --fail-fast            start no new targets after a failure (running ones finish)
  --json                 print results as JSON on stdout (command output goes only into the results)

Common options:
  -c <path>    config file or directory (default $AUTOFLOW_CONFIG, else ~/.config/autoflow)

Exit codes: 0 success / 1 failure / 2 usage or config error / 3 prompt repeated too often /
            4 fail pattern matched / 124 timeout
Batch:      0 all succeeded or satisfied / 1 some target failed or unsatisfied / 2 usage error (nothing ran)
`

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

type paramFlag map[string]string

func (p paramFlag) String() string { return "" }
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
	once        bool
	reset       bool
	testNotify  bool
	state       string
	keychain    string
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
	args        []string
}

// parse parses options, allowing them to appear after positional arguments.
func parse(name string, args []string, stderr io.Writer) (*opts, error) {
	o := &opts{params: paramFlag{}}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&o.config, "c", config.DefaultPath(), "config file or directory")
	fs.Var(o.params, "p", "flow parameter key=value (repeatable)")
	fs.BoolVar(&o.dryRun, "dry-run", false, "show the plan only")
	fs.BoolVar(&o.force, "force", false, "ignore the top-level check; with service install / otp add, replace an existing entry")
	fs.StringVar(&o.targets, "targets", "", "batch targets: comma-separated groups or values")
	fs.StringVar(&o.targetParam, "target-param", "", "parameter that receives each target")
	fs.IntVar(&o.parallel, "parallel", defaultParallel, "batch concurrency")
	fs.BoolVar(&o.failFast, "fail-fast", false, "start no new targets after a failure")
	fs.BoolVar(&o.json, "json", false, "print JSON")
	fs.BoolVar(&o.once, "once", false, "keep: run one pass and exit")
	fs.BoolVar(&o.reset, "reset", false, "keep: clear disabled states")
	fs.BoolVar(&o.testNotify, "test-notify", false, "keep: run the notify command with a test event and exit")
	fs.StringVar(&o.state, "state", keep.DefaultStatePath(), "keep state file")
	fs.StringVar(&o.keychain, "keychain", "", "otp: macOS keychain file (default: login keychain)")
	fs.BoolVar(&o.yes, "yes", false, "otp rm: confirm the deletion")
	fs.BoolVar(&o.codes, "codes", false, "otp list: also show each account's current code")
	fs.StringVar(&o.qr, "qr", "", "otp add / import: read QR codes from an image path, clipboard or screen")
	fs.StringVar(&o.issuer, "issuer", "", "otp add: issuer for a bare seed; import / import-cotp: filter by issuer (glob)")
	fs.StringVar(&o.account, "account", "", "otp add: account name for a bare seed")
	fs.StringVar(&o.algorithm, "algorithm", "", "otp add: algorithm for a bare seed (SHA1/SHA256/SHA512)")
	fs.IntVar(&o.digits, "digits", 0, "otp add: digits for a bare seed")
	fs.IntVar(&o.period, "period", 0, "otp add: period in seconds for a bare seed")
	fs.StringVar(&o.cotpMaster, "cotp-master", secret.DefaultCotpMasterService, "otp import-cotp: secret store service holding the cotp master password")
	fs.BoolVar(&o.verbose, "v", false, "proxy: print progress on stderr as it happens")
	fs.BoolVar(&o.withDeps, "with-deps", false, "browser install: also install Chromium's system libraries (Linux, needs root)")
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		o.args = append(o.args, rest[0])
		args = rest[1:]
	}
	return o, nil
}

func realMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	case "version", "--version":
		fmt.Fprintln(stdout, "autoflow", buildVersion())
		return exitOK
	case "completion":
		return cmdCompletion(rest, stdout, stderr)
	case "__complete": // called by the completion scripts
		return cmdComplete(rest, stdout)
	}
	o, err := parse(cmd, rest, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	// These subcommands do not need the config, or load it themselves.
	switch cmd {
	case "status":
		return cmdStatus(o, stdout, stderr)
	case "service":
		return cmdService(o, runtime.GOOS, stdout, stderr)
	case "launchd": // macOS name kept as an alias
		return cmdService(o, runtime.GOOS, stdout, stderr)
	case "keep":
		return cmdKeep(o, stdout, stderr)
	case "otp":
		return cmdOTP(o, stdout, stderr)
	case "proxy":
		return cmdProxy(o, os.Stdin, stdout, stderr)
	case "browser":
		return cmdBrowser(o, stdout, stderr)
	}
	cfg, err := config.Load(o.config)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	if errs := config.Lint(cfg); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(stderr, "❌", e)
		}
		fmt.Fprintf(stderr, "📊 %d config problem(s) in %s\n", len(errs), o.config)
		return exitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "lint":
		fmt.Fprintf(stdout, "✅ config is valid: %d flow(s), %d secret(s), %d inventory group(s) (%s)\n",
			len(cfg.Flows), len(cfg.Secrets), len(cfg.Inventory), o.config)
		return exitOK
	case "list":
		return cmdList(cfg, stdout)
	case "secrets":
		return cmdSecrets(ctx, cfg, o.args, stdout, stderr)
	case "check", "run":
		if len(o.args) != 1 {
			fmt.Fprintf(stderr, "❌ usage: autoflow %s <flow> [-p k=v ...]\n", cmd)
			return exitUsage
		}
		r := &flow.Runner{
			Cfg:      cfg,
			Secrets:  withLedger(secret.NewResolver(cfg.Secrets), o.state),
			Exec:     secret.ExecRunner,
			StateDir: filepath.Dir(o.state),
			Stdout:   stdout,
			Stderr:   stderr,
			DryRun:   o.dryRun,
			Force:    o.force,
			Stdin:    os.Stdin,
		}
		if o.targets != "" {
			return cmdBatch(ctx, r, cfg, cmd == "check", o, stdout, stderr)
		}
		if o.json || o.failFast || o.targetParam != "" {
			fmt.Fprintln(stderr, "❌ --json / --fail-fast / --target-param only work together with --targets")
			return exitUsage
		}
		if cmd == "check" {
			ok, why, err := r.Check(ctx, o.args[0], o.params)
			if err != nil {
				fmt.Fprintln(stderr, "❌", err)
				return flow.ExitCode(err)
			}
			if ok {
				fmt.Fprintf(stdout, "✅ %s is satisfied (%s)\n", o.args[0], why)
				return exitOK
			}
			fmt.Fprintf(stdout, "⏩ %s is not satisfied (%s)\n", o.args[0], why)
			return exitFailed
		}
		if err := r.Run(ctx, o.args[0], o.params); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return flow.ExitCode(err)
		}
		return exitOK
	default:
		fmt.Fprintf(stderr, "❌ unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}
}

func cmdBatch(ctx context.Context, r *flow.Runner, cfg *config.Config, checkOnly bool, o *opts, stdout, stderr io.Writer) int {
	name := o.args[0]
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

func cmdSecrets(ctx context.Context, cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "❌ usage: autoflow secrets check [name ...]")
		return exitUsage
	}
	names := args[1:]
	if len(names) == 0 {
		for n := range cfg.Secrets {
			names = append(names, n)
		}
		sort.Strings(names)
	}
	res := secret.NewResolver(cfg.Secrets)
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

func cmdKeep(o *opts, stdout, stderr io.Writer) int {
	if len(o.args) > 0 {
		fmt.Fprintln(stderr, "❌ usage: autoflow keep [--once] [--reset] [--test-notify]")
		return exitUsage
	}
	if o.testNotify {
		return cmdTestNotify(o, stdout, stderr)
	}
	unlock, err := keep.Lock(o.state)
	if err != nil {
		if keep.Running(o.state) {
			if o.reset {
				// A running keep holds the lock: leave a marker so it resets itself on its next pass.
				if err := keep.RequestReset(o.state); err != nil {
					fmt.Fprintln(stderr, "❌", err)
					return exitFailed
				}
				fmt.Fprintln(stdout, "✅ asked the running autoflow keep to clear disabled states and failure counts on its next pass (within a minute)")
				return exitOK
			}
			if !o.once {
				// Another instance is already running (e.g. under launchd): exit cleanly so KeepAlive does not keep relaunching us.
				fmt.Fprintln(stderr, "⏩", err, "- exiting")
				return exitOK
			}
		}
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	defer unlock()
	res := withLedger(secret.NewResolver(nil), o.state) // shared across passes: OTP replay protection must survive config reloads
	k := &keep.Keeper{
		ConfigPath: o.config,
		StatePath:  o.state,
		Load:       func() (*config.Config, error) { return loadLinted(o.config) },
		NewRunner: func(cfg *config.Config, w io.Writer) *flow.Runner {
			res.Secrets = cfg.Secrets
			return &flow.Runner{Cfg: cfg, Secrets: res, Exec: secret.ExecRunner, Stdout: w, Stderr: w, StateDir: filepath.Dir(o.state)}
		},
		Log: stderr,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		err := k.Init(o.reset)
		if err == nil {
			break
		}
		if o.once {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
		// In daemon mode a bad config is not fatal (launchd would relaunch us in a loop): retry every minute and recover once it is fixed.
		fmt.Fprintf(stderr, "%s 🟡 %v; retrying in a minute\n", time.Now().Format("2006-01-02 15:04:05"), err)
		select {
		case <-ctx.Done():
			return exitOK
		case <-time.After(time.Minute):
		}
	}
	if o.once {
		k.Pass(ctx, true) // --once: ignore the schedule and check every entry now
		unlock()          // release the lock first, or status below would report this process as a running daemon
		return cmdStatus(o, stdout, stderr)
	}
	if err := k.Loop(ctx); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	return exitOK
}

// cmdTestNotify runs the notify command once with a test event, so it can be tried without
// breaking a session. It needs neither the keep lock nor any keep entry.
func cmdTestNotify(o *opts, stdout, stderr io.Writer) int {
	cfg, err := loadLinted(o.config)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	if cfg.Notify == nil {
		fmt.Fprintf(stderr, "❌ the config has no notify command (%s)\n", o.config)
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := keep.Send(ctx, cfg, keep.TestNotice(), stderr); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	fmt.Fprintln(stdout, "✅ notify command ran with AUTOFLOW_EVENT=test; check that the notification arrived")
	return exitOK
}

func cmdStatus(o *opts, stdout, stderr io.Writer) int {
	st, err := keep.ReadState(o.state)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "⏩ no keep state (%s does not exist): autoflow keep has not run yet\n", o.state)
		return exitFailed
	}
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	running := keep.Running(o.state)
	if o.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(struct {
			Running bool `json:"running"`
			*keep.File
		}{running, st})
		return exitOK
	}
	now := time.Now()
	if running {
		fmt.Fprintf(stdout, "✅ autoflow keep is running (pid %d), state updated %s ago\n", st.PID, ago(now.Sub(st.Updated)))
	} else {
		fmt.Fprintf(stdout, "💤 autoflow keep is not running; last state from %s ago\n", ago(now.Sub(st.Updated)))
	}
	icons := map[string]string{keep.StatusOK: "✅", keep.StatusRenewed: "✅", keep.StatusWaiting: "⏳",
		keep.StatusFailed: "🔁", keep.StatusDisabled: "🛑", keep.StatusUnknown: "❓"}
	rows := make([][]string, 0, len(st.Entries))
	for _, e := range st.Entries {
		exp, left := "-", "-"
		if !e.Expires.IsZero() {
			exp = e.Expires.Local().Format("01-02 15:04")
			left = ago(e.Expires.Sub(now))
		}
		renew, next := "-", "-"
		if !e.LastRenew.IsZero() {
			renew = e.LastRenew.Local().Format("01-02 15:04")
		}
		if !e.NextCheck.IsZero() {
			next = e.NextCheck.Local().Format("15:04:05")
		}
		note := e.Reason
		if e.LastError != "" && e.Status != keep.StatusDisabled && e.LastError != e.Reason {
			note += "; last error: " + e.LastError
		}
		rows = append(rows, []string{e.ID, icons[e.Status] + " " + e.Status, exp, left, renew, next, strings.ReplaceAll(note, "|", `\|`)})
	}
	fmt.Fprintln(stdout)
	term.WriteTable(stdout, []string{"Entry", "Status", "Expires", "Left", "Last renewal", "Next check", "Note"}, rows)
	for _, e := range st.Entries {
		if e.Status == keep.StatusDisabled {
			fmt.Fprintln(stdout, "\n🛑 Some entries are disabled: fix the cause, then run autoflow keep --reset (a running keep resets on its next pass)")
			break
		}
	}
	return exitOK
}

func ago(d time.Duration) string {
	if d < 0 {
		return "expired " + (-d).Round(time.Minute).String()
	}
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	return d.Round(time.Minute).String()
}

// cmdService manages the background service for keep: a launchd LaunchAgent on macOS,
// a systemd user unit on Linux. It only writes or removes files and prints the commands
// that load them; it never calls launchctl or systemctl itself.
func cmdService(o *opts, goos string, stdout, stderr io.Writer) int {
	if len(o.args) != 1 {
		fmt.Fprintln(stderr, "❌ usage: autoflow service print|install|uninstall [--force]")
		return exitUsage
	}
	if goos != "darwin" && goos != "linux" {
		fmt.Fprintf(stderr, "❌ background service is supported on macOS (launchd) and Linux (systemd), not %s\n", goos)
		return exitUsage
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	path := keep.DefaultPlistPath(home)
	if goos == "linux" {
		path = keep.DefaultUnitPath(home)
	}
	uid := os.Getuid()
	switch o.args[0] {
	case "print", "install":
		exe, err := os.Executable()
		if err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err != nil {
			fmt.Fprintln(stderr, "❌ cannot determine the autoflow executable path:", err)
			return exitFailed
		}
		cfgPath, _ := filepath.Abs(o.config)
		statePath, _ := filepath.Abs(o.state)
		if _, err := loadLinted(cfgPath); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
		spec := keep.LaunchdSpec{Executable: exe, Config: cfgPath, State: statePath,
			LogFile: keep.DefaultLogPath(home), PathEnv: os.Getenv("PATH"), Home: home}
		var content string
		if goos == "linux" {
			content, err = keep.Unit(spec)
		} else {
			content, err = keep.Plist(spec)
		}
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		if o.args[0] == "print" {
			fmt.Fprint(stdout, content)
			return exitOK
		}
		if goos == "darwin" {
			if err := os.MkdirAll(filepath.Dir(keep.DefaultLogPath(home)), 0o755); err != nil {
				fmt.Fprintln(stderr, "❌", err)
				return exitFailed
			}
		}
		changed, err := keep.InstallFile(path, content, o.force)
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		if changed {
			fmt.Fprintf(stdout, "✅ wrote %s\n", path)
		} else {
			fmt.Fprintf(stdout, "⏩ %s is already up to date\n", path)
		}
		if goos == "linux" {
			fmt.Fprintf(stdout, "👉 enable and start it: systemctl --user daemon-reload && systemctl --user enable --now %s\n", keep.UnitName)
			fmt.Fprintln(stdout, "   to keep it running after logout: loginctl enable-linger $USER")
			fmt.Fprintf(stdout, "📄 logs: journalctl --user -u %s\n", keep.UnitName)
		} else {
			fmt.Fprintf(stdout, "👉 load it (starts at login): launchctl bootstrap gui/%d %s\n", uid, path)
			fmt.Fprintf(stdout, "   if it was loaded before, unload first: launchctl bootout gui/%d/%s\n", uid, keep.Label)
			fmt.Fprintf(stdout, "📄 logs: %s\n", keep.DefaultLogPath(home))
		}
		return exitOK
	case "uninstall":
		if goos == "linux" {
			fmt.Fprintf(stdout, "👉 stop and disable it first: systemctl --user disable --now %s\n", keep.UnitName)
		} else {
			fmt.Fprintf(stdout, "👉 stop and unload it first: launchctl bootout gui/%d/%s\n", uid, keep.Label)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		fmt.Fprintf(stdout, "✅ removed %s (if it existed)\n", path)
		return exitOK
	default:
		fmt.Fprintf(stderr, "❌ unknown action %q: use print, install or uninstall\n", o.args[0])
		return exitUsage
	}
}
