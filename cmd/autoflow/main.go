// autoflow is a config-driven terminal automation tool: auto-answering interactive commands, multi-step flows and batch runs.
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
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/secret"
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
  autoflow check <flow> [-p k=v ...]    run only the check: exit 0 when satisfied, 1 otherwise;
                                        shows when the session expires if the check has expires / expires_in
  autoflow run <flow> [-p k=v ...]      run a flow (skipped when its check already passes)
        --dry-run                       show the plan: runs guards and checks, fetches no secret, runs no step
        --force                         ignore the top-level check
  autoflow secrets check [name ...]     verify each secret source (prints lengths only, never values)
  autoflow proxy <flow> [-p k=v ...] [-v]
                                        run as an ssh ProxyCommand: answers the jump host's prompts,
                                        then passes the stream through (flow's last step has proxy: true)
  autoflow browser install [--with-deps] | status
                                        download / check the Chromium used by browser steps (web logins)
  autoflow otp add|list|code|rm|import|import-cotp|key
                                        manage OTP accounts in the OS secret store (replaces cotp)
  autoflow completion bash|zsh|fish     print a shell completion script (flows, parameters, targets, options)
  autoflow version

Batch (run and check):
  --targets <list>       comma-separated; each item is an inventory group (expanded) or a single target
  --target-param <name>  parameter that receives the target; optional when the flow has one parameter
  --parallel <N>         concurrency, default 4
  --fail-fast            start no new targets after a failure (running ones finish)
  --json                 print results as JSON on stdout (command output goes only into the results)

OTP master key (optional; see autoflow otp):
  AUTOFLOW_OTP_KEY=<key> or AUTOFLOW_OTP_KEY_FILE=<file>   needed by every otp command and every flow that
                                                           uses an OTP account, once the accounts are encrypted;
                                                           without them it comes from the secret the config names
                                                           as otp_key, if any, else it is asked for on the terminal
                                                           (1 minute)

Common options:
  -c <path>           config file or directory (default $AUTOFLOW_CONFIG, else ~/.config/autoflow)
  --state-dir <dir>   browser sessions, OTP ledger and proxy locks (default $XDG_STATE_HOME/autoflow,
                      else ~/.local/state/autoflow)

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
	stateDir    string
	otpKey      *secret.MasterKey // from AUTOFLOW_OTP_KEY / AUTOFLOW_OTP_KEY_FILE
	otpKeySrc   string            // the variable otpKey came from
	otpKeyNew   *secret.MasterKey // from AUTOFLOW_OTP_KEY_NEW(_FILE), for otp key rotate
	otpCfg      *config.Config    // otp commands: the config, if it could be loaded (for otp_key)
	otpCfgNote  string            // otp commands: why it could not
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
	fs.BoolVar(&o.force, "force", false, "ignore the top-level check; with otp add / import, replace an existing account")
	fs.StringVar(&o.targets, "targets", "", "batch targets: comma-separated groups or values")
	fs.StringVar(&o.targetParam, "target-param", "", "parameter that receives each target")
	fs.IntVar(&o.parallel, "parallel", defaultParallel, "batch concurrency")
	fs.BoolVar(&o.failFast, "fail-fast", false, "start no new targets after a failure")
	fs.BoolVar(&o.json, "json", false, "print JSON")
	fs.StringVar(&o.stateDir, "state-dir", flow.DefaultStateDir(), "directory for browser sessions, the OTP ledger and proxy locks")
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
	case "keep", "status", "service", "launchd":
		// Checked before the options are parsed, so an old service definition that still
		// runs `autoflow keep --state ...` gets this message and not an unknown-option error.
		fmt.Fprintf(stderr, "❌ autoflow %s was removed together with background session keepalive; sessions are renewed on demand by autoflow run and autoflow proxy\n", cmd)
		return exitUsage
	}
	o, err := parse(cmd, rest, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	// The OTP master key is taken out of the environment before anything else can run, so
	// that no command autoflow starts inherits it.
	if err := o.loadMasterKeys(); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	// These subcommands do not need the config, or load it themselves.
	switch cmd {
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
		if len(o.args) > 0 && o.args[0] == "check" {
			names := o.args[1:]
			if len(names) == 0 {
				for n := range cfg.Secrets {
					names = append(names, n)
				}
			}
			// A key that cannot be had is not fatal here: nothing is sent anywhere, and the
			// check below reports it for each secret that needs it.
			if err := o.needMasterKey(ctx, cfg, otpKeychains(cfg, cfg.ExpandSecrets(names)), false, stderr); err != nil && !errors.Is(err, secret.ErrOTPLocked) {
				fmt.Fprintln(stderr, "❌", err)
				return exitUsage
			}
		}
		return cmdSecrets(ctx, cfg, o, stdout, stderr)
	case "check", "run":
		if len(o.args) != 1 {
			fmt.Fprintf(stderr, "❌ usage: autoflow %s <flow> [-p k=v ...]\n", cmd)
			return exitUsage
		}
		if cmd == "run" && !o.dryRun {
			// Only a real run sends secrets: ask for the master key now if the flow's OTP
			// accounts are protected and it was not given.
			if err := o.needMasterKey(ctx, cfg, otpKeychains(cfg, cfg.FlowSecrets(o.args[0])), false, stderr); err != nil {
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
			st, err := r.Inspect(ctx, o.args[0], o.params)
			if err != nil {
				fmt.Fprintln(stderr, "❌", err)
				return flow.ExitCode(err)
			}
			if !st.OK {
				fmt.Fprintf(stdout, "⏩ %s is not satisfied (%s)\n", o.args[0], st.Reason)
				return exitFailed
			}
			expiry := ""
			if st.HasExpires {
				expiry = fmt.Sprintf(", expires %s (%s)", st.Expires.Local().Format("01-02 15:04"), left(time.Until(st.Expires)))
			}
			fmt.Fprintf(stdout, "✅ %s is satisfied (%s)%s\n", o.args[0], st.Reason, expiry)
			if st.ExpiryErr != "" {
				fmt.Fprintln(stderr, "🟡 cannot read the expiry:", st.ExpiryErr)
			}
			return exitOK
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

func cmdSecrets(ctx context.Context, cfg *config.Config, o *opts, stdout, stderr io.Writer) int {
	args := o.args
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
	res.OTPKey = o.otpKey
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
