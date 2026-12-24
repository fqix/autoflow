package cli

import (
	"context"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/browser"
	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/secret"
)

func newDoctorCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "doctor [flow]",
		Short: "check what flows need: programs, secrets, the clock, the browser, valid logins",
		Long: `Check what a flow, or every flow, needs to log in: the config, the programs it starts (those
of commands written as a list), its secrets (each is read, and only its length is shown), this
machine's clock when one-time codes are used (macOS asks time.apple.com, Linux timedatectl),
the browser for browser steps, and whether the login is valid now.

It never logs in and sends no secret to a server. The exit code is 1 when something is wrong;
a login that is not valid any more is only shown.`,
		Example: `  autoflow doctor
  autoflow doctor teleport`,
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: a.completeFlows(flowsAll),
		RunE:              func(_ *cobra.Command, args []string) error { return exit(a.doctor(args)) },
	}
	a.paramFlagVar(c)
	a.stateDirFlag(c)
	return c
}

// doctor is `doctor`. flows holds the one flow to look at, or nothing for all of them.
func (a *app) doctor(flows []string) int {
	cfg, err := a.loadConfig()
	if err != nil {
		return exitUsage
	}
	var secrets []string
	if len(flows) == 0 {
		if len(a.o.params) > 0 {
			fmt.Fprintln(a.stderr, "❌ -p needs a flow")
			return exitUsage
		}
		flows, secrets = cfg.FlowNames(), slices.Sorted(maps.Keys(cfg.Secrets))
	} else {
		if _, ok := cfg.Flows[flows[0]]; !ok {
			fmt.Fprintf(a.stderr, "❌ flow %q does not exist (see autoflow list)\n", flows[0])
			return exitUsage
		}
		secrets = cfg.FlowSecrets(flows[0])
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	w := a.stdout
	fmt.Fprintf(w, "✅ config is valid (%s)\n", a.o.config)
	programs, browserUsed := flowNeeds(cfg, flows)
	ok := checkPrograms(w, programs)
	if len(secrets) > 0 {
		ok = a.checkSecrets(ctx, cfg, secrets) == exitOK && ok
	}
	codes := slices.ContainsFunc(secrets, func(n string) bool { return cfg.Secrets[n].ProducesCodes() })
	if codes {
		ok = checkClock(ctx, w, runtime.GOOS, secret.ExecRunner) && ok
	}
	if browserUsed {
		if err := browser.Ready(ctx); err != nil {
			fmt.Fprintln(w, "❌ browser:", err)
			ok = false
		} else {
			fmt.Fprintln(w, "✅ headless Chromium starts")
		}
	}
	sessions, err := a.sessions(ctx, cfg, flows)
	if err != nil {
		fmt.Fprintln(a.stderr, "❌", err)
		return exitFailed
	}
	for _, s := range sessions {
		switch s.Status {
		case flow.StatusSatisfied:
			fmt.Fprintf(w, "✅ %s is satisfied (%s)\n", s.Title(), sessionNote(s))
		case flow.StatusFailed:
			fmt.Fprintf(w, "❌ %s: %s\n", s.Title(), sessionNote(s))
			ok = false
		case flow.StatusSkipped:
			fmt.Fprintf(w, "⏩ %s: not checked, it %s\n", s.Title(), sessionNote(s))
		default:
			fmt.Fprintf(w, "⏩ %s is not satisfied (%s)\n", s.Title(), sessionNote(s))
		}
	}
	if !ok {
		return exitFailed
	}
	if codes {
		fmt.Fprintln(w, "💡 nothing is wrong here; if a server still refuses the login, the stored password or OTP seed is probably out of date")
	}
	return exitOK
}

// flowNeeds returns the programs that the named flows, and the flows they ensure, start, each
// with the flows that do, and whether a flow uses the browser. Only commands written as a list
// count: which programs a shell string needs cannot be told for sure.
func flowNeeds(cfg *config.Config, names []string) (programs map[string][]string, browserUsed bool) {
	programs = map[string][]string{}
	seen := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		f := cfg.Flows[name]
		if f == nil || seen[name] {
			return
		}
		seen[name] = true
		add := func(c config.Command) {
			if len(c.Argv) == 0 || strings.Contains(c.Argv[0], "{{") {
				return
			}
			// A relative path depends on the step's working directory.
			p := c.Argv[0]
			if strings.Contains(p, "/") && !filepath.IsAbs(p) || slices.Contains(programs[p], name) {
				return
			}
			programs[p] = append(programs[p], name)
		}
		if f.Check != nil {
			add(f.Check.Run)
			browserUsed = browserUsed || f.Check.Browser != nil
		}
		for _, s := range slices.Concat(f.Steps, f.OnFail) {
			switch {
			case s.Ensure != nil:
				visit(s.Ensure.Flow)
			case s.Browser != nil:
				browserUsed = true
			case s.Env["PATH"] != "": // looked up on a PATH of its own
			case s.Interact != nil:
				add(s.Interact.Run)
			default:
				add(s.Run)
			}
		}
	}
	for _, n := range names {
		visit(n)
	}
	return programs, browserUsed
}

func checkPrograms(w io.Writer, programs map[string][]string) bool {
	var found []string
	ok := true
	for _, p := range slices.Sorted(maps.Keys(programs)) {
		if _, err := exec.LookPath(p); err != nil {
			fmt.Fprintf(w, "❌ %s is not installed or not on PATH (used by %s)\n", p, strings.Join(programs[p], ", "))
			ok = false
			continue
		}
		found = append(found, p)
	}
	if len(found) > 0 {
		fmt.Fprintln(w, "✅ programs:", strings.Join(found, ", "))
	}
	return ok
}

// maxClockError is how far the clock may be off: a code is usually valid for 30 seconds, and
// servers accept little beyond that.
const maxClockError = 5 * time.Second

// sntpRe matches what macOS's sntp prints: "+0.002359 +/- 0.098915 time.apple.com 17.253.4.45".
var sntpRe = regexp.MustCompile(`(?m)^([+-]?\d+\.\d+) \+/- `)

// checkClock compares the clock with the network's time, with the tools of the OS. A clock
// that cannot be checked is not an error.
func checkClock(ctx context.Context, w io.Writer, goos string, run secret.Runner) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if goos != "darwin" {
		out, err := run(ctx, nil, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
		switch {
		case err != nil:
			fmt.Fprintln(w, "🟡 the clock could not be checked:", err)
		case strings.TrimSpace(string(out)) == "yes":
			fmt.Fprintln(w, "✅ the clock is synchronized")
		default:
			fmt.Fprintln(w, "🟡 the clock is not synchronized, and one-time codes need it to be right (timedatectl set-ntp true turns that on)")
		}
		return true
	}
	out, err := run(ctx, nil, "sntp", "-t", "3", "time.apple.com")
	if err != nil {
		fmt.Fprintln(w, "🟡 the clock could not be checked:", err)
		return true
	}
	m := sntpRe.FindSubmatch(out)
	if m == nil {
		fmt.Fprintln(w, "🟡 the clock could not be checked: sntp gave no offset")
		return true
	}
	off, _ := strconv.ParseFloat(string(m[1]), 64) // the regexp only lets a number through
	if off = math.Abs(off); off > maxClockError.Seconds() {
		fmt.Fprintf(w, "❌ the clock is %.0f seconds off, so one-time codes are refused: turn on automatic time in System Settings → General → Date & Time\n", off)
		return false
	}
	fmt.Fprintf(w, "✅ the clock is right (%.2f seconds off)\n", off)
	return true
}
