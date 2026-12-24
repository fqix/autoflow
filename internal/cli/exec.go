package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/lockfile"
	"github.com/fqix/autoflow/internal/secret"
)

// execProcess replaces autoflow with the command. A variable, so that tests can look at what
// would run.
var execProcess = syscall.Exec

func newExecCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "exec <flow> [-p key=value] -- <command> [args...]",
		Short: "run a command with a flow's login in place, logging in first when needed",
		Long: `Run a command that needs a login: when the flow's check passes, the command starts right away,
otherwise the flow runs first. The flow's output and the progress go to stderr, so the
command's stdout can be piped.

The command takes autoflow's place: it has the terminal and gets the signals, and its exit
code is the one you see. When the login fails the command does not start, and the exit code is
the flow's.`,
		Example: `  autoflow exec teleport -- kubectl get pods
  autoflow exec jms -p host=jms-dev -- ssh jms-dev uptime`,
		Args: func(c *cobra.Command, args []string) error {
			if c.ArgsLenAtDash() != 1 || len(args) < 2 {
				return errors.New("exec takes a flow, then -- and the command")
			}
			return nil
		},
		ValidArgsFunction: func(c *cobra.Command, args []string, cur string) ([]cobra.Completion, cobra.ShellCompDirective) {
			if len(args) > 0 && c.ArgsLenAtDash() >= 0 {
				return nil, cobra.ShellCompDirectiveDefault
			}
			return a.completeFlows(flowsWithCheck)(c, args, cur)
		},
		RunE: func(_ *cobra.Command, args []string) error { return exit(a.execFlow(args[0], args[1:])) },
	}
	a.paramFlagVar(c)
	a.stateDirFlag(c)
	return c
}

// execFlow is exec. It returns only when the command did not start.
func (a *app) execFlow(name string, argv []string) int {
	stderr := a.stderr
	fail := func(code int, err error) int {
		fmt.Fprintln(stderr, "❌", err)
		return code
	}
	cfg, err := a.loadConfig()
	if err != nil {
		return exitUsage
	}
	f, ok := cfg.Flows[name]
	switch {
	case !ok:
		return fail(exitUsage, fmt.Errorf("flow %q does not exist (see autoflow list)", name))
	case f.Check == nil:
		return fail(exitUsage, fmt.Errorf("flow %s has no check, so every exec would log in again; give it one", name))
	case f.HasProxy() || cfg.UsesHandoff(name):
		return fail(exitUsage, fmt.Errorf("flow %s has a proxy or handoff step, which takes the terminal the command needs", name))
	}
	path, err := exec.LookPath(argv[0]) // before a login is spent on it
	if err != nil {
		return fail(exitUsage, err)
	}
	if code := a.ensureLogin(cfg, name); code != exitOK {
		return code
	}
	return fail(exitFailed, fmt.Errorf("start %s: %w", path, execProcess(path, argv, os.Environ())))
}

// ensureLogin runs the flow unless its check passes. The check comes first: unlocking the
// KeePass database takes a moment, which a command with a valid login should not pay for.
func (a *app) ensureLogin(cfg *config.Config, name string) int {
	o, stderr := a.o, a.stderr
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r := &flow.Runner{
		Cfg:      cfg,
		Secrets:  newResolver(cfg, o),
		Exec:     secret.ExecRunner,
		StateDir: o.stateDir,
		Stdout:   stderr,
		Stderr:   stderr,
	}
	st, err := r.Inspect(ctx, name, o.params)
	if err == nil && !st.OK {
		err = ctx.Err() // an interrupted check only looks like one that does not pass
	}
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return flow.ExitCode(err)
	}
	if st.OK {
		return exitOK
	}
	if err := o.unlockFor(ctx, cfg, name, stderr); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	r.Secrets = newResolver(cfg, o)
	// Commands started side by side log in once: the others wait, and find the check passing.
	release, err := lockfile.Acquire(ctx, filepath.Join(o.stateDir, "exec-"+name+".lock"), 200*time.Millisecond, func() {
		fmt.Fprintf(stderr, "⏳ waiting for another autoflow exec %s to finish logging in\n", name)
	})
	if err != nil {
		fmt.Fprintln(stderr, "❌ wait for the login lock:", err)
		return exitFailed
	}
	defer release()
	if err := r.Run(ctx, name, o.params); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return flow.ExitCode(err)
	}
	return exitOK
}

// unlockFor gets the KeePass passphrase and the master key now, if the flow's secrets need
// them and they were not given: only a real run sends secrets, and it must not stop halfway
// to ask.
func (o *opts) unlockFor(ctx context.Context, cfg *config.Config, name string, stderr io.Writer) error {
	names := cfg.FlowSecrets(name)
	if usesKeepass(cfg, names) {
		if err := o.needKeepassKey(ctx, cfg, false, stderr); err != nil {
			return err
		}
	}
	return o.needMasterKey(ctx, cfg, otpKeychains(cfg, names), false, stderr)
}
