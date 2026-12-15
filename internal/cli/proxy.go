package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/lockfile"
	"github.com/fqix/autoflow/internal/secret"
)

const (
	// Each waiting connection may need a fresh OTP window (~30s) when the server rejects
	// reused codes; ControlMaster on the jump host avoids the queue altogether.
	proxyLockWait = 10 * time.Minute
	proxyLogMax   = 64 << 10
)

func newProxyCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "proxy <flow>",
		Short: "run as an ssh ProxyCommand",
		Long: `Run a flow whose last step is a proxy step, as an ssh ProxyCommand: the flow answers the
jump host's prompts, then the stream is passed through. stdin and stdout are the ssh stream;
logs go to stderr, and without -v only when the run fails.`,
		Example: `  Host *.corp
    ProxyCommand autoflow proxy bastion -p target=%h:%p`,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeFlows(flowsToProxy),
		RunE: func(_ *cobra.Command, args []string) error {
			return exit(cmdProxy(a.o, args[0], a.stdin, a.stdout, a.stderr))
		},
	}
	o, fs := a.o, c.Flags()
	a.paramFlagVar(c)
	fs.BoolVarP(&o.verbose, "verbose", "v", false, "print progress on stderr as it happens")
	fs.BoolVar(&o.dryRun, "dry-run", false, "show the plan only")
	a.stateDirFlag(c)
	return c
}

// cmdProxy runs a flow whose last step is a proxy step, as an ssh ProxyCommand:
//
//	Host *.corp
//	  ProxyCommand autoflow proxy bastion -p target=%h:%p
//
// stdin / stdout are the ssh stream and go only to the proxy step; everything else (logs,
// output of earlier steps, the program's stderr) goes to stderr. Without -v the logs are
// held back and printed only if the run fails, so ssh / scp / rsync stay quiet.
func cmdProxy(o *opts, name string, stdin *os.File, stdout, stderr io.Writer) int {
	cfg, err := loadLinted(o.config)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	f, ok := cfg.Flows[name]
	if !ok {
		fmt.Fprintf(stderr, "❌ flow %q does not exist (see autoflow list)\n", name)
		return exitUsage
	}
	if !f.HasProxy() {
		fmt.Fprintf(stderr, "❌ flow %s has no proxy step (its last step needs interact: {proxy: true})\n", name)
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	// ssh may close its end of the stream first; get EPIPE instead of dying from SIGPIPE,
	// so the program is still stopped and cleaned up.
	signal.Ignore(syscall.SIGPIPE)
	if !o.dryRun {
		// Like ssh's own prompts, the KeePass passphrase and the master key are asked for on
		// the terminal, not on stdin (the stream). Done before the login lock is taken, so
		// nobody waits behind a prompt.
		if usesKeepass(cfg, cfg.FlowSecrets(name)) {
			if err := o.needKeepassKey(ctx, cfg, false, stderr); err != nil {
				fmt.Fprintf(stderr, "❌ autoflow proxy %s: %v\n", name, err)
				return exitUsage
			}
		}
		if err := o.needMasterKey(ctx, cfg, otpKeychains(cfg, cfg.FlowSecrets(name)), false, stderr); err != nil {
			fmt.Fprintf(stderr, "❌ autoflow proxy %s: %v\n", name, err)
			return exitUsage
		}
	}

	logw := stderr
	var held *tailBuffer
	if !o.verbose && !o.dryRun {
		held = &tailBuffer{max: proxyLogMax}
		logw = held
	}
	fail := func(code int, err error) int {
		if held != nil {
			_, _ = stderr.Write(held.Bytes())
		}
		fmt.Fprintf(stderr, "❌ autoflow proxy %s: %v\n", name, err)
		return code
	}

	stateDir := o.stateDir
	unlock := func() {}
	if !o.dryRun {
		// Parallel connections (VS Code, rsync, ansible) log in one at a time, so they never
		// race for the same OTP; the lock is released as soon as the stream is up.
		lockCtx, cancel := context.WithTimeout(ctx, proxyLockWait)
		release, err := lockfile.Acquire(lockCtx, filepath.Join(stateDir, "proxy-"+name+".lock"), 200*time.Millisecond, func() {
			fmt.Fprintf(logw, "⏳ waiting for another autoflow proxy %s to finish logging in (ControlMaster on the jump host avoids this)\n", name)
		})
		cancel()
		if err != nil {
			return fail(exitFailed, fmt.Errorf("wait for the login lock: %w", err))
		}
		var once sync.Once
		unlock = func() { once.Do(release) }
		defer unlock()
	}

	r := &flow.Runner{
		Cfg:            cfg,
		Secrets:        newResolver(cfg, o),
		Exec:           secret.ExecRunner,
		StateDir:       stateDir,
		Stdout:         logw,
		Stderr:         logw,
		DryRun:         o.dryRun,
		ProxyIn:        stdin,
		ProxyOut:       stdout,
		OnProxyConnect: unlock,
	}
	if err := r.Run(ctx, name, o.params); err != nil {
		return fail(flow.ExitCode(err), err)
	}
	return exitOK
}

// newResolver resolves the config's secrets with cross-process OTP replay protection (the
// ledger lives in the state directory) and with the OTP master key, if one was given.
func newResolver(cfg *config.Config, o *opts) *secret.Resolver {
	r := secret.NewResolver(cfg.Secrets)
	r.Ledger = &secret.OTPLedger{Path: filepath.Join(o.stateDir, "otp-ledger.json")}
	r.OTPKey = o.otpKey
	r.StoreFile = o.storeFile
	r.Keepass = o.keepass
	return r
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) Bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.b...)
}
