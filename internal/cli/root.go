// Package cli is the autoflow command line: a cobra command tree with one constructor per
// command (new...Cmd), all built on the app they share.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
)

// Exit codes, shared with the flow package.
const (
	exitOK       = flow.ExitOK
	exitFailed   = flow.ExitFailed
	exitUsage    = flow.ExitUsage
	exitRepeated = flow.ExitRepeated
	exitFail     = flow.ExitFail
	exitTimeout  = flow.ExitTimeout
)

// app is what the commands share: the streams they talk on and the options they read.
type app struct {
	version string
	// completing says that this run only completes a command line (cobra's __complete).
	completing bool
	stdin      *os.File
	stdout     io.Writer
	stderr     io.Writer
	o          *opts
}

// exitError is returned by a command that has already reported what went wrong; it only
// carries the exit code. Any other error comes from cobra (an unknown command or option, a
// wrong number of arguments) and is a usage error that Main reports.
type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit code %d", int(e)) }

// exit turns a handler's exit code into what RunE returns.
func exit(code int) error {
	if code == exitOK {
		return nil
	}
	return exitError(code)
}

// Main runs autoflow with args and returns its exit code. version is the build's version,
// "dev" when none was injected.
func Main(version string, args []string, stdin *os.File, stdout, stderr io.Writer) int {
	a := &app{version: version, stdin: stdin, stdout: stdout, stderr: stderr, o: &opts{params: paramFlag{}}}
	a.completing = len(args) > 0 && strings.HasPrefix(args[0], cobra.ShellCompRequestCmd)
	root := newRootCmd(a)
	root.SetArgs(args)
	c, err := root.ExecuteC()
	var code exitError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &code):
		return int(code)
	}
	fmt.Fprintf(stderr, "❌ %v (see %s --help)\n", err, c.CommandPath())
	return exitUsage
}

const rootLong = `autoflow runs commands in a pty and answers their prompts from YAML: MFA logins, multi-step
flows, the same flow across many targets, an ssh ProxyCommand, and web logins in a headless
browser. The config is $AUTOFLOW_CONFIG, else ~/.config/autoflow (a file, or a directory of
*.yaml files that are merged).

OTP master key (optional; see autoflow otp key): AUTOFLOW_OTP_KEY=<key> or
AUTOFLOW_OTP_KEY_FILE=<file> is needed by every otp command and every flow that uses an OTP
account, once the accounts are encrypted, and by everything that uses a stored password.
Without them it comes from the secret the config names as otp_key, if any, else it is asked
for on the terminal (1 minute).

Exit codes: 0 success / 1 failure / 2 usage or config error / 3 prompt repeated too often /
            4 fail pattern matched / 124 timeout
Batch:      0 all succeeded or satisfied / 1 some target failed or unsatisfied /
            2 usage error (nothing ran)`

func newRootCmd(a *app) *cobra.Command {
	root := &cobra.Command{
		Use:           "autoflow",
		Short:         "config-driven terminal automation",
		Long:          rootLong,
		Version:       buildVersion(a.version),
		SilenceUsage:  true,
		SilenceErrors: true,
		// The OTP master key is taken out of the environment before anything else can run,
		// so that no command autoflow starts inherits it.
		PersistentPreRunE: func(c *cobra.Command, _ []string) error {
			switch name := c.Name(); {
			case name == "version" || name == "help" || strings.HasPrefix(name, cobra.ShellCompRequestCmd):
				return nil
			case c.HasParent() && c.Parent().Name() == "completion":
				return nil
			}
			return a.o.loadMasterKeys()
		},
	}
	root.SetIn(a.stdin)
	root.SetOut(a.stdout)
	root.SetErr(a.stderr)
	root.SetVersionTemplate("autoflow {{.Version}}\n")
	root.PersistentFlags().StringVarP(&a.o.config, "config", "c", config.DefaultPath(), "config file or directory")
	group(a, root)
	root.AddCommand(
		newListCmd(a),
		newLintCmd(a),
		newCheckCmd(a),
		newRunCmd(a),
		newSecretsCmd(a),
		newProxyCmd(a),
		newBrowserCmd(a),
		newOTPCmd(a),
		newPassCmd(a),
		newGopassCmd(a),
		newVersionCmd(a),
	)
	for _, name := range []string{"keep", "status", "service", "launchd"} {
		root.AddCommand(newRemovedCmd(a, name))
	}
	// cobra's own `completion <shell>` command; like the other groups, it is a usage error
	// without a shell or with one it does not know.
	root.InitDefaultCompletionCmd()
	for _, c := range root.Commands() {
		if c.Name() == "completion" {
			c.Short = "print a shell completion script (flows, parameters, targets, options)"
			group(a, c)
		}
	}
	return root
}

// group makes c a command that only holds subcommands: on its own it shows its help and is
// a usage error, and a word that is no subcommand is reported as such.
func group(a *app, c *cobra.Command) {
	c.Args = cobra.NoArgs
	c.RunE = func(c *cobra.Command, _ []string) error {
		c.SetOut(a.stderr)
		_ = c.Help()
		return exit(exitUsage)
	}
}

func newVersionCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "print the version",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			fmt.Fprintln(a.stdout, "autoflow", buildVersion(a.version))
			return nil
		},
	}
}

// newRemovedCmd keeps the name of a command that went away with background session
// keepalive, to say so. Its options are not parsed, so an old service definition that still
// runs `autoflow keep --state ...` gets this message and not an unknown-option error.
func newRemovedCmd(a *app, name string) *cobra.Command {
	return &cobra.Command{
		Use:                name,
		Hidden:             true,
		DisableFlagParsing: true,
		// Not the root's PersistentPreRunE: nothing is read for a command that does nothing.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE: func(*cobra.Command, []string) error {
			fmt.Fprintf(a.stderr, "❌ autoflow %s was removed together with background session keepalive; sessions are renewed on demand by autoflow run and autoflow proxy\n", name)
			return exit(exitUsage)
		},
	}
}

// buildVersion returns the injected version, or else the module version Go records for
// `go install github.com/fqix/autoflow/cmd/autoflow@<version>` (release builds use -ldflags).
func buildVersion(version string) string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}
