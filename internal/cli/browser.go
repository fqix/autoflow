package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/browser"
)

// newBrowserCmd manages the browser used by browser steps: install downloads the Playwright
// driver (a bundled Node.js, ~135 MB) and Chromium with its headless shell (~680 MB) into the
// user cache directory (measured on linux/amd64); status checks that a headless Chromium
// starts.
func newBrowserCmd(a *app) *cobra.Command {
	c := &cobra.Command{Use: "browser", Short: "download / check the Chromium used by browser steps (web logins)"}
	group(a, c)
	install := &cobra.Command{
		Use:   "install",
		Short: "download the Playwright driver and Chromium (about 800 MB) into the user cache directory",
		Args:  cobra.NoArgs,
		RunE:  func(*cobra.Command, []string) error { return exit(browserInstall(a.o, a.stdout, a.stderr)) },
	}
	install.Flags().BoolVar(&a.o.withDeps, "with-deps", false, "also install Chromium's system libraries (Linux, needs root)")
	status := &cobra.Command{
		Use:   "status",
		Short: "check that a headless Chromium starts",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := browser.Ready(ctx); err != nil {
				fmt.Fprintln(a.stdout, "❌", err)
				return exit(exitFailed)
			}
			fmt.Fprintln(a.stdout, "✅ headless Chromium starts")
			return nil
		},
	}
	c.AddCommand(install, status)
	return c
}

func browserInstall(o *opts, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintln(stdout, "⏳ downloading the Playwright driver and Chromium (about 800 MB) into the user cache directory")
	if err := browser.Install(stdout, stderr, o.withDeps); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		if !o.withDeps {
			fmt.Fprintln(stderr, "💡 on Linux, missing system libraries can be installed with --with-deps (needs root)")
		}
		return exitFailed
	}
	if err := browser.Ready(ctx); err != nil {
		fmt.Fprintln(stderr, "❌ installed, but Chromium does not start:", err)
		return exitFailed
	}
	fmt.Fprintln(stdout, "✅ browser support is ready")
	return exitOK
}
