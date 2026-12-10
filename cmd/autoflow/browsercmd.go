package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/fqix/autoflow/internal/browser"
)

// cmdBrowser manages the browser used by browser steps: install downloads the Playwright
// driver (a bundled Node.js, ~135 MB) and Chromium with its headless shell (~680 MB) into the
// user cache directory (measured on linux/amd64);
// status checks that a headless Chromium starts.
func cmdBrowser(o *opts, stdout, stderr io.Writer) int {
	if len(o.args) != 1 {
		fmt.Fprintln(stderr, "❌ usage: autoflow browser install [--with-deps] | status")
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch o.args[0] {
	case "install":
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
	case "status":
		if err := browser.Ready(ctx); err != nil {
			fmt.Fprintln(stdout, "❌", err)
			return exitFailed
		}
		fmt.Fprintln(stdout, "✅ headless Chromium starts")
		return exitOK
	default:
		fmt.Fprintf(stderr, "❌ unknown action %q: use install or status\n", o.args[0])
		return exitUsage
	}
}
