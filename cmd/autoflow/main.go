// autoflow is a config-driven terminal automation tool: auto-answering interactive commands, multi-step flows and batch runs.
package main

import (
	"os"

	"github.com/fqix/autoflow/internal/cli"
)

// version is injected at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(cli.Main(version, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
