package cli

import (
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

const compDoc = `
secrets:
  pw: {env: PW}
  tok: {command: "echo x"}
inventory:
  dev: [host-a, host-b]
  prod: [db-1]
flows:
  login:
    desc: log in
    check: {run: "true"}
    steps: [{run: "true"}]
  gpus:
    desc: "list GPUs\ton a node"
    params:
      host: {desc: target host, allow_from: dev}
      mode: {allow: [fast, full], default: fast}
      note: {}
    steps: [{run: "true"}]
  free:
    params: {target: {required: true}}
    steps: [{run: "true"}]
  jump:
    params: {target: {required: true}}
    steps:
      - interact: {run: [ssh, -W, "{{.params.target}}", bastion], proxy: true, echo: false}
`

// completeDoc asks cobra's hidden __complete command, the way the completion scripts do,
// with compDoc as the config. It returns the candidates (without descriptions) and the
// directive cobra printed.
func completeDoc(t *testing.T, cfg string, words ...string) ([]string, cobra.ShellCompDirective, string) {
	t.Helper()
	args := []string{"__complete"}
	for _, w := range words {
		if w == "$CFG" {
			w = cfg
		}
		args = append(args, w)
	}
	code, out, _ := run(args...)
	if code != exitOK {
		t.Fatalf("__complete %q: exit code %d\n%s", words, code, out)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	last := lines[len(lines)-1]
	var directive int
	if !strings.HasPrefix(last, ":") {
		t.Fatalf("__complete %q: no directive line in %q", words, out)
	}
	for _, c := range last[1:] {
		directive = directive*10 + int(c-'0')
	}
	var values []string
	for _, l := range lines[:len(lines)-1] {
		v, _, _ := strings.Cut(l, "\t")
		values = append(values, v)
	}
	return values, cobra.ShellCompDirective(directive), out
}

func TestComplete(t *testing.T) {
	cfg := writeConfig(t, compDoc)
	t.Setenv("AUTOFLOW_CONFIG", cfg)
	other := writeConfig(t, "flows: {elsewhere: {steps: [{run: x}]}}")
	const noSpace = noFiles | cobra.ShellCompDirectiveNoSpace
	cases := []struct {
		name      string
		words     []string
		directive cobra.ShellCompDirective
		want      string // candidates joined by a space
	}{
		{"command prefix", []string{"ch"}, noFiles, "check"},
		{"run flows exclude proxy", []string{"run", ""}, noFiles, "free gpus login"},
		{"run flow prefix", []string{"run", "g"}, noFiles, "gpus"},
		{"check needs a check", []string{"check", ""}, noFiles, "login"},
		{"exec needs a check", []string{"exec", ""}, noFiles, "login"},
		{"exec leaves the command to the shell", []string{"exec", "login", "--", ""}, cobra.ShellCompDirectiveDefault, ""},
		{"doctor takes any flow", []string{"doctor", ""}, noFiles, "free gpus jump login"},
		{"proxy flows only", []string{"proxy", ""}, noFiles, "jump"},
		{"flow after options", []string{"run", "--dry-run", "--parallel", "2", "l"}, noFiles, "login"},
		{"one flow only", []string{"run", "gpus", ""}, noFiles, ""},
		{"param names", []string{"run", "gpus", "-p", ""}, noSpace, "host= mode= note="},
		{"param names skip given", []string{"run", "gpus", "-p", "mode=full", "-p", ""}, noSpace, "host= note="},
		{"param values from allow", []string{"run", "gpus", "-p", "mode=f"}, noFiles, "mode=fast mode=full"},
		{"param values from inventory", []string{"run", "gpus", "--param", "host="}, noFiles, "host=host-a host=host-b"},
		{"param without allow list", []string{"run", "gpus", "-p", "note="}, noFiles, ""},
		{"param before flow", []string{"run", "-p", ""}, noFiles, ""},
		{"param of unknown flow", []string{"run", "nope", "-p", ""}, noFiles, ""},
		{"proxy params", []string{"proxy", "jump", "-p", ""}, noSpace, "target="},
		{"targets restricted to allow_from", []string{"run", "gpus", "--targets", ""}, noFiles, "dev host-a host-b"},
		{"targets second item", []string{"run", "gpus", "--targets", "host-a,h"}, noFiles, "host-a,host-b"},
		{"targets unrestricted", []string{"run", "free", "--targets", ""}, noFiles, "dev prod host-a host-b db-1"},
		{"targets skip used group", []string{"run", "free", "--targets", "dev,"}, noFiles, "dev,prod dev,host-a dev,host-b dev,db-1"},
		{"target-param", []string{"run", "gpus", "--target-param", ""}, noFiles, "host mode note"},
		{"number option has no candidates", []string{"run", "--parallel", ""}, noFiles, ""},
		{"config path is a file", []string{"lint", "-c", ""}, cobra.ShellCompDirectiveDefault, ""},
		{"state dir is a directory", []string{"proxy", "x", "--state-dir", "/tmp/"}, cobra.ShellCompDirectiveFilterDirs, ""},
		{"secrets subcommand", []string{"secrets", ""}, noFiles, "check"},
		{"secret names skip given", []string{"secrets", "check", "pw", ""}, noFiles, "tok"},
		{"otp subcommands", []string{"otp", "i"}, noFiles, "import import-cotp"},
		{"otp key subcommands", []string{"otp", "key", ""}, noFiles, "migrate new rotate status"},
		{"pass subcommands", []string{"pass", "e"}, noFiles, "edit export"},
		{"algorithm", []string{"otp", "add", "x", "--algorithm", ""}, noFiles, "SHA1 SHA256 SHA512"},
		{"free text has no candidates", []string{"pass", "add", "x", "--user", ""}, noFiles, ""},
		{"a file option completes files", []string{"pass", "export", "--out", ""}, cobra.ShellCompDirectiveDefault, ""},
		{"completion shells", []string{"completion", ""}, noFiles, "bash fish powershell zsh"},
		{"another config with -c", []string{"run", "-c", other, ""}, noFiles, "elsewhere"},
		{"broken config", []string{"run", "-c", "/nonexistent/autoflow", ""}, noFiles, ""},
		{"removed commands are not offered", []string{"keep"}, noFiles, "keepass"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, directive, _ := completeDoc(t, cfg, tc.words...)
			if directive != tc.directive || strings.Join(got, " ") != tc.want {
				t.Fatalf("complete(%q) = %d %q, want %d %q", tc.words, directive, got, tc.directive, tc.want)
			}
		})
	}
	// Options are completed from the command's own set.
	if got, _, _ := completeDoc(t, cfg, "browser", "install", "--w"); !slices.Contains(got, "--with-deps") {
		t.Fatalf("options of browser install: %q", got)
	}
	if got, _, _ := completeDoc(t, cfg, "run", "x", "--force", "--f"); !slices.Contains(got, "--fail-fast") || slices.Contains(got, "--force") {
		t.Fatalf("an option already given is offered again: %q", got)
	}
	// Tabs inside a description would be read as a second separator by the scripts.
	if _, _, out := completeDoc(t, cfg, "run", "g"); !strings.HasPrefix(out, "gpus\tlist GPUs on a node\n:") {
		t.Fatalf("description: %q", out)
	}
	// Completion never needs the master key, and a broken one must not get in the way.
	t.Setenv("AUTOFLOW_OTP_KEY", "not-a-key")
	if got, _, _ := completeDoc(t, cfg, "run", "g"); strings.Join(got, " ") != "gpus" {
		t.Fatalf("completion with a bad master key in the environment: %q", got)
	}
}

func TestCompletionScripts(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		code, out, errs := run("completion", shell)
		if code != exitOK || !strings.Contains(out, "__complete") || !strings.Contains(out, "autoflow") {
			t.Errorf("completion %s: code=%d err=%q\n%.200s", shell, code, errs, out)
		}
	}
	if code, _, errs := run("completion", "nosuchshell"); code != exitUsage || errs == "" {
		t.Errorf("unknown shell: code=%d err=%q", code, errs)
	}
}

// Every command explains itself: help is generated from these texts.
func TestCommandsHaveHelp(t *testing.T) {
	a := &app{version: "dev", stdin: os.Stdin, stdout: io.Discard, stderr: io.Discard, o: &opts{params: paramFlag{}}}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if !c.Hidden && c.Short == "" {
			t.Errorf("%s has no short description", c.CommandPath())
		}
		// A command that holds subcommands must be a group (see group): otherwise cobra
		// answers a mistyped subcommand with the help text and exit code 0.
		if c.HasSubCommands() && (c.RunE == nil || c.Args == nil) {
			t.Errorf("%s holds subcommands but is not set up as a group", c.CommandPath())
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRootCmd(a))
}
