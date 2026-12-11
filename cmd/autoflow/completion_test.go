package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/config"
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

func completeDoc(t *testing.T, words ...string) (string, []string) {
	t.Helper()
	load := func(path string) (*config.Config, error) {
		switch path {
		case "broken":
			return nil, errors.New("no such config")
		case "other.yaml":
			return config.Parse([]byte("flows: {elsewhere: {steps: [{run: x}]}}"), "other")
		}
		return config.Parse([]byte(compDoc), "test")
	}
	// The scripts pass the line as the shell split it; a case that starts with "=" brings its own prefix.
	line := append([]string{"autoflow"}, words...)
	if len(words) > 0 && words[0] == "=" {
		line = words[1:]
	}
	mode, cands := complete(line, load)
	values := make([]string, len(cands))
	for i, c := range cands {
		values[i] = c.value
	}
	return mode, values
}

func TestComplete(t *testing.T) {
	cases := []struct {
		name  string
		words []string
		mode  string
		want  string // candidates joined by a space
	}{
		{"command prefix", []string{"ch"}, compWords, "check"},
		{"no words", nil, compWords, "list lint check run secrets proxy browser otp keep status service completion version help"},
		{"run flows exclude proxy", []string{"run", ""}, compWords, "free gpus login"},
		{"run flow prefix", []string{"run", "g"}, compWords, "gpus"},
		{"check needs a check", []string{"check", ""}, compWords, "login"},
		{"proxy flows only", []string{"proxy", ""}, compWords, "jump"},
		{"flow after options", []string{"run", "--dry-run", "-c", "x.yaml", "l"}, compWords, "login"},
		{"one flow only", []string{"run", "gpus", ""}, compWords, ""},
		{"param names", []string{"run", "gpus", "-p", ""}, compNoSpace, "host= mode= note="},
		{"param names skip given", []string{"run", "gpus", "-p", "mode=full", "-p", ""}, compNoSpace, "host= note="},
		{"param values from allow", []string{"run", "gpus", "-p", "mode=f"}, compWords, "mode=fast mode=full"},
		{"param values from inventory", []string{"run", "gpus", "-p", "host="}, compWords, "host=host-a host=host-b"},
		{"param without allow list", []string{"run", "gpus", "-p", "note="}, compWords, ""},
		{"param before flow", []string{"run", "-p", ""}, compWords, ""},
		{"param of unknown flow", []string{"run", "nope", "-p", ""}, compWords, ""},
		{"targets restricted to allow_from", []string{"run", "gpus", "--targets", ""}, compWords, "dev host-a host-b"},
		{"targets second item", []string{"run", "gpus", "--targets", "host-a,h"}, compWords, "host-a,host-b"},
		{"targets unrestricted", []string{"run", "free", "--targets", ""}, compWords, "dev prod host-a host-b db-1"},
		{"targets skip used group", []string{"run", "free", "--targets", "dev,"}, compWords, "dev,prod dev,host-a dev,host-b dev,db-1"},
		{"target-param", []string{"run", "gpus", "--target-param", ""}, compWords, "host mode note"},
		{"options", []string{"status", "-"}, compWords, "--json --state"},
		{"options skip given, -p repeats", []string{"run", "x", "--force", "-p", "a=b", "--f"}, compWords, "--fail-fast"},
		{"single-dash long option", []string{"run", "-dr"}, compWords, "-dry-run"},
		{"config path is a file", []string{"lint", "-c", ""}, compFiles, ""},
		{"state path is a file", []string{"keep", "--state", "/tmp/"}, compFiles, ""},
		{"inline option value", []string{"run", "--parallel=2", ""}, compWords, "free gpus login"},
		{"number option has no candidates", []string{"run", "--parallel", ""}, compWords, ""},
		{"secrets subcommand", []string{"secrets", ""}, compWords, "check"},
		{"secret names skip given", []string{"secrets", "check", "pw", ""}, compWords, "tok"},
		{"otp subcommands", []string{"otp", "i"}, compWords, "import import-cotp"},
		{"algorithm", []string{"otp", "add", "x", "--algorithm", "SHA2"}, compWords, "SHA256"},
		{"completion shells", []string{"completion", ""}, compWords, "bash zsh fish"},
		{"broken config", []string{"run", "-c", "broken", ""}, compWords, ""},
		{"unknown command", []string{"nope", ""}, compWords, ""},
		{"only the command word", []string{"=", "autoflow"}, compWords, "list lint check run secrets proxy browser otp keep status service completion version help"},
		{"assignment prefix", []string{"=", "FOO=1", "BAR=", "autoflow", "run", "g"}, compWords, "gpus"},
		{"config from the prefix", []string{"=", "AUTOFLOW_CONFIG=other.yaml", "autoflow", "run", ""}, compWords, "elsewhere"},
		{"-c beats the prefix", []string{"=", "AUTOFLOW_CONFIG=other.yaml", "autoflow", "run", "-c", "x.yaml", "l"}, compWords, "login"},
		{"called by path", []string{"=", "/usr/local/bin/autoflow", "pro"}, compWords, "proxy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode, got := completeDoc(t, tc.words...)
			if mode != tc.mode || strings.Join(got, " ") != tc.want {
				t.Fatalf("complete(%q) = %s %q, want %s %q", tc.words, mode, got, tc.mode, tc.want)
			}
		})
	}
}

func TestCompleteCommandOutput(t *testing.T) {
	p := writeConfig(t, compDoc)
	code, out, errOut := run("__complete", "autoflow", "run", "-c", p, "g")
	// Tabs inside a description would be read as a second separator by the scripts.
	if code != exitOK || out != "words\ngpus\tlist GPUs on a node\n" || errOut != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
	// Words that look like options must reach the completer untouched, and a missing config is silent.
	code, out, errOut = run("__complete", "autoflow", "run", "-c", "/nonexistent/autoflow", "--dry-run", "")
	if code != exitOK || out != "words\n" || errOut != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCompletionScripts(t *testing.T) {
	for shell, marker := range map[string]string{
		"bash": "complete -o nospace -F _autoflow autoflow",
		"zsh":  "#compdef autoflow",
		"fish": "complete -c autoflow",
	} {
		code, out, _ := run("completion", shell)
		if code != exitOK || !strings.Contains(out, marker) || !strings.Contains(out, "autoflow __complete") {
			t.Errorf("completion %s: code=%d\n%s", shell, code, out)
		}
	}
	if code, _, errOut := run("completion", "powershell"); code != exitUsage || !strings.Contains(errOut, "bash|zsh|fish") {
		t.Errorf("unknown shell: code=%d err=%q", code, errOut)
	}
	// Every command in the usage text can be completed, and every listed option exists.
	for _, c := range compCommands {
		if !strings.Contains(usage, "autoflow "+c.value) && c.value != "help" {
			t.Errorf("command %q is completed but not in the usage text", c.value)
		}
	}
	// Every completed option is a real one, and "takes a value" matches the flag set:
	// a value option given last, without its value, is a parse error.
	var discard bytes.Buffer
	for cmd, names := range compCommandFlags {
		for _, n := range names {
			f, ok := compFlags[n]
			if !ok {
				t.Errorf("%s: option %q has no entry in compFlags", cmd, n)
				continue
			}
			_, err := parse(cmd, []string{"-" + n}, &discard)
			if needsValue := err != nil; needsValue != f.value {
				t.Errorf("%s: option -%s: compFlags says value=%v, the flag set disagrees (%v)", cmd, n, f.value, err)
			}
		}
	}
}
