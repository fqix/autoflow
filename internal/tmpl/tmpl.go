// Package tmpl renders the Go text/template strings used in the config.
//
// Template data is limited to vars, params and reg (registered step results). Secrets never enter
// templates; they are only sent through interact answers, so they never reach argv or logs.
package tmpl

import (
	"fmt"
	"os"
	"strings"
	"text/template"
)

// Data is what templates can see.
type Data struct {
	Vars   map[string]string
	Params map[string]string
	Reg    map[string]Reg
	// Steps holds results of steps with an id: {{.steps.<id>.outputs.<key>}}, .outcome, .rc.
	Steps map[string]StepResult
	// Fail is only set inside on_fail: step (the failed step) and error (first line of the error).
	Fail map[string]string
	// Secret holds outputs of sensitive registers, for interact send_reg only; templates cannot see it.
	Secret map[string][]byte
}

// Reg is a registered step result.
type Reg struct {
	Out string
	Rc  int
	// When Sensitive is true, Out is empty and referencing .out in a template is an error; the value lives in Data.Secret.
	Sensitive bool
	// Outputs and SecretOutputs carry a step's named outputs up to the runner, which files
	// them under Data.Steps / Data.Secret; templates never see them through .reg.
	Outputs       map[string]string
	SecretOutputs map[string][]byte
}

// StepResult is what {{.steps.<id>...}} exposes, like GitHub Actions' steps context:
// outputs (ordinary named outputs), outcome (success / failure / cancelled / skipped) and rc.
type StepResult struct {
	Outputs map[string]string
	Outcome string
	Rc      int
}

var funcs = template.FuncMap{
	// env reads an environment variable ("" when unset).
	"env":       os.Getenv,
	"contains":  strings.Contains,
	"hasPrefix": strings.HasPrefix,
	"hasSuffix": strings.HasSuffix,
	"trim":      strings.TrimSpace,
	"lower":     strings.ToLower,
	"upper":     strings.ToUpper,
	// quote produces a POSIX shell single-quoted literal, for building string-form commands.
	"quote": ShellQuote,
}

func parse(s string) (*template.Template, error) {
	return template.New("").Option("missingkey=error").Funcs(funcs).Parse(s)
}

// Check only validates template syntax.
func Check(s string) error {
	if !strings.Contains(s, "{{") {
		return nil
	}
	_, err := parse(s)
	return err
}

// Render renders a template; strings without {{ are returned as is.
func Render(s string, d Data) (string, error) {
	if !strings.Contains(s, "{{") {
		return s, nil
	}
	t, err := parse(s)
	if err != nil {
		return "", err
	}
	reg := make(map[string]map[string]any, len(d.Reg))
	for k, v := range d.Reg {
		if v.Sensitive {
			reg[k] = map[string]any{"rc": v.Rc} // no out key: referencing it fails, so sensitive values never reach argv or logs
		} else {
			reg[k] = map[string]any{"out": v.Out, "rc": v.Rc}
		}
	}
	steps := make(map[string]map[string]any, len(d.Steps))
	for id, v := range d.Steps {
		steps[id] = map[string]any{"outputs": orEmpty(v.Outputs), "outcome": v.Outcome, "rc": v.Rc}
	}
	data := map[string]any{
		"vars":   orEmpty(d.Vars),
		"params": orEmpty(d.Params),
		"reg":    reg,
		"steps":  steps,
		"fail":   orEmpty(d.Fail),
	}
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		return "", fmt.Errorf("render %q: %w", s, err)
	}
	return b.String(), nil
}

// RenderAll renders a slice of strings.
func RenderAll(in []string, d Data) ([]string, error) {
	out := make([]string, len(in))
	for i, s := range in {
		r, err := Render(s, d)
		if err != nil {
			return nil, err
		}
		out[i] = r
	}
	return out, nil
}

// Truthy evaluates a rendered when: "", false, 0 and no (case-insensitive, trimmed) are false.
func Truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "false", "0", "no":
		return false
	}
	return true
}

// ShellQuote returns a POSIX-shell-safe single-quoted literal.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func orEmpty(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
