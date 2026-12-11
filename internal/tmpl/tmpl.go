// Package tmpl renders the Go text/template strings used in the config.
//
// Template data is limited to vars, params, reg (registered step results), steps and pass (the
// user name and URL of a stored login). Secrets never enter templates; they are only sent
// through interact answers, so they never reach argv or logs.
package tmpl

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/template"
	tparse "text/template/parse"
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
	// Pass returns the non-secret fields (user, url) of a password entry, for
	// {{.pass.<name>.user}}. It is called for the entries a template names, when the template
	// is rendered. nil means entries cannot be read. The password itself is never a field.
	Pass func(name string) (map[string]string, error)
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
	_, err := PassRefs(s)
	return err
}

// PassRefs returns the names of the password entries a template reads, sorted:
// {{.pass.<name>.user}}, or {{(index .pass "<name>").user}} for a name with '.' or '-'.
// The name has to be written out, so that the entries a flow reads are known before it runs;
// an entry reached another way (through a variable that holds .pass) is not seen and not loaded.
func PassRefs(s string) ([]string, error) {
	if !strings.Contains(s, "{{") {
		return nil, nil
	}
	t, err := parse(s)
	if err != nil {
		return nil, err
	}
	return passRefs(t)
}

func passRefs(t *template.Template) ([]string, error) {
	var names []string
	var bad error
	var walk func(n tparse.Node, root bool)
	// root says that "." is still the template data: inside with / range it is not, and
	// there only $.pass reads an entry.
	walk = func(n tparse.Node, root bool) {
		switch n := n.(type) {
		case *tparse.ListNode:
			if n != nil {
				for _, c := range n.Nodes {
					walk(c, root)
				}
			}
		case *tparse.ActionNode:
			walk(n.Pipe, root)
		case *tparse.IfNode:
			walk(n.Pipe, root)
			walk(n.List, root)
			walk(n.ElseList, root)
		case *tparse.WithNode:
			walk(n.Pipe, root)
			walk(n.List, false)
			walk(n.ElseList, root)
		case *tparse.RangeNode:
			walk(n.Pipe, root)
			walk(n.List, false)
			walk(n.ElseList, root)
		case *tparse.TemplateNode:
			walk(n.Pipe, root)
		case *tparse.PipeNode:
			if n != nil {
				for _, c := range n.Cmds {
					walk(c, root)
				}
			}
		case *tparse.CommandNode:
			if len(n.Args) >= 2 && isIdent(n.Args[0], "index") && isPassRoot(n.Args[1], root) {
				lit, ok := (tparse.Node)(nil), false
				if len(n.Args) >= 3 {
					lit, ok = n.Args[2], n.Args[2].Type() == tparse.NodeString
				}
				if ok {
					names = append(names, lit.(*tparse.StringNode).Text)
				} else {
					bad = errors.New(`index .pass needs the entry name as a quoted string, e.g. (index .pass "my-login").user`)
				}
				for _, a := range n.Args[2:] {
					walk(a, root)
				}
				return
			}
			for _, a := range n.Args {
				walk(a, root)
			}
		case *tparse.ChainNode:
			walk(n.Node, root)
		case *tparse.FieldNode:
			if root && len(n.Ident) >= 2 && n.Ident[0] == "pass" {
				names = append(names, n.Ident[1])
			}
		case *tparse.VariableNode:
			if len(n.Ident) >= 3 && n.Ident[0] == "$" && n.Ident[1] == "pass" {
				names = append(names, n.Ident[2])
			}
		}
	}
	// {{define}} blocks are separate trees; they are usually called with the template data.
	for _, tt := range t.Templates() {
		if tt.Tree != nil {
			walk(tt.Root, true)
		}
	}
	if bad != nil {
		return nil, bad
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func isIdent(n tparse.Node, name string) bool {
	id, ok := n.(*tparse.IdentifierNode)
	return ok && id.Ident == name
}

// isPassRoot reports whether n is .pass (with "." the template data) or $.pass.
func isPassRoot(n tparse.Node, root bool) bool {
	switch n := n.(type) {
	case *tparse.FieldNode:
		return root && len(n.Ident) == 1 && n.Ident[0] == "pass"
	case *tparse.VariableNode:
		return len(n.Ident) == 2 && n.Ident[0] == "$" && n.Ident[1] == "pass"
	}
	return false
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
	names, err := passRefs(t)
	if err != nil {
		return "", fmt.Errorf("render %q: %w", s, err)
	}
	pass := make(map[string]map[string]string, len(names))
	for _, n := range names {
		if d.Pass == nil {
			return "", fmt.Errorf("render %q: password entries cannot be read here", s)
		}
		if pass[n], err = d.Pass(n); err != nil {
			return "", fmt.Errorf("render %q: %w", s, err)
		}
	}
	data := map[string]any{
		"vars":   orEmpty(d.Vars),
		"params": orEmpty(d.Params),
		"reg":    reg,
		"steps":  steps,
		"fail":   orEmpty(d.Fail),
		"pass":   pass,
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
