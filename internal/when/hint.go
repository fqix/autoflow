package when

import (
	"strconv"
	"strings"
	tparse "text/template/parse"
)

// FromTemplate rewrites a when written as a template, the form when had before it became an
// expression, for lint to suggest. It handles fields, literals, eq / ne / lt / le / gt / ge,
// and / or / not, contains / hasPrefix / hasSuffix and parentheses, and returns "" for
// anything else, or when the rewrite does not compile. A value tested for truth becomes an
// explicit comparison: {{.params.host}} is params.host != "", {{.reg.x.rc}} is reg.x.rc != 0.
func FromTemplate(s string) string {
	t := tparse.New("when")
	t.Mode = tparse.SkipFuncCheck
	if _, err := t.Parse(s, "", "", map[string]*tparse.Tree{}); err != nil {
		return ""
	}
	var action *tparse.ActionNode
	for _, n := range t.Root.Nodes {
		switch n := n.(type) {
		case *tparse.TextNode:
			if strings.TrimSpace(n.String()) != "" {
				return ""
			}
		case *tparse.ActionNode:
			if action != nil {
				return ""
			}
			action = n
		default:
			return ""
		}
	}
	if action == nil {
		return ""
	}
	out, ok := fromPipe(action.Pipe, true)
	if !ok {
		return ""
	}
	if _, err := Compile(out); err != nil { // e.g. a template "or" that yields a value
		return ""
	}
	return out
}

var compare = map[string]string{"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}

var stringOps = map[string]string{"contains": "contains", "hasPrefix": "startsWith", "hasSuffix": "endsWith"}

// fromPipe rewrites a pipeline; cond says that its value is tested for truth.
func fromPipe(p *tparse.PipeNode, cond bool) (string, bool) {
	if len(p.Decl) > 0 || len(p.Cmds) != 1 {
		return "", false
	}
	c := p.Cmds[0]
	fn, ok := c.Args[0].(*tparse.IdentifierNode)
	if !ok {
		if len(c.Args) != 1 {
			return "", false
		}
		return fromArg(c.Args[0], cond)
	}
	args := c.Args[1:]
	parts := make([]string, len(args))
	for i, a := range args {
		boolArg := fn.Ident == "and" || fn.Ident == "or" || fn.Ident == "not"
		var ok bool
		if parts[i], ok = fromArg(a, boolArg); !ok {
			return "", false
		}
	}
	for i, a := range parts {
		if strings.Contains(a, " ") { // a compound operand
			parts[i] = "(" + a + ")"
		}
	}
	switch {
	case compare[fn.Ident] != "" && len(parts) == 2:
		return parts[0] + " " + compare[fn.Ident] + " " + parts[1], true
	case stringOps[fn.Ident] != "" && len(parts) == 2:
		return parts[0] + " " + stringOps[fn.Ident] + " " + parts[1], true
	case (fn.Ident == "and" || fn.Ident == "or") && len(parts) >= 2:
		op := " && "
		if fn.Ident == "or" {
			op = " || "
		}
		return strings.Join(parts, op), true
	case fn.Ident == "not" && len(parts) == 1:
		if f, ok := args[0].(*tparse.FieldNode); ok { // the test of a field, turned around
			if s := strings.Join(f.Ident, "."); strings.HasSuffix(s, ".rc") {
				return s + " == 0", true
			}
			return strings.Join(f.Ident, ".") + ` == ""`, true
		}
		return "!" + parts[0], true
	}
	return "", false
}

// fromArg rewrites an operand; cond says that its value is tested for truth.
func fromArg(n tparse.Node, cond bool) (string, bool) {
	switch n := n.(type) {
	case *tparse.FieldNode:
		f := strings.Join(n.Ident, ".")
		if !cond {
			return f, true
		}
		if strings.HasSuffix(f, ".rc") {
			return f + " != 0", true
		}
		return f + ` != ""`, true
	case *tparse.StringNode:
		return strconv.Quote(n.Text), true
	case *tparse.NumberNode:
		return n.Text, true
	case *tparse.BoolNode:
		return strconv.FormatBool(n.True), true
	case *tparse.PipeNode:
		return fromPipe(n, cond)
	}
	return "", false
}
