// Package when compiles and evaluates the when condition of a step: an expr-lang/expr
// expression that must yield a boolean.
//
// An expression reads vars, params, reg (rc and out of each register), steps (outcome, rc and
// outputs of each step with an id) and, inside on_fail, fail (step and error). It never sees a
// secret: not the output of a sensitive register (lint rejects reg.<name>.out for one, and it
// is never filled in), not a sensitive output, not a password entry.
package when

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/parser"

	"github.com/fqix/autoflow/internal/tmpl"
)

// Env is what an expression can read.
type Env struct {
	Vars   map[string]string `expr:"vars"`
	Params map[string]string `expr:"params"`
	Reg    map[string]Reg    `expr:"reg"`
	Steps  map[string]Step   `expr:"steps"`
	Fail   map[string]string `expr:"fail"`
}

// Reg is a register: reg.<name>.rc, reg.<name>.out.
type Reg struct {
	Out string `expr:"out"`
	Rc  int    `expr:"rc"`
}

// Step is the result of a step with an id: steps.<id>.outcome, .rc, .outputs.<key>.
type Step struct {
	Outputs map[string]string `expr:"outputs"`
	Outcome string            `expr:"outcome"`
	Rc      int               `expr:"rc"`
}

// Ref is one read of the data: the top-level name (vars, params, reg, steps or fail) and the
// names after it, as far as they are written out (reg.x.out is reg, [x out]).
type Ref struct {
	Root string
	Path []string
}

// roots are the names of Env.
var roots = map[string]bool{"vars": true, "params": true, "reg": true, "steps": true, "fail": true}

// Compile parses and type-checks an expression: it must yield a boolean, and name what it
// reads (steps.a, or steps["a-b"] for an id with '-'). It returns what the expression reads.
func Compile(src string) ([]Ref, error) {
	if strings.TrimSpace(src) == "" {
		return nil, errors.New("is empty")
	}
	if _, err := expr.Compile(src, expr.Env(Env{}), expr.AsBool()); err != nil {
		return nil, err
	}
	return Refs(src)
}

// Refs returns what an expression reads, in the order written, without type-checking it.
// A read of vars, params, reg, steps or fail that does not name the entry is an error:
// what a step depends on has to be known before it runs.
func Refs(src string) ([]Ref, error) {
	tree, err := parser.Parse(src)
	if err != nil {
		return nil, err
	}
	v := &refVisitor{named: map[ast.Node]bool{}}
	ast.Walk(&tree.Node, v)
	for _, id := range v.idents { // visited before the member nodes that name them
		if !v.named[id] {
			return nil, fmt.Errorf("%s must be followed by the name it reads, written out (e.g. %s.name)", id.Value, id.Value)
		}
	}
	return v.refs, nil
}

type refVisitor struct {
	refs   []Ref
	idents []*ast.IdentifierNode
	named  map[ast.Node]bool // identifiers that start a written-out member chain
}

func (v *refVisitor) Visit(n *ast.Node) {
	switch n := (*n).(type) {
	case *ast.IdentifierNode:
		if roots[n.Value] {
			v.idents = append(v.idents, n)
		}
	case *ast.MemberNode:
		// Post-order: the chain inside (reg.x) is visited before the whole (reg.x.out), so
		// each visit replaces the shorter reading of the same chain with the longer one.
		var path []string
		var node ast.Node = n
		for {
			m, ok := node.(*ast.MemberNode)
			if !ok {
				break
			}
			s, ok := m.Property.(*ast.StringNode)
			if !ok {
				path = nil // a computed name: what follows it is not known
			} else {
				path = append([]string{s.Value}, path...)
			}
			node = m.Node
		}
		id, ok := node.(*ast.IdentifierNode)
		if !ok || !roots[id.Value] {
			return
		}
		if len(path) == 0 {
			return // reg[x]: the identifier stays unnamed and Refs reports it
		}
		v.named[id] = true
		for i, r := range v.refs {
			if r.Root == id.Value && len(r.Path) < len(path) && isPrefix(r.Path, path) {
				v.refs = append(v.refs[:i], v.refs[i+1:]...)
				break
			}
		}
		for _, r := range v.refs {
			if r.Root == id.Value && slices.Equal(r.Path, path) {
				return
			}
		}
		v.refs = append(v.refs, Ref{Root: id.Value, Path: path})
	}
}

// isPrefix reports whether a is a prefix of b.
func isPrefix(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ReadsResults reports whether an expression reads registers or step results, which dry-run
// does not have.
func ReadsResults(src string) bool {
	refs, _ := Refs(src)
	for _, r := range refs {
		if r.Root == "reg" || r.Root == "steps" {
			return true
		}
	}
	return false
}

// Eval evaluates an expression against the flow data. A register it reads must have been set
// (a skipped step sets none): its rc would otherwise read as 0.
func Eval(src string, d tmpl.Data) (bool, error) {
	refs, err := Refs(src)
	if err != nil {
		return false, err
	}
	for _, r := range refs {
		if _, ok := d.Reg[r.Path[0]]; r.Root == "reg" && !ok {
			return false, fmt.Errorf("register %q has not been set (the step that registers it did not run)", r.Path[0])
		}
	}
	env := Env{Vars: d.Vars, Params: d.Params, Fail: d.Fail, Reg: map[string]Reg{}, Steps: map[string]Step{}}
	for k, v := range d.Reg {
		reg := Reg{Rc: v.Rc}
		if !v.Sensitive {
			reg.Out = v.Out
		}
		env.Reg[k] = reg
	}
	for k, v := range d.Steps {
		env.Steps[k] = Step{Outputs: v.Outputs, Outcome: v.Outcome, Rc: v.Rc}
	}
	prog, err := expr.Compile(src, expr.Env(Env{}), expr.AsBool())
	if err != nil {
		return false, err
	}
	out, err := expr.Run(prog, env)
	if err != nil {
		return false, err
	}
	return out.(bool), nil
}
