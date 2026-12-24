package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// tmplActionRe matches a template action such as {{.params.host}}. Strings, raw strings,
// character constants and comments are skipped as a whole, so a "}}" inside one does not end
// the action.
var tmplActionRe = regexp.MustCompile(`(?s)\{\{(?:"(?:[^"\\]|\\.)*"|` + "`[^`]*`" + `|'(?:[^'\\]|\\.)*'|/\*.*?\*/|.)*?\}\}`)

// tmplPlaceholders replaces each template action with a word of the same length, so that a
// command can be parsed as shell before it is rendered and positions still match what was
// written. A line break inside an action becomes a line continuation, which keeps the word
// in one piece and the line numbers right.
func tmplPlaceholders(s string) string {
	return tmplActionRe.ReplaceAllStringFunc(s, func(a string) string {
		b := []byte(strings.Repeat("x", len(a)))
		for i := range len(a) {
			if a[i] == '\n' {
				b[i] = '\n'
				if b[i-1] != '\n' {
					b[i-1] = '\\'
				}
			}
		}
		return string(b)
	})
}

// shellSyntax parses a command as bash would; the error names the line and column.
func shellSyntax(cmd string) error {
	_, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err == nil {
		return nil
	}
	if pe, ok := errors.AsType[syntax.ParseError](err); ok {
		return fmt.Errorf("line %d, column %d: %s", pe.Pos.Line(), pe.Pos.Col(), pe.Text)
	}
	if le, ok := errors.AsType[syntax.LangError](err); ok {
		return fmt.Errorf("line %d, column %d: %s: not supported by bash", le.Pos.Line(), le.Pos.Col(), le.Feature)
	}
	return err
}
