package config

import (
	"strings"
	"testing"
)

// Templates in any position of a valid command must not look like a syntax error.
func TestShellSyntaxAcceptsTemplates(t *testing.T) {
	for _, cmd := range []string{
		`ssh {{.params.host}} 'uptime'`,
		`kubectl --context {{.params.ctx}} get pods {{if .params.all}}-A{{end}}`,
		`TOKEN={{.reg.tok.out}} curl -H "Authorization: Bearer {{.reg.tok.out}}" {{.vars.url}}`,
		`echo "{{.fail.step}}: {{.fail.error}}" >&2`,
		`for h in {{range .vars.hosts}}{{.}} {{end}}; do echo "$h"; done`,
		`[[ "{{.params.mode}}" == prod ]] && echo $(( {{.params.n}} + 1 ))`,
		"echo {{.vars.a\n}} done",
		"set -e\nif [ -n \"{{.params.x}}\" ]; then\n  echo yes\nfi",
		`printf '%s' 'pa$$w0rd'`,
		`echo {{ "a}}b" }} {{/* not }} the end */}} {{ printf "%s" ` + "`}}`" + ` }} {{ '}' }}`,
	} {
		if err := shellSyntax(tmplPlaceholders(cmd)); err != nil {
			t.Errorf("%q: %v", cmd, err)
		}
	}
}

// Placeholders keep every byte offset, so the reported position is the one in the command
// as written, also after a template action that spans lines.
func TestShellSyntaxPositions(t *testing.T) {
	cases := map[string]string{
		`echo {{.params.host}} 'x`:             "line 1, column 23:",
		"echo {{.vars.a\n}} ok\necho \"{{.x}}": "line 3, column 6:",
		"echo a\n\n  echo 'x":                  "line 3, column 8:",
	}
	for cmd, want := range cases {
		if got := tmplPlaceholders(cmd); len(got) != len(cmd) || strings.Count(got, "\n") != strings.Count(cmd, "\n") {
			t.Errorf("%q: placeholders changed the layout: %q", cmd, got)
		}
		err := shellSyntax(tmplPlaceholders(cmd))
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%q: error %v, want it to start with %q", cmd, err, want)
		}
	}
}
