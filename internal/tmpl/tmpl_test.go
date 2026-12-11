package tmpl

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	d := Data{
		Vars:   map[string]string{"proxy": "p:1"},
		Params: map[string]string{"host": "h1"},
		Reg:    map[string]Reg{"k": {Out: "x86_64", Rc: 0}},
	}
	cases := map[string]string{
		"plain":                            "plain",
		"{{.vars.proxy}}/{{.params.host}}": "p:1/h1",
		`{{contains .reg.k.out "x86"}}`:    "true",
		"{{.reg.k.rc}}":                    "0",
		`{{upper .params.host}}`:           "H1",
		`echo {{quote "it's"}}`:            `echo 'it'\''s'`,
	}
	for in, want := range cases {
		got, err := Render(in, d)
		if err != nil || got != want {
			t.Errorf("Render(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"{{.vars.nope}}", "{{.params.nope}}", "{{.reg.nope.out}}", "{{.vars"} {
		if _, err := Render(bad, d); err == nil {
			t.Errorf("Render(%q) should fail", bad)
		}
	}
	if Check("{{.vars") == nil || Check("{{.vars.x}}") != nil || Check("no template") != nil {
		t.Error("Check")
	}
}

func TestTruthy(t *testing.T) {
	for _, s := range []string{"", " ", "false", "FALSE", "0", "no", " No\n"} {
		if Truthy(s) {
			t.Errorf("Truthy(%q) should be false", s)
		}
	}
	for _, s := range []string{"true", "1", "yes", "x86_64"} {
		if !Truthy(s) {
			t.Errorf("Truthy(%q) should be true", s)
		}
	}
}

func TestShellQuoteRoundTrip(t *testing.T) {
	for _, s := range []string{"simple", "with space", "it's", `$(rm -rf /) "q" \ ;|&`, ""} {
		out, err := exec.Command("/bin/sh", "-c", "printf %s "+ShellQuote(s)).Output()
		if err != nil || string(out) != s {
			t.Errorf("quote(%q) -> sh printed %q, %v", s, out, err)
		}
	}
}

// {{.pass.<name>.user}} reads the entries a template names, and only those.
func TestRenderPass(t *testing.T) {
	var asked []string
	d := Data{
		Vars: map[string]string{"x": "1"},
		Pass: func(name string) (map[string]string, error) {
			asked = append(asked, name)
			switch name {
			case "teleport":
				return map[string]string{"user": "alice", "url": "tp.example.com"}, nil
			case "my-vpn.eu":
				return map[string]string{"user": "bob"}, nil
			}
			return nil, errors.New("no such entry: " + name)
		},
	}
	cases := map[string]string{
		"--user={{.pass.teleport.user}}":                                              "--user=alice",
		"{{.pass.teleport.user}}@{{.pass.teleport.url}}":                              "alice@tp.example.com",
		`{{(index .pass "my-vpn.eu").user}}`:                                          "bob",
		`{{if .vars.x}}{{.pass.teleport.user}}{{end}}`:                                "alice",
		`{{with .vars}}{{$.pass.teleport.user}}{{.x}}{{end}}`:                         "alice1",
		`{{range $k, $v := .vars}}{{$.pass.teleport.user}}{{end}}`:                    "alice",
		`{{upper .pass.teleport.user}} {{.pass.teleport.user | lower}}`:               "ALICE alice",
		`[{{index .pass.teleport "url"}}][{{index (index .pass "my-vpn.eu") "url"}}]`: "[tp.example.com][]", // a field that may be empty
		`{{define "u"}}{{.pass.teleport.user}}{{end}}{{template "u" .}}`:              "alice",
		"cat ~/.pass.txt {{.vars.x}}":                                                 "cat ~/.pass.txt 1", // text is not a reference
	}
	for in, want := range cases {
		got, err := Render(in, d)
		if err != nil || got != want {
			t.Errorf("Render(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	asked = nil
	if _, err := Render("{{.vars.x}} plain", d); err != nil || len(asked) != 0 {
		t.Errorf("a template without .pass looked up %v (%v)", asked, err)
	}
	for _, bad := range []string{
		"{{.pass.nope.user}}",               // no such entry
		"{{.pass.my-vpn.eu.user}}",          // read as .pass.my minus ...
		`{{.pass.my-vpn.eu.url}}`,           //
		`{{(index .pass "my-vpn.eu").url}}`, // the field is not set: an error, not ""
		"{{.pass.teleport.password}}",       // never a field
		"{{index .pass .vars.x}}",           // the name must be written out
	} {
		if got, err := Render(bad, d); err == nil {
			t.Errorf("Render(%q) = %q, should fail", bad, got)
		}
	}
	if _, err := Render("{{.pass.teleport.user}}", Data{}); err == nil {
		t.Error("rendering .pass without a lookup should fail")
	}
	if Check("{{index .pass .vars.x}}") == nil || Check(`{{(index .pass "a-b").user}}`) != nil {
		t.Error("Check should refuse a computed entry name")
	}
	refs, err := PassRefs(`{{.pass.b.user}} {{(index .pass "a-1").url}} {{.pass.b.url}} {{index .pass "e" "user"}} {{.pass.f}} {{with .vars}}{{.pass.c.user}}{{$.pass.d.user}}{{end}}`)
	var got []string
	for _, r := range refs {
		got = append(got, r.Name+"/"+r.Field)
	}
	if err != nil || strings.Join(got, ",") != "a-1/url,b/url,b/user,d/user,e/user,f/" {
		t.Errorf("PassRefs = %v, %v", got, err)
	}
	// The fields are user and url; anything else, the password included, is refused by lint.
	for _, bad := range []string{"{{.pass.a.password}}", `{{(index .pass "a").pw}}`, `{{index .pass "a" "secret"}}`, "{{$.pass.a.User}}"} {
		if err := Check(bad); err == nil || !strings.Contains(err.Error(), "user and url") {
			t.Errorf("Check(%q) = %v, want the list of fields", bad, err)
		}
	}
}
