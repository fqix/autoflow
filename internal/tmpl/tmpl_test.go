package tmpl

import (
	"os/exec"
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
