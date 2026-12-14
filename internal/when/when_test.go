package when

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/tmpl"
)

func TestCompileChecksTypes(t *testing.T) {
	for src, want := range map[string]string{
		`params.host`:                 "expected bool",
		`reg.x.rc + 1`:                "expected bool",
		`reg.x.code == 0`:             "code",
		`steps.a.outcome == 1`:        "mismatched types",
		`secret.x == ""`:              "unknown name secret",
		`pass.login.user == "me"`:     "unknown name pass",
		`reg[params.r].rc == 0`:       "reg must be followed by the name it reads",
		`len(steps) > 0`:              "steps must be followed by the name it reads",
		`params.host != "" &&`:        "unexpected token",
		` `:                           "is empty",
		`steps["a-b"].outcome == "x"`: "",
		`not (reg.x.out contains "y") or vars.v startsWith "p"`: "",
		`fail.step == "x" && fail.error matches "timeout"`:      "",
	} {
		_, err := Compile(src)
		switch {
		case want == "" && err != nil:
			t.Errorf("%q: %v", src, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%q: error %v, want it to contain %q", src, err, want)
		}
	}
}

func TestRefs(t *testing.T) {
	refs, err := Refs(`reg.x.rc == 0 && reg.x.out != "" && steps["a-b"].outputs.tag == params.p && steps.c[params.k] == "" && vars.v == fail.step`)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(refs)
	want := `[{reg [x rc]} {reg [x out]} {steps [a-b outputs tag]} {params [p]} {steps [c]} {params [k]} {vars [v]} {fail [step]}]`
	if got != want {
		t.Fatalf("refs:\n%s\nwant:\n%s", got, want)
	}
	if !ReadsResults(`steps.a.rc == 0`) || !ReadsResults(`reg.x.rc == 0`) || ReadsResults(`params.p == "x"`) {
		t.Fatal("ReadsResults")
	}
}

func TestEval(t *testing.T) {
	d := tmpl.Data{
		Vars:   map[string]string{"env": "prod"},
		Params: map[string]string{"host": "h1", "empty": ""},
		Reg: map[string]tmpl.Reg{
			"x":   {Out: "amd64", Rc: 0},
			"tok": {Rc: 0, Sensitive: true},
		},
		Steps: map[string]tmpl.StepResult{"a": {Outcome: "success", Outputs: map[string]string{"tag": "v1"}}},
		Fail:  map[string]string{"step": "2/2 › boom"},
	}
	for src, want := range map[string]bool{
		`params.host != ""`:                                           true,
		`params.empty != ""`:                                          false,
		`reg.x.out contains "amd" && reg.x.rc == 0`:                   true,
		`steps.a.outcome == "success" && steps.a.outputs.tag == "v1"`: true,
		`vars.env == "prod" and fail.step startsWith "2/2"`:           true,
		`reg.tok.rc == 0 && reg.tok.out == ""`:                        true, // never the value
		`false`:                                                       false,
	} {
		got, err := Eval(src, d)
		if err != nil || got != want {
			t.Errorf("%q = %v, %v; want %v", src, got, err, want)
		}
	}
	if _, err := Eval(`reg.skipped.rc == 0`, d); err == nil || !strings.Contains(err.Error(), `register "skipped" has not been set`) {
		t.Fatalf("a register that was never set must be an error, not rc 0: %v", err)
	}
}
