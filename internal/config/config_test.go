package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = `
version: 1
vars:
  proxy: tp.example.com:443
secrets:
  pw: {keychain: {service: teleport}}
  otp: {cotp: {issuer: Teleport}}
flows:
  login:
    desc: demo
    params:
      host: {allow: [a, b], default: a}
    check: {run: "tsh status", ok: 'Valid until', not_ok: EXPIRED, timeout: 5s}
    steps:
      - interact:
          run: [tsh, login, "--proxy={{.vars.proxy}}"]
          answers:
            - {expect: 'password', send: pw}
            - {expect: 'OTP', send: otp, max: 2}
          success: ['Logged in']
        timeout: 1m
      - run: echo done
        register: out
        when: 'params.host != ""'
        retry: {times: 2, delay: 1s}
  user:
    steps:
      - ensure: login
      - ensure: {flow: login, params: {host: b}}
`

func TestParseSample(t *testing.T) {
	c, err := Parse([]byte(sample), "sample")
	if err != nil {
		t.Fatal(err)
	}
	f := c.Flows["login"]
	if f.Check.Timeout.D() != 5*time.Second || f.Steps[0].Timeout.D() != time.Minute {
		t.Fatalf("durations: %v %v", f.Check.Timeout, f.Steps[0].Timeout)
	}
	in := f.Steps[0].Interact
	if len(in.Run.Argv) != 3 || in.Run.Shell != "" || !in.EchoEnabled() {
		t.Fatalf("argv form: %+v", in.Run)
	}
	if in.Answers[0].MaxTimes() != 1 || in.Answers[1].MaxTimes() != 2 {
		t.Fatal("max should default to 1")
	}
	if f.Steps[1].Run.Shell != "echo done" || f.Steps[1].Kind() != "run" || f.Steps[0].Kind() != "interact" {
		t.Fatal("shell form / kind")
	}
	u := c.Flows["user"]
	if u.Steps[0].Ensure.Flow != "login" || u.Steps[1].Ensure.Params["host"] != "b" {
		t.Fatalf("ensure shorthand: %+v %+v", u.Steps[0].Ensure, u.Steps[1].Ensure)
	}
	if c.Secrets["pw"].Source() != "keychain" || c.Secrets["otp"].Source() != "cotp" {
		t.Fatal("source")
	}
	if errs := Lint(c); len(errs) != 0 {
		t.Fatalf("sample should pass lint: %v", errs)
	}
}

func TestParseRejectsUnknownFieldAndBadDuration(t *testing.T) {
	for name, doc := range map[string]string{
		"typo":     "flows: {a: {stepz: []}}",
		"duration": "flows: {a: {steps: [{run: x, timeout: 5 minutes}]}}",
		"version":  "version: 9",
		"command":  "flows: {a: {steps: [{run: {x: 1}}]}}",
	} {
		if _, err := Parse([]byte(doc), name); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLoadDirectoryMergesAndDetectsDuplicates(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("10-secrets.yaml", "secrets: {pw: {env: PW}}\n")
	write("20-flows.yml", "flows: {a: {steps: [{run: echo}]}}\n")
	write("notes.txt", "ignored")
	write(".hidden.yaml", "garbage: [")
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Secrets["pw"]; !ok || c.Flows["a"].Name != "a" {
		t.Fatal("directory merge failed")
	}
	if !strings.HasSuffix(c.Origin("flow", "a"), "20-flows.yml") {
		t.Fatalf("origin = %q", c.Origin("flow", "a"))
	}
	write("30-dup.yaml", "flows: {a: {steps: [{run: echo}]}}\n")
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "is defined in both") {
		t.Fatalf("duplicate flow should be an error: %v", err)
	}
}

func TestFlowSecrets(t *testing.T) {
	c, err := Parse([]byte(`
secrets:
  pw: {env: PW}
  seed: {keychain: {service: seed}}
  code: {totp: {seed: seed}}
  master: {env: M}
  cotp: {cotp: {issuer: X, master: master}}
  web: {otp: {name: web}}
  cleanup: {otp: {name: cleanup}}
  unused: {otp: {name: unused}}
flows:
  base:
    check: {run: x}
    steps:
      - interact: {run: x, answers: [{expect: a, send: pw}, {expect: b, send: code}, {expect: c, text: "y"}]}
    on_fail:
      - interact: {run: x, answers: [{expect: a, send: cleanup}]}
  top:
    steps:
      - ensure: base
      - browser: {state: s, actions: [{goto: "https://x"}, {fill: {selector: i, send: web}}, {fill: {selector: j, text: t}}]}
      - interact: {run: x, answers: [{expect: a, send: cotp}]}
  none: {steps: [{run: x}]}
`), "t.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for flow, want := range map[string]string{
		"base":    "cleanup code pw seed",
		"top":     "cleanup code cotp master pw seed web",
		"none":    "",
		"missing": "",
	} {
		if got := strings.Join(c.FlowSecrets(flow), " "); got != want {
			t.Errorf("FlowSecrets(%s) = %q, want %q", flow, got, want)
		}
	}
	if got := strings.Join(c.ExpandSecrets([]string{"code", "code", "nope"}), " "); got != "code nope seed" {
		t.Errorf("ExpandSecrets = %q", got)
	}
}

func TestOTPKeyOption(t *testing.T) {
	const flows = "flows: {a: {steps: [{run: x}]}}\n"
	for name, c := range map[string]struct{ doc, want string }{
		"keychain":    {"secrets: {m: {keychain: {service: autoflow, account: K}}}\notp_key: m\n", ""},
		"command":     {"secrets: {m: {command: 'pass show k'}}\notp_key: m\n", ""},
		"env":         {"secrets: {m: {env: K}}\notp_key: m\n", ""},
		"keepass":     {"secrets: {m: {keepass: {entry: autoflow/otp-key}}}\notp_key: m\n", ""},
		"keepass otp": {"secrets: {m: {keepass: {entry: vpn, otp: true}}}\notp_key: m\n", "is a keepass source that produces codes"},
		"unset":       {"secrets: {m: {env: K}}\n", ""},
		"unknown":     {"otp_key: nope\n", `otp_key: refers to unknown secret "nope"`},
		"otp":         {"secrets: {m: {otp: {name: x}}}\notp_key: m\n", "is a otp source"},
		"totp":        {"secrets: {s: {env: S}, m: {totp: {seed: s}}}\notp_key: m\n", "is a totp source"},
	} {
		cfg, err := Parse([]byte(c.doc+flows), "t.yaml")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		errs := Lint(cfg)
		if c.want == "" && len(errs) != 0 || c.want != "" && (len(errs) != 1 || !strings.Contains(errs[0].Error(), c.want)) {
			t.Errorf("%s: lint = %v, want %q", name, errs, c.want)
		}
	}
	// One place only, like every other name.
	dir := t.TempDir()
	for file, doc := range map[string]string{"a.yaml": "secrets: {m: {env: K}}\notp_key: m\n" + flows, "b.yaml": "otp_key: m\n"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "otp_key is defined in both") {
		t.Fatalf("otp_key in two files: %v", err)
	}
}

func TestKeepassOption(t *testing.T) {
	const flows = "flows: {a: {steps: [{run: x}]}}\n"
	for name, c := range map[string]struct{ doc, want string }{
		"keychain":       {"secrets: {p: {keychain: {service: autoflow, account: keepass}}}\nkeepass: {key: p}\n", ""},
		"command":        {"secrets: {p: {command: 'op read x'}}\nkeepass: {key: p, file: ~/s.kdbx, key_file: ~/k.key}\n", ""},
		"env":            {"secrets: {p: {env: P}}\nkeepass: {key: p}\n", ""},
		"no key":         {"keepass: {file: /tmp/s.kdbx}\n", ""},
		"unknown":        {"keepass: {key: nope}\n", `keepass.key: refers to unknown secret "nope"`},
		"keepass":        {"secrets: {p: {keepass: {entry: x}}}\nkeepass: {key: p}\n", "is a keepass source; the KeePass passphrase needs a keychain, command or env source"},
		"pass":           {"secrets: {p: {pass: {name: x}}}\nkeepass: {key: p}\n", "is a pass source"},
		"file spaces":    {"keepass: {file: ' /tmp/s.kdbx'}\n", "keepass.file"},
		"key_file space": {"keepass: {key_file: '/tmp/k '}\n", "keepass.key_file"},
		"unknown field":  {"keepass: {path: /tmp/s.kdbx}\n", "path"},
	} {
		cfg, err := Parse([]byte(c.doc+flows), "t.yaml")
		if err != nil {
			if c.want == "" || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		errs := Lint(cfg)
		if c.want == "" && len(errs) != 0 || c.want != "" && (len(errs) != 1 || !strings.Contains(errs[0].Error(), c.want)) {
			t.Errorf("%s: lint = %v, want %q", name, errs, c.want)
		}
	}
	dir := t.TempDir()
	for file, doc := range map[string]string{"a.yaml": "keepass: {file: /a.kdbx}\n" + flows, "b.yaml": "keepass: {key_file: /k}\n"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "keepass is defined in both") {
		t.Fatalf("keepass in two files: %v", err)
	}
}

func TestKeepassFiles(t *testing.T) {
	home, _ := os.UserHomeDir()
	t.Setenv(KeepassFileEnv, "")
	t.Setenv("XDG_DATA_HOME", "/data")
	for name, c := range map[string]struct {
		cfg           *Config
		env           string
		file, keyFile string
	}{
		"default":     {nil, "", "/data/autoflow/secrets.kdbx", ""},
		"env":         {&Config{}, "/env.kdbx", "/env.kdbx", ""},
		"config wins": {&Config{Keepass: &KeepassConfig{File: "~/s.kdbx", KeyFile: "~/k"}}, "/env.kdbx", filepath.Join(home, "s.kdbx"), filepath.Join(home, "k")},
		"only key":    {&Config{Keepass: &KeepassConfig{KeyFile: "/k"}}, "", "/data/autoflow/secrets.kdbx", "/k"},
	} {
		t.Setenv(KeepassFileEnv, c.env)
		if f, k := c.cfg.KeepassFiles(); f != c.file || k != c.keyFile {
			t.Errorf("%s: KeepassFiles = %q, %q; want %q, %q", name, f, k, c.file, c.keyFile)
		}
	}
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv(KeepassFileEnv, "")
	if f, _ := (*Config)(nil).KeepassFiles(); f != filepath.Join(home, ".local", "share", "autoflow", "secrets.kdbx") {
		t.Errorf("without XDG_DATA_HOME: %q", f)
	}
}

func TestLintAcceptsProxyFlow(t *testing.T) {
	c, err := Parse([]byte(`
flows:
  login: {check: {run: [true]}, steps: [{run: [true]}]}
  jump:
    params: {target: {required: true}}
    steps:
      - ensure: login
      - interact: {run: [ssh, -W, "{{.params.target}}", bastion], proxy: true, echo: false}
`), "proxy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if errs := Lint(c); len(errs) > 0 {
		t.Fatal(errs)
	}
	if !c.Flows["jump"].HasProxy() || c.Flows["login"].HasProxy() {
		t.Fatal("HasProxy")
	}
}

func TestLintAcceptsDAG(t *testing.T) {
	c, err := Parse([]byte(`
flows:
  g:
    max_parallel: 2
    steps:
      - {id: a, run: "echo a", register: ra}
      - {id: b, run: "echo b", register: rb}
      - {id: c, needs: [a, b], run: "echo {{.reg.ra.out}} {{.reg.rb.out}}"}
      - {id: d, needs: [c], run: "echo {{.reg.ra.rc}}", when: 'reg.rb.rc == 0'}
`), "dag.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if errs := Lint(c); len(errs) > 0 {
		t.Fatal(errs)
	}
	if !c.Flows["g"].IsDAG() {
		t.Fatal("IsDAG")
	}
}

func TestLintAcceptsOutputs(t *testing.T) {
	c, err := Parse([]byte(`
flows:
  seq:
    steps:
      - {id: a, run: "x", outputs: [tag], sensitive_outputs: [pw]}
      - {when: 'steps.a.outcome == "success"', run: "echo {{.steps.a.outputs.tag}} {{.steps.a.rc}}"}
      - interact: {run: "y", answers: [{expect: "P: ", send_reg: a.pw}, {expect: "T: ", send_reg: a.tag}]}
    on_fail:
      - run: "echo {{.steps.a.outcome}} {{.steps.a.outputs.tag}}"
  g:
    steps:
      - {id: a, run: "x", outputs: [tag]}
      - {id: b, needs: [a], run: "echo {{.steps.a.outputs.tag}}"}
`), "o.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if errs := Lint(c); len(errs) > 0 {
		t.Fatal(errs)
	}
}

func TestLintFindsProblems(t *testing.T) {
	cases := map[string]struct{ doc, want string }{
		"no source":                  {"secrets: {a: {}}", "set exactly one source"},
		"otp no name":                {"secrets: {a: {otp: {}}}", "otp.name must not be empty"},
		"otp bad name":               {"secrets: {a: {otp: {name: 'tele port'}}}", "otp.name"},
		"pass no name":               {"secrets: {a: {pass: {}}}", "pass.name must not be empty"},
		"pass bad name":              {"secrets: {a: {pass: {name: 'tele port'}}}", "pass.name"},
		"otp_key from pass":          {"secrets: {a: {pass: {name: k}}}\notp_key: a", "which the master key itself protects"},
		"pass computed name":         {"flows: {a: {steps: [{run: 'echo {{index .pass .params.x}}'}]}}", "index .pass needs the entry name"},
		"pass unknown field":         {"flows: {a: {steps: [{run: 'echo {{.pass.x.password}}'}]}}", "a password entry has the fields user and url"},
		"two sources":                {"secrets: {a: {env: X, command: y}}", "set exactly one source"},
		"keepass no entry":           {"secrets: {a: {keepass: {field: UserName}}}", "keepass.entry must not be empty"},
		"keepass leading slash":      {"secrets: {a: {keepass: {entry: /work/vpn}}}", "keepass.entry \"/work/vpn\" is invalid"},
		"keepass empty part":         {"secrets: {a: {keepass: {entry: work//vpn}}}", "keepass.entry"},
		"keepass trailing slash":     {"secrets: {a: {keepass: {entry: work/}}}", "keepass.entry"},
		"keepass field spaces":       {"secrets: {a: {keepass: {entry: vpn, field: ' UserName'}}}", "keepass.field"},
		"keepass and env":            {"secrets: {a: {keepass: {entry: vpn}, env: X}}", "set exactly one source"},
		"totp seed keepass otp":      {"secrets: {s: {keepass: {entry: vpn, otp: true}}, a: {totp: {seed: s}}}", "not a keepass source with otp: true"},
		"totp self":                  {"secrets: {a: {totp: {seed: a}}}", "must not refer to itself"},
		"totp bad seed":              {"secrets: {s: {cotp: {issuer: x}}, a: {totp: {seed: s}}}", "must point to a secret that stores the seed"},
		"bad algorithm":              {"secrets: {s: {env: S}, a: {totp: {seed: s, algorithm: md5}}}", "algorithm"},
		"empty steps":                {"flows: {a: {desc: x}}", "steps must not be empty"},
		"env bad name":               {"flows: {a: {steps: [{run: r, env: {'A-B': x}}]}}", "env: name \"A-B\""},
		"env reserved":               {"flows: {a: {steps: [{run: r, env: {AUTOFLOW_OUTPUT: x}}]}}", "cannot be overridden"},
		"env on ensure":              {"flows: {t: {check: {run: c}, steps: [{run: r}]}, a: {steps: [{ensure: t, cwd: /tmp}]}}", "env and cwd only apply to run and interact"},
		"env sensitive reg":          {"flows: {a: {steps: [{run: r, register: tok, sensitive: true}, {run: s, env: {T: '{{.reg.tok.out}}'}}]}}", "sensitive register"},
		"env bad tmpl":               {"flows: {a: {steps: [{run: r, cwd: '{{.params'}]}}", "cwd template error"},
		"dag env not needed":         {"flows: {a: {steps: [{id: x, run: r, register: out}, {id: y, needs: [], run: z}, {id: z, needs: [y], run: q, env: {V: '{{.reg.out.out}}'}}]}}", "which it does not need"},
		"interact nothing to do":     {"flows: {a: {steps: [{interact: {run: [x]}}]}}", "interact needs answers, or a success pattern"},
		"browser no actions":         {"flows: {a: {steps: [{browser: {state: s}}]}}", "browser.actions must not be empty"},
		"browser bad state":          {"flows: {a: {steps: [{browser: {state: 'a/b', actions: [{goto: x}]}}]}}", "session name"},
		"browser bad tmpl":           {"flows: {a: {steps: [{browser: {state: 'web-{{.params', actions: [{goto: x}]}}]}}", "state template error"},
		"browser two kinds":          {"flows: {a: {steps: [{browser: {state: s, actions: [{goto: x, click: y}]}}]}}", "exactly one of goto / fill"},
		"browser fill none":          {"flows: {a: {steps: [{browser: {state: s, actions: [{fill: {selector: x}}]}}]}}", "fill must set exactly one"},
		"browser fill secret":        {"flows: {a: {steps: [{browser: {state: s, actions: [{fill: {selector: x, send: nope}}]}}]}}", "fill.send refers to unknown secret"},
		"browser bad wait":           {"flows: {a: {steps: [{browser: {state: s, actions: [{wait_url: '('}]}}]}}", "wait_url invalid regexp"},
		"browser press":              {"flows: {a: {steps: [{browser: {state: s, actions: [{press: {selector: x}}]}}]}}", "press needs selector and key"},
		"check browser mixed":        {"flows: {a: {check: {run: x, browser: {state: s, goto: u, expect_url: y}}, steps: [{run: z}]}}", "cannot be combined"},
		"check browser none":         {"flows: {a: {check: {browser: {state: s, goto: u}}, steps: [{run: z}]}}", "needs expect_url and / or expect_selector"},
		"dag unknown need":           {"flows: {a: {steps: [{id: x, run: r}, {needs: [nope], run: r}]}}", "unknown step id"},
		"dag self need":              {"flows: {a: {steps: [{id: x, needs: [x], run: r}]}}", "needs itself"},
		"dag cycle":                  {"flows: {a: {steps: [{id: x, needs: [y], run: r}, {id: y, needs: [x], run: r}]}}", "flow a: needs cycle: edge between 'x' and 'y' would create a loop"},
		"dag dup id":                 {"flows: {a: {steps: [{id: x, run: r}, {id: x, needs: [x], run: r}]}}", "duplicate step id"},
		"dag reg not needed":         {"flows: {a: {steps: [{id: x, run: r, register: out}, {id: y, needs: [], run: z}, {id: z, needs: [y], run: 'echo {{.reg.out.out}}'}]}}", "which it does not need"},
		"dag handoff":                {"flows: {a: {steps: [{id: x, run: r}, {needs: [x], interact: {run: s, answers: [{expect: p, text: t}], handoff: true}}]}}", "cannot use handoff or proxy"},
		"dag on_fail needs":          {"flows: {a: {steps: [{id: x, run: r}, {needs: [x], run: s}], on_fail: [{needs: [x], run: c}]}}", "on_fail runs in order"},
		"dag dup register":           {"flows: {a: {steps: [{id: x, run: r, register: t}, {id: y, run: s, register: t}, {needs: [x], run: z}]}}", "both register"},
		"dag max_parallel":           {"flows: {a: {max_parallel: -1, steps: [{id: x, run: r}, {needs: [x], run: s}]}}", "max_parallel must not be negative"},
		"max_parallel no dag":        {"flows: {a: {max_parallel: 2, steps: [{run: r}]}}", "only applies when steps use needs"},
		"outputs no id":              {"flows: {a: {steps: [{run: r, outputs: [x]}]}}", "need an id"},
		"outputs bad name":           {"flows: {a: {steps: [{id: s, run: r, outputs: [a-b]}]}}", "output name"},
		"outputs dup":                {"flows: {a: {steps: [{id: s, run: r, outputs: [k], sensitive_outputs: [k]}]}}", "declared twice"},
		"outputs browser":            {"flows: {a: {steps: [{id: s, browser: {actions: [{goto: u}]}, outputs: [k]}]}}", "needs a read action with as: k"},
		"outputs ensure":             {"flows: {a: {steps: [{id: s, ensure: b, outputs: [k]}]}, b: {check: {run: x}, steps: [{run: x}]}}", "only apply to run, interact and browser steps"},
		"browser select none":        {"flows: {a: {steps: [{browser: {actions: [{select: {selector: x}}]}}]}}", "select must set exactly one of value"},
		"browser select both":        {"flows: {a: {steps: [{browser: {actions: [{select: {selector: x, value: v, label: l}}]}}]}}", "select must set exactly one of value"},
		"browser select selector":    {"flows: {a: {steps: [{browser: {actions: [{select: {value: v}}]}}]}}", "select.selector must not be empty"},
		"browser read name":          {"flows: {a: {steps: [{browser: {actions: [{read: {selector: x, as: a-b}}]}}]}}", "read.as \"a-b\" must start with a letter"},
		"browser read twice":         {"flows: {a: {steps: [{browser: {actions: [{read: {selector: x, as: k}}, {read: {selector: y, as: k}}]}}]}}", "is already read by an earlier action"},
		"browser read match":         {"flows: {a: {steps: [{browser: {actions: [{read: {selector: x, as: k, match: '('}}]}}]}}", "read.match invalid regexp"},
		"browser fill from unread":   {"flows: {a: {steps: [{browser: {actions: [{fill: {selector: x, from: k}}, {read: {selector: y, as: k}}]}}]}}", "which no earlier read action of this step reads"},
		"browser fill from and text": {"flows: {a: {steps: [{browser: {actions: [{read: {selector: y, as: k}}, {fill: {selector: x, from: k, text: t}}]}}]}}", "fill must set exactly one"},
		"browser window":             {"flows: {a: {steps: [{browser: {actions: [{window: popup}]}}]}}", "window must be new"},
		"browser window empty":       {"flows: {a: {steps: [{browser: {actions: [{window: {}}]}}]}}", "window must be new"},
		"browser window url":         {"flows: {a: {steps: [{browser: {actions: [{window: {url: '('}}]}}]}}", "window.url invalid regexp"},
		"browser if unread":          {"flows: {a: {steps: [{browser: {actions: [{if: {read: q, match: x}, goto: u}]}}]}}", "if.read refers to \"q\", which no earlier read action"},
		"browser if no match":        {"flows: {a: {steps: [{browser: {actions: [{read: {selector: s, as: q}}, {if: {read: q}, goto: u}]}}]}}", "if.match must not be empty"},
		"browser if bad match":       {"flows: {a: {steps: [{browser: {actions: [{read: {selector: s, as: q}}, {if: {read: q, match: '('}, goto: u}]}}]}}", "if.match invalid regexp"},
		"browser if alone":           {"flows: {a: {steps: [{browser: {actions: [{read: {selector: s, as: q}}, {if: {read: q, match: x}}]}}]}}", "exactly one of goto / fill"},
		"browser frame tmpl":         {"flows: {a: {steps: [{browser: {actions: [{frame: '{{.params'}]}}]}}", "frame template error"},
		"browser frame null":         {"flows: {a: {steps: [{browser: {actions: [{frame: }]}}]}}", "exactly one of goto / fill"},
		"outputs on_fail":            {"flows: {a: {steps: [{run: r}], on_fail: [{id: s, run: r, outputs: [k]}]}}", "not on_fail"},
		"steps unknown id":           {"flows: {a: {steps: [{run: 'echo {{.steps.nope.outcome}}'}]}}", "which no step has"},
		"steps undeclared":           {"flows: {a: {steps: [{id: s, run: r}, {run: 'echo {{.steps.s.outputs.k}}'}]}}", "does not declare"},
		"steps sensitive tmpl":       {"flows: {a: {steps: [{id: s, run: r, sensitive_outputs: [k]}, {run: 'echo {{.steps.s.outputs.k}}'}]}}", "send it with send_reg"},
		"steps before run":           {"flows: {a: {steps: [{run: 'echo {{.steps.s.outputs.k}}'}, {id: s, run: r, outputs: [k]}]}}", "has not run yet"},
		"steps dashed id":            {"flows: {a: {steps: [{id: s-1, run: r, outputs: [k]}, {run: 'echo {{.steps.s-1.rc}}'}]}}", "cannot read an id with '-'"},
		"steps self":                 {"flows: {a: {steps: [{id: s, run: 'echo {{.steps.s.rc}}'}]}}", "has not run yet"},
		"send_reg output undeclared": {"secrets: {o: {env: O}}\nflows: {a: {steps: [{id: s, run: r}, {interact: {run: x, answers: [{expect: p, send_reg: s.k}]}}]}}", "send_reg refers to"},
		"dag steps not needed":       {"flows: {a: {steps: [{id: s, run: r, outputs: [k]}, {id: y, run: z}, {id: t, needs: [y], run: 'echo {{.steps.s.outputs.k}}'}]}}", "uses step \"s\", which it does not need"},
		"dag send_reg not needed":    {"flows: {a: {steps: [{id: s, run: r, sensitive_outputs: [k]}, {id: y, run: z}, {id: t, needs: [y], interact: {run: x, answers: [{expect: p, send_reg: s.k}]}}]}}", "which it does not need"},
		"proxy not last":             {"flows: {a: {steps: [{interact: {run: x, proxy: true}}, {run: y}]}}", "proxy must be the last step"},
		"proxy on_fail":              {"flows: {a: {steps: [{run: y}], on_fail: [{interact: {run: x, proxy: true}}]}}", "not in on_fail"},
		"proxy check":                {"flows: {a: {check: {run: c}, steps: [{interact: {run: x, proxy: true}}]}}", "must not have a check"},
		"proxy handoff":              {"flows: {a: {steps: [{interact: {run: x, proxy: true, handoff: true}}]}}", "proxy and handoff are mutually exclusive"},
		"proxy retry":                {"flows: {a: {steps: [{interact: {run: x, proxy: true}, retry: {times: 2}}]}}", "cannot retry"},
		"proxy ensured":              {"flows: {a: {steps: [{ensure: b}]}, b: {steps: [{interact: {run: x, proxy: true}}]}}", "only autoflow proxy can run it"},
		"two kinds":                  {"flows: {a: {steps: [{run: x, ensure: b}]}, b: {check: {run: x}, steps: [{run: y}]}}", "must set exactly one of run / interact / ensure"},
		"unknown secret":             {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, send: nope}]}}]}}", "refers to unknown secret"},
		"send three":                 {"secrets: {s: {env: S}}\nflows: {a: {steps: [{run: z, register: r}, {interact: {run: x, answers: [{expect: p, send: s, send_reg: r}]}}]}}", "send, text and send_reg are mutually exclusive"},
		"send and text":              {"secrets: {s: {env: S}}\nflows: {a: {steps: [{interact: {run: x, answers: [{expect: p, send: s, text: y}]}}]}}", "send, text and send_reg are mutually exclusive"},
		"bad regex":                  {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: '(', text: y}]}}]}}", "invalid regexp"},
		"bad template":               {"flows: {a: {steps: [{run: 'echo {{.vars.x'}]}}", "template error"},
		"when template":              {"flows: {a: {params: {h: {}}, steps: [{run: x, when: '{{.params.h}}'}]}}", "steps[0].when: "},
		"when not bool":              {"flows: {a: {params: {h: {}}, steps: [{run: x, when: 'params.h'}]}}", "steps[0].when: expected bool"},
		"when unknown var":           {"flows: {a: {steps: [{run: x, when: 'vars.nope == \"\"'}]}}", "reads vars.nope, which is not defined"},
		"when unknown param":         {"flows: {a: {steps: [{run: x, when: 'params.nope == \"\"'}]}}", "reads params.nope, which the flow does not declare"},
		"when dynamic name":          {"flows: {a: {params: {h: {}}, steps: [{run: x, register: r}, {run: y, when: 'reg[params.h].rc == 0'}]}}", "reg must be followed by the name it reads"},
		"when fail in steps":         {"flows: {a: {steps: [{run: x, when: 'fail.step == \"\"'}]}}", "reads fail, which is only set in on_fail"},
		"when fail key":              {"flows: {a: {steps: [{run: x}], on_fail: [{run: y, when: 'fail.rc == \"\"'}]}}", "reads fail.rc; fail has step and error"},
		"when reg later":             {"flows: {a: {steps: [{run: x, when: 'reg.r.rc == 0'}, {run: y, register: r}]}}", `steps[0].when uses register "r", which no earlier step registers`},
		"when reg sensitive":         {"flows: {a: {steps: [{run: x, register: tok, sensitive: true}, {run: y, when: 'reg.tok.out != \"\"'}]}}", `uses the output of sensitive register "tok"`},
		"when step unknown":          {"flows: {a: {steps: [{run: x, when: 'steps.nope.rc == 0'}]}}", `refers to step id "nope", which no step has`},
		"when step later":            {"flows: {a: {steps: [{run: x, when: 'steps.b.rc == 0'}, {id: b, run: y}]}}", `uses step "b", which has not run yet`},
		"when output undeclared":     {"flows: {a: {steps: [{id: a, run: x}, {run: y, when: 'steps.a.outputs.k == \"\"'}]}}", `uses output "k" of step "a", which that step does not declare`},
		"when output sensitive":      {"flows: {a: {steps: [{id: a, run: x, sensitive_outputs: [k]}, {run: y, when: 'steps.a.outputs.k == \"\"'}]}}", "uses sensitive output a.k"},
		"dag when reg not needed":    {"flows: {a: {steps: [{id: x, run: r, register: out}, {id: y, needs: [], run: z}, {id: z, needs: [y], run: q, when: 'reg.out.rc == 0'}]}}", `uses register "out" from x, which it does not need`},
		"dag when step not needed":   {"flows: {a: {steps: [{id: x, run: r}, {id: y, needs: [], run: z}, {id: z, needs: [y], run: q, when: 'steps.x.outcome == \"success\"'}]}}", `uses step "x", which it does not need`},
		"shell run":                  {"flows: {a: {steps: [{run: 'echo \"{{.vars.x}}'}]}}", "steps[0].run shell syntax error at line 1, column 6: reached EOF without closing quote `\"`"},
		"shell interact":             {"flows: {a: {steps: [{interact: {run: 'ssh {{.vars.h}} && ', answers: [{expect: p, text: t}]}}]}}", "steps[0].interact.run shell syntax error at line 1, column 17: `&&` must be followed by a statement"},
		"shell check":                {"flows: {a: {check: {run: 'if true; then x'}, steps: [{run: x}]}}", "check.run shell syntax error at line 1, column 1: `if` statement must end with `fi`"},
		"shell on_fail":              {"flows: {a: {steps: [{run: x}], on_fail: [{run: 'echo $(date'}]}}", "on_fail[0].run shell syntax error at line 1, column 6: reached EOF without matching `$(` with `)`"},
		"shell secret command":       {"secrets: {s: {command: \"printf '%s\"}}", "secret s: command shell syntax error at line 1, column 8: reached EOF without closing quote `'`"},
		"ensure missing":             {"flows: {a: {steps: [{ensure: nope}]}}", "refers to unknown flow"},
		"ensure nocheck":             {"flows: {a: {steps: [{ensure: b}]}, b: {steps: [{run: x}]}}", "has no check, so it cannot tell"},
		"ensure param":               {"flows: {a: {steps: [{ensure: {flow: b, params: {zz: 1}}}]}, b: {check: {run: x}, steps: [{run: y}]}}", "which flow \"b\" does not declare"},
		"cycle":                      {"flows: {a: {check: {run: x}, steps: [{ensure: b}]}, b: {check: {run: x}, steps: [{ensure: a}]}}", "ensure dependency cycle: edge between 'a' and 'b' would create a loop"},
		"default allow":              {"flows: {a: {params: {h: {allow: [x], default: y}}, steps: [{run: z}]}}", "is not in allow"},
		"guard empty":                {"flows: {a: {guards: [{}], steps: [{run: z}]}}", "guards[0]"},
		"bad name":                   {"flows: {1a: {steps: [{run: z}]}}", "name must start with a letter"},
		"group empty":                {"inventory: {g: []}", "group is empty"},
		"group space":                {"inventory: {g: [a b]}", "must not be empty or contain whitespace"},
		"group dash":                 {"inventory: {g: [-oX]}", "must not start with -"},
		"group dup":                  {"inventory: {g: [a, a]}", "duplicate member"},
		"allow_from":                 {"flows: {a: {params: {h: {allow_from: nope}}, steps: [{run: z}]}}", "allow_from refers to unknown inventory group"},
		"expires group":              {"flows: {a: {check: {run: x, expires: 'until \\S+'}, steps: [{run: z}]}}", "needs at least one capture group"},
		"layout alone":               {"flows: {a: {check: {run: x, expires_layout: '2006'}, steps: [{run: z}]}}", "expires_layout"},
		"sens no reg":                {"flows: {a: {steps: [{run: x, sensitive: true}]}}", "sensitive only applies to a run step with register"},
		"sens interact":              {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, text: y}]}, register: r, sensitive: true}]}}", "sensitive only applies to a run step with register"},
		"sens template":              {"flows: {a: {steps: [{run: x, register: tok, sensitive: true}, {run: 'echo {{.reg.tok.out}}'}]}}", "uses the output of sensitive register"},
		"sens on_fail":               {"flows: {a: {steps: [{run: x, register: tok, sensitive: true}], on_fail: [{run: 'echo {{.reg.tok.out}}'}]}}", "uses the output of sensitive register"},
		"send_reg later":             {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, send_reg: tok}]}}, {run: y, register: tok}]}}", "is defined after this step"},
		"handoff echo":               {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, text: y}], handoff: true, echo: false}}]}}", "handoff requires echo"},
		"two handoffs":               {"flows: {a: {check: {run: x}, steps: [{ensure: b}, {interact: {run: x, answers: [{expect: p, text: y}], handoff: true}}]}, b: {check: {run: x}, steps: [{interact: {run: x, answers: [{expect: p, text: y}], handoff: true}}]}}", "can hand the terminal back only once"},
		"on_fail ensure":             {"flows: {a: {check: {run: x}, steps: [{run: x}], on_fail: [{ensure: a}]}}", "ensure dependency cycle: flow a ensures itself"},
		"from default":               {"inventory: {g: [x]}\nflows: {a: {params: {h: {allow_from: g, default: y}}, steps: [{run: z}]}}", "is not in allow / allow_from"},
	}
	for name, c := range cases {
		cfg, err := Parse([]byte(c.doc), name)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		errs := Lint(cfg)
		found := false
		for _, e := range errs {
			if strings.Contains(e.Error(), c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want an error containing %q, got %v", name, c.want, errs)
		}
	}
}

func TestLintReportsEveryCycle(t *testing.T) {
	doc := `
flows:
  a:
    steps:
      - {id: p, needs: [r], run: x}
      - {id: q, needs: [p], run: x}
      - {id: r, needs: [q], run: x}
      - {id: s, needs: [t], run: x}
      - {id: t, needs: [s, p], run: x}
  e1: {check: {run: x}, steps: [{ensure: e2}]}
  e2: {check: {run: x}, steps: [{ensure: e1}]}
  e3: {check: {run: x}, steps: [{ensure: e3}], on_fail: [{ensure: e3}]}
`
	cfg, err := Parse([]byte(doc), "t")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range Lint(cfg) {
		if strings.Contains(e.Error(), "cycle") {
			got = append(got, e.Error())
		}
	}
	want := []string{
		"flow a: needs cycle: edge between 'q' and 'r' would create a loop",
		"flow a: needs cycle: edge between 's' and 't' would create a loop",
		"ensure dependency cycle: edge between 'e1' and 'e2' would create a loop",
		"ensure dependency cycle: flow e3 ensures itself",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("cycles:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A string with {{ in a valid expression is not taken for a template.
func TestLintWhenWithBracesInString(t *testing.T) {
	cfg, err := Parse([]byte(`flows: {a: {steps: [{run: x, register: page}, {run: y, when: 'reg.page.out contains "{{"'}]}}`), "t")
	if err != nil {
		t.Fatal(err)
	}
	if errs := Lint(cfg); len(errs) > 0 {
		t.Fatal(errs)
	}
}

func TestAncestors(t *testing.T) {
	steps := []Step{
		{ID: "a"},
		{ID: "b", Needs: []string{"a"}},
		{ID: "c", Needs: []string{"b", "nope"}},
		{ID: "d"},
		{Needs: []string{"c"}}, // no id: a vertex of its own all the same
	}
	anc := Ancestors(steps)
	want := []map[int]bool{{}, {0: true}, {0: true, 1: true}, {}, {0: true, 1: true, 2: true}}
	for i := range want {
		if len(anc[i]) != len(want[i]) {
			t.Fatalf("steps[%d]: ancestors %v, want %v", i, anc[i], want[i])
		}
		for j := range want[i] {
			if !anc[i][j] {
				t.Fatalf("steps[%d]: ancestors %v, want %v", i, anc[i], want[i])
			}
		}
	}
}

func TestAllowedUnion(t *testing.T) {
	c, err := Parse([]byte("inventory: {g: [b, c]}\nflows: {a: {params: {h: {allow: [a, b], allow_from: g, default: c}}, steps: [{run: z}]}}"), "t")
	if err != nil {
		t.Fatal(err)
	}
	if errs := Lint(c); len(errs) != 0 {
		t.Fatal(errs)
	}
	if got := strings.Join(c.Allowed(c.Flows["a"].Params["h"]), ","); got != "a,b,c" {
		t.Fatalf("Allowed = %s", got)
	}
}

// The shipped examples must stay valid, each file alone and the directory as a whole.
func TestExamplesLint(t *testing.T) {
	dir := filepath.Join("..", "..", "examples")
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) < 5 {
		t.Fatalf("examples: %v %v", files, err)
	}
	for _, p := range append(files, dir) {
		if strings.HasPrefix(filepath.Base(p), ".") {
			continue // e.g. AppleDouble ._x.yaml files from a tar made on macOS; Load skips them too
		}
		c, err := Load(p)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		if errs := Lint(c); len(errs) > 0 {
			t.Errorf("%s: %v", p, errs)
		}
	}
}

// Lint reports the same problems in the same order on every run, also where they come from maps.
func TestLintOrderIsStable(t *testing.T) {
	doc := `
flows:
  target:
    check: {run: x}
    params: {a: {}}
    steps: [{run: x}]
  f:
    params: {2b: {}, 1a: {}}
    check: {run: x, expires: '(', expires_in: '('}
    steps:
      - ensure: {flow: target, params: {y: "{{.steps.s3.rc}}", x: "{{.steps.s2.rc}}"}}
      - {id: s2, run: x}
      - {id: s3, run: x}
`
	cfg, err := Parse([]byte(doc), "t")
	if err != nil {
		t.Fatal(err)
	}
	lint := func() string {
		var s []string
		for _, e := range Lint(cfg) {
			s = append(s, e.Error())
		}
		return strings.Join(s, "\n")
	}
	first := lint()
	for range 50 {
		if got := lint(); got != first {
			t.Fatalf("lint order changed between runs:\n%s\n---\n%s", first, got)
		}
	}
	// Each pair comes from one map and is reported in key order.
	for _, pair := range [][2]string{
		{`param "1a"`, `param "2b"`},
		{"check.expires invalid", "check.expires_in invalid"},
		{`passes param "x"`, `passes param "y"`},
		{`uses step "s2"`, `uses step "s3"`},
	} {
		i, j := strings.Index(first, pair[0]), strings.Index(first, pair[1])
		if i < 0 || j < 0 || i > j {
			t.Errorf("want %q before %q in:\n%s", pair[0], pair[1], first)
		}
	}
}

// Of several names two files both define, the first by name is reported, on every load.
func TestLoadReportsTheSameDuplicate(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"10.yaml": "vars: {b: 1, a: 1}\n",
		"20.yaml": "vars: {b: 2, a: 2}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 30 {
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), `var "a" is defined in both`) {
			t.Fatalf(`want var "a" reported, got %v`, err)
		}
	}
}
