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
        when: '{{.params.host}}'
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
		t.Fatal("max 默认值应为 1")
	}
	if f.Steps[1].Run.Shell != "echo done" || f.Steps[1].Kind() != "run" || f.Steps[0].Kind() != "interact" {
		t.Fatal("shell form / kind")
	}
	u := c.Flows["user"]
	if u.Steps[0].Ensure.Flow != "login" || u.Steps[1].Ensure.Params["host"] != "b" {
		t.Fatalf("ensure 简写: %+v %+v", u.Steps[0].Ensure, u.Steps[1].Ensure)
	}
	if c.Secrets["pw"].Source() != "keychain" || c.Secrets["otp"].Source() != "cotp" {
		t.Fatal("source")
	}
	if errs := Lint(c); len(errs) != 0 {
		t.Fatalf("sample 应通过 lint: %v", errs)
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
			t.Errorf("%s: 应报错", name)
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
		t.Fatal("目录合并失败")
	}
	if !strings.HasSuffix(c.Origin("flow", "a"), "20-flows.yml") {
		t.Fatalf("origin = %q", c.Origin("flow", "a"))
	}
	write("30-dup.yaml", "flows: {a: {steps: [{run: echo}]}}\n")
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "重复") {
		t.Fatalf("重复 flow 应报错: %v", err)
	}
}

func TestLintFindsProblems(t *testing.T) {
	cases := map[string]struct{ doc, want string }{
		"no source":      {"secrets: {a: {}}", "必须且只能指定一种来源"},
		"otp no name":    {"secrets: {a: {otp: {}}}", "otp.name 不能为空"},
		"otp bad name":   {"secrets: {a: {otp: {name: 'tele port'}}}", "otp.name"},
		"two sources":    {"secrets: {a: {env: X, command: y}}", "必须且只能指定一种来源"},
		"totp self":      {"secrets: {a: {totp: {seed: a}}}", "不能引用自己"},
		"totp bad seed":  {"secrets: {s: {cotp: {issuer: x}}, a: {totp: {seed: s}}}", "必须指向保存种子"},
		"bad algorithm":  {"secrets: {s: {env: S}, a: {totp: {seed: s, algorithm: md5}}}", "algorithm"},
		"empty steps":    {"flows: {a: {desc: x}}", "steps 不能为空"},
		"two kinds":      {"flows: {a: {steps: [{run: x, ensure: b}]}, b: {check: {run: x}, steps: [{run: y}]}}", "只能指定 run / interact / ensure 之一"},
		"unknown secret": {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, send: nope}]}}]}}", "不存在的 secret"},
		"send three":     {"secrets: {s: {env: S}}\nflows: {a: {steps: [{run: z, register: r}, {interact: {run: x, answers: [{expect: p, send: s, send_reg: r}]}}]}}", "只能三选一"},
		"send and text":  {"secrets: {s: {env: S}}\nflows: {a: {steps: [{interact: {run: x, answers: [{expect: p, send: s, text: y}]}}]}}", "只能三选一"},
		"bad regex":      {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: '(', text: y}]}}]}}", "正则无效"},
		"bad template":   {"flows: {a: {steps: [{run: 'echo {{.vars.x'}]}}", "模板错误"},
		"ensure missing": {"flows: {a: {steps: [{ensure: nope}]}}", "不存在的 flow"},
		"ensure nocheck": {"flows: {a: {steps: [{ensure: b}]}, b: {steps: [{run: x}]}}", "没有 check"},
		"ensure param":   {"flows: {a: {steps: [{ensure: {flow: b, params: {zz: 1}}}]}, b: {check: {run: x}, steps: [{run: y}]}}", "未声明的 param"},
		"cycle":          {"flows: {a: {check: {run: x}, steps: [{ensure: b}]}, b: {check: {run: x}, steps: [{ensure: a}]}}", "循环依赖"},
		"default allow":  {"flows: {a: {params: {h: {allow: [x], default: y}}, steps: [{run: z}]}}", "不在 allow"},
		"guard empty":    {"flows: {a: {guards: [{}], steps: [{run: z}]}}", "guards[0]"},
		"bad name":       {"flows: {1a: {steps: [{run: z}]}}", "名字只能以字母开头"},
		"group empty":    {"inventory: {g: []}", "分组为空"},
		"group space":    {"inventory: {g: [a b]}", "不能包含空白"},
		"group dash":     {"inventory: {g: [-oX]}", "不能以 - 开头"},
		"group dup":      {"inventory: {g: [a, a]}", "重复"},
		"allow_from":     {"flows: {a: {params: {h: {allow_from: nope}}, steps: [{run: z}]}}", "不存在的 inventory 分组"},
		"keep no flow":   {"keep: [{flow: nope}]", "不存在"},
		"keep no check":  {"flows: {a: {steps: [{run: z}]}}\nkeep: [{flow: a}]", "没有 check"},
		"keep rb noexp":  {"flows: {a: {check: {run: x}, steps: [{run: z}]}}\nkeep: [{flow: a, renew_before: 1h}]", "无法提前续期"},
		"keep interval":  {"flows: {a: {check: {run: x}, steps: [{run: z}]}}\nkeep: [{flow: a, interval: 5s}]", "interval 不能小于 30s"},
		"keep gap":       {"flows: {a: {check: {run: x}, steps: [{run: z}]}}\nkeep: [{flow: a, min_renew_gap: 10s}]", "min_renew_gap"},
		"keep dup":       {"flows: {a: {check: {run: x}, steps: [{run: z}]}}\nkeep: [{flow: a}, {flow: a}]", "重复的 keep"},
		"keep param":     {"flows: {a: {check: {run: x}, steps: [{run: z}]}}\nkeep: [{flow: a, params: {h: x}}]", "没有参数"},
		"keep allow":     {"flows: {a: {params: {h: {allow: [y]}}, check: {run: x}, steps: [{run: z}]}}\nkeep: [{flow: a, params: {h: x}}]", "不在允许列表"},
		"expires group":  {"flows: {a: {check: {run: x, expires: 'until \\S+'}, steps: [{run: z}]}}", "捕获组"},
		"layout alone":   {"flows: {a: {check: {run: x, expires_layout: '2006'}, steps: [{run: z}]}}", "expires_layout"},
		"sens no reg":    {"flows: {a: {steps: [{run: x, sensitive: true}]}}", "sensitive 只能用于带 register 的 run"},
		"sens interact":  {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, text: y}]}, register: r, sensitive: true}]}}", "sensitive 只能用于带 register 的 run"},
		"sens template":  {"flows: {a: {steps: [{run: x, register: tok, sensitive: true}, {run: 'echo {{.reg.tok.out}}'}]}}", "敏感 register"},
		"sens on_fail":   {"flows: {a: {steps: [{run: x, register: tok, sensitive: true}], on_fail: [{run: 'echo {{.reg.tok.out}}'}]}}", "敏感 register"},
		"send_reg later": {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, send_reg: tok}]}}, {run: y, register: tok}]}}", "定义在当前 step 之后"},
		"handoff echo":   {"flows: {a: {steps: [{interact: {run: x, answers: [{expect: p, text: y}], handoff: true, echo: false}}]}}", "需要 echo"},
		"keep handoff":   {"flows: {a: {check: {run: x}, steps: [{ensure: b}]}, b: {check: {run: x}, steps: [{interact: {run: x, answers: [{expect: p, text: y}], handoff: true}}]}}\nkeep: [{flow: a}]", "含有 handoff"},
		"two handoffs":   {"flows: {a: {check: {run: x}, steps: [{ensure: b}, {interact: {run: x, answers: [{expect: p, text: y}], handoff: true}}]}, b: {check: {run: x}, steps: [{interact: {run: x, answers: [{expect: p, text: y}], handoff: true}}]}}", "最多只能交还一次"},
		"on_fail ensure": {"flows: {a: {check: {run: x}, steps: [{run: x}], on_fail: [{ensure: a}]}}", "循环依赖"},
		"from default":   {"inventory: {g: [x]}\nflows: {a: {params: {h: {allow_from: g, default: y}}, steps: [{run: z}]}}", "不在 allow / allow_from"},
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
			t.Errorf("%s: 期望包含 %q 的错误，实际 %v", name, c.want, errs)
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
