package config

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fqix/autoflow/internal/tmpl"
)

var (
	nameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	// otpNameRe matches secret.ValidOTPName (kept here to avoid an import cycle).
	otpNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)
	regOutRe  = regexp.MustCompile(`\.reg\.([A-Za-z][A-Za-z0-9_]*)\.out\b`)
)

// Lint checks references, regexps, templates and constraints and returns every problem (empty means OK).
func Lint(c *Config) []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	for _, name := range sortedKeys(c.Vars) {
		if !nameRe.MatchString(name) {
			add("var %q: 名字只能以字母开头，包含字母、数字、_ -", name)
		}
	}
	for _, name := range sortedKeys(c.Secrets) {
		lintSecret(c, name, c.Secrets[name], add)
	}
	for _, name := range c.GroupNames() {
		lintGroup(name, c.Inventory[name], add)
	}
	for _, name := range c.FlowNames() {
		lintFlow(c, name, c.Flows[name], add)
	}
	seenKeep := map[string]bool{}
	for i, k := range c.Keep {
		lintKeep(c, i, k, seenKeep, add)
	}
	for _, name := range c.FlowNames() {
		// After a handoff the terminal stays with the user until the process exits;
		// a second handoff in the same run would compete for the same stdin.
		if n := c.HandoffCount(name); n > 1 {
			add("flow %s: 含有 %d 个 handoff step（包括经 ensure 引入的）；一次运行最多只能交还一次终端", name, n)
		}
	}
	if cyc := findEnsureCycle(c); cyc != "" {
		add("ensure 存在循环依赖: %s", cyc)
	}
	return errs
}

func lintKeep(c *Config, i int, k KeepEntry, seen map[string]bool, add func(string, ...any)) {
	where := fmt.Sprintf("keep[%d]", i)
	f, ok := c.Flows[k.Flow]
	if !ok {
		add("%s: flow %q 不存在", where, k.Flow)
		return
	}
	where += "(" + k.ID() + ")"
	if f.Check == nil {
		add("%s: flow %s 没有 check，无法判断会话是否有效", where, k.Flow)
	}
	if c.UsesHandoff(k.Flow) {
		add("%s: flow %s（或它 ensure 的 flow）含有 handoff，后台续期不能交还终端", where, k.Flow)
	}
	for pk, pv := range k.Params {
		p, ok := f.Params[pk]
		if !ok {
			add("%s: flow %s 没有参数 %q", where, k.Flow, pk)
			continue
		}
		if p.Restricted() && !slices.Contains(c.Allowed(p), pv) {
			add("%s: 参数 %s=%q 不在允许列表里", where, pk, pv)
		}
	}
	for pk, p := range f.Params {
		if _, given := k.Params[pk]; !given && p.Required {
			add("%s: 缺少必填参数 %s", where, pk)
		}
	}
	d := k.KeepDefaults()
	if d.Interval.D() < 30*time.Second {
		add("%s: interval 不能小于 30s", where)
	}
	if d.MinRenewGap.D() < time.Minute {
		add("%s: min_renew_gap 不能小于 1m（防止反复登录）", where)
	}
	if k.RenewBefore != 0 && !f.Check.HasExpiry() {
		add("%s: 设置了 renew_before，但 flow %s 的 check 没有 expires / expires_in，无法提前续期", where, k.Flow)
	}
	if seen[k.ID()] {
		add("%s: 重复的 keep 条目", where)
	}
	seen[k.ID()] = true
}

func lintGroup(name string, members []string, add func(string, ...any)) {
	where := "inventory " + name
	if !nameRe.MatchString(name) {
		add("%s: 名字只能以字母开头，包含字母、数字、_ -", where)
	}
	if len(members) == 0 {
		add("%s: 分组为空", where)
	}
	seen := map[string]bool{}
	for _, m := range members {
		switch {
		case strings.TrimSpace(m) == "" || strings.ContainsAny(m, " \t\n,"):
			add("%s: 成员 %q 不能为空，也不能包含空白或逗号", where, m)
		case strings.HasPrefix(m, "-"):
			add("%s: 成员 %q 不能以 - 开头（会被当成命令行选项）", where, m)
		case seen[m]:
			add("%s: 成员 %q 重复", where, m)
		}
		seen[m] = true
	}
}

func lintSecret(c *Config, name string, s Secret, add func(string, ...any)) {
	where := "secret " + name
	if !nameRe.MatchString(name) {
		add("%s: 名字只能以字母开头，包含字母、数字、_ -", where)
	}
	switch s.Source() {
	case "":
		add("%s: 必须且只能指定一种来源（keychain / cotp / totp / otp / command / env）", where)
	case "keychain":
		if s.Keychain.Service == "" {
			add("%s: keychain.service 不能为空", where)
		}
	case "otp":
		if s.OTP.Name == "" {
			add("%s: otp.name 不能为空（autoflow otp list 查看已有账号）", where)
		} else if !otpNameRe.MatchString(s.OTP.Name) {
			add("%s: otp.name %q 无效：以字母开头，只含字母、数字和 . _ -", where, s.OTP.Name)
		}
	case "cotp":
		if s.Cotp.Issuer == "" {
			add("%s: cotp.issuer 不能为空", where)
		}
		if m := s.Cotp.Master; m != "" {
			if _, ok := c.Secrets[m]; !ok {
				add("%s: cotp.master 引用了不存在的 secret %q", where, m)
			} else if m == name {
				add("%s: cotp.master 不能引用自己", where)
			}
		}
	case "totp":
		t := s.TOTP
		if t.Seed == "" {
			add("%s: totp.seed 不能为空（保存 base32 种子的 secret 名）", where)
		} else if t.Seed == name {
			add("%s: totp.seed 不能引用自己", where)
		} else if seed, ok := c.Secrets[t.Seed]; !ok {
			add("%s: totp.seed 引用了不存在的 secret %q", where, t.Seed)
		} else if src := seed.Source(); src == "totp" || src == "cotp" {
			add("%s: totp.seed 必须指向保存种子的 secret，不能是 %s", where, src)
		}
		if t.Digits != 0 && (t.Digits < 6 || t.Digits > 10) {
			add("%s: totp.digits 必须在 6–10 之间", where)
		}
		if t.Period < 0 {
			add("%s: totp.period 不能为负", where)
		}
		switch strings.ToLower(t.Algorithm) {
		case "", "sha1", "sha256", "sha512":
		default:
			add("%s: totp.algorithm 只支持 sha1 / sha256 / sha512", where)
		}
	}
}

func lintFlow(c *Config, name string, f *Flow, add func(string, ...any)) {
	where := "flow " + name
	if !nameRe.MatchString(name) {
		add("%s: 名字只能以字母开头，包含字母、数字、_ -", where)
	}
	if len(f.Steps) == 0 {
		add("%s: steps 不能为空", where)
	}
	for pname, p := range f.Params {
		if !nameRe.MatchString(pname) {
			add("%s: param %q 名字只能以字母开头，包含字母、数字、_ -", where, pname)
		}
		if p.AllowFrom != "" {
			if _, ok := c.Inventory[p.AllowFrom]; !ok {
				add("%s: param %q 的 allow_from 引用了不存在的 inventory 分组 %q", where, pname, p.AllowFrom)
			}
		}
		if p.Default != "" && p.Restricted() && !slices.Contains(c.Allowed(p), p.Default) {
			add("%s: param %q 的 default %q 不在 allow / allow_from 列表里", where, pname, p.Default)
		}
		if p.Required && p.Default != "" {
			add("%s: param %q 同时设置了 required 和 default", where, pname)
		}
	}
	// Outputs of sensitive registers must never appear in templates (they would end up in argv or logs).
	sensitive := map[string]bool{}
	for _, st := range append(append([]Step{}, f.Steps...), f.OnFail...) {
		if st.Sensitive && st.Register != "" {
			sensitive[st.Register] = true
		}
	}
	checkTmpl := func(ctx, s string) {
		if err := tmpl.Check(s); err != nil {
			add("%s: %s 模板错误: %w", where, ctx, err)
		}
		for _, m := range regOutRe.FindAllStringSubmatch(s, -1) {
			if sensitive[m[1]] {
				add("%s: %s 引用了敏感 register %q 的输出；敏感值只能用 interact 的 send_reg 发送", where, ctx, m[1])
			}
		}
	}
	checkCmd := func(ctx string, cmd Command) {
		if cmd.IsZero() {
			add("%s: %s 命令为空", where, ctx)
			return
		}
		checkTmpl(ctx, cmd.Shell)
		for _, a := range cmd.Argv {
			checkTmpl(ctx, a)
		}
	}
	checkRe := func(ctx, re string) {
		if re == "" {
			return
		}
		if _, err := regexp.Compile(re); err != nil {
			add("%s: %s 正则无效: %w", where, ctx, err)
		}
	}
	for i, g := range f.Guards {
		ctx := fmt.Sprintf("guards[%d]", i)
		if g.SSHDirect == "" {
			add("%s: %s 未配置任何检查（目前支持 ssh_direct）", where, ctx)
		}
		checkTmpl(ctx, g.SSHDirect)
	}
	if f.Check != nil {
		checkCmd("check.run", f.Check.Run)
		checkRe("check.ok", f.Check.OK)
		checkRe("check.not_ok", f.Check.NotOK)
		for ctx, re := range map[string]string{"check.expires": f.Check.Expires, "check.expires_in": f.Check.ExpiresIn} {
			if re == "" {
				continue
			}
			if r, err := regexp.Compile(re); err != nil {
				add("%s: %s 正则无效: %w", where, ctx, err)
			} else if r.NumSubexp() < 1 {
				add("%s: %s 需要至少一个捕获组，第 1 组是时间 / 时长文本", where, ctx)
			}
		}
		if f.Check.ExpiresLayout != "" && f.Check.Expires == "" {
			add("%s: check.expires_layout 需要配合 check.expires 使用", where)
		}
	}
	registered := map[string]bool{}
	lintSteps := func(kind string, steps []Step) {
		for i, s := range steps {
			ctx := fmt.Sprintf("%s[%d]", kind, i)
			if s.Name != "" {
				ctx += "(" + s.Name + ")"
			}
			checkTmpl(ctx+".when", s.When)
			if s.Retry != nil && s.Retry.Times < 0 {
				add("%s: %s.retry.times 不能为负", where, ctx)
			}
			if s.Sensitive && (s.Kind() != "run" || s.Register == "") {
				add("%s: %s.sensitive 只能用于带 register 的 run step", where, ctx)
			}
			if s.Register != "" {
				if !nameRe.MatchString(s.Register) {
					add("%s: %s.register 名字只能以字母开头，包含字母、数字、_ -", where, ctx)
				}
				registered[s.Register] = true
			}
			switch s.Kind() {
			case "":
				add("%s: %s 必须且只能指定 run / interact / ensure 之一", where, ctx)
			case "run":
				checkCmd(ctx+".run", s.Run)
			case "interact":
				in := s.Interact
				checkCmd(ctx+".interact.run", in.Run)
				if in.Handoff && !in.EchoEnabled() {
					add("%s: %s.interact.handoff 需要 echo 开启（交还终端后要能看到输出）", where, ctx)
				}
				if len(in.Answers) == 0 {
					add("%s: %s.interact.answers 不能为空", where, ctx)
				}
				for j, a := range in.Answers {
					actx := fmt.Sprintf("%s.interact.answers[%d]", ctx, j)
					if a.Expect == "" {
						add("%s: %s.expect 不能为空", where, actx)
					}
					checkRe(actx+".expect", a.Expect)
					n := 0
					for _, v := range []string{a.Send, a.Text, a.SendReg} {
						if v != "" {
							n++
						}
					}
					switch {
					case n > 1:
						add("%s: %s 的 send、text、send_reg 只能三选一", where, actx)
					case n == 0:
						add("%s: %s 必须指定 send（secret 名）、text（字面量）或 send_reg（register 名）", where, actx)
					case a.Send != "":
						if _, ok := c.Secrets[a.Send]; !ok {
							add("%s: %s.send 引用了不存在的 secret %q", where, actx, a.Send)
						}
					case a.SendReg != "":
						if !registered[a.SendReg] {
							add("%s: %s.send_reg 引用的 register %q 不存在，或定义在当前 step 之后", where, actx, a.SendReg)
						}
					}
					if a.Max < 0 {
						add("%s: %s.max 不能为负", where, actx)
					}
				}
				for j, re := range in.Success {
					checkRe(fmt.Sprintf("%s.interact.success[%d]", ctx, j), re)
				}
				for j, re := range in.Fail {
					checkRe(fmt.Sprintf("%s.interact.fail[%d]", ctx, j), re)
				}
			case "ensure":
				e := s.Ensure
				target, ok := c.Flows[e.Flow]
				if !ok {
					add("%s: %s.ensure 引用了不存在的 flow %q", where, ctx, e.Flow)
					break
				}
				if target.Check == nil {
					add("%s: %s.ensure 的目标 flow %q 没有 check，无法判断是否已满足", where, ctx, e.Flow)
				}
				for k, v := range e.Params {
					if _, ok := target.Params[k]; !ok {
						add("%s: %s.ensure 传了 flow %q 未声明的 param %q", where, ctx, e.Flow, k)
					}
					checkTmpl(ctx+".ensure.params."+k, v)
				}
			}
		}
	}
	lintSteps("steps", f.Steps)
	lintSteps("on_fail", f.OnFail)
}

// findEnsureCycle finds an ensure cycle with DFS and describes it as a -> b -> a.
func findEnsureCycle(c *Config) string {
	const (
		white = iota
		gray
		black
	)
	color := map[string]int{}
	var stack []string
	var visit func(string) string
	visit = func(n string) string {
		color[n] = gray
		stack = append(stack, n)
		if f := c.Flows[n]; f != nil {
			for _, s := range append(append([]Step{}, f.Steps...), f.OnFail...) {
				if s.Ensure == nil {
					continue
				}
				m := s.Ensure.Flow
				if _, ok := c.Flows[m]; !ok {
					continue
				}
				switch color[m] {
				case gray:
					i := slices.Index(stack, m)
					return strings.Join(append(append([]string{}, stack[i:]...), m), " -> ")
				case white:
					if cyc := visit(m); cyc != "" {
						return cyc
					}
				}
			}
		}
		stack = stack[:len(stack)-1]
		color[n] = black
		return ""
	}
	for _, n := range c.FlowNames() {
		if color[n] == white {
			if cyc := visit(n); cyc != "" {
				return cyc
			}
		}
	}
	return ""
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
