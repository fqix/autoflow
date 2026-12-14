package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/heimdalr/dag"

	"github.com/fqix/autoflow/internal/tmpl"
	"github.com/fqix/autoflow/internal/when"
)

var (
	nameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	// SessionNameRe is a browser session name: also allows dots, for host names.
	SessionNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// otpNameRe matches secret.ValidOTPName (kept here to avoid an import cycle).
	otpNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)
	regOutRe  = regexp.MustCompile(`\.reg\.([A-Za-z][A-Za-z0-9_]*)\.out\b`)
	// stepsRefRe matches {{.steps.ID...}} and captures the output key of .steps.ID.outputs.KEY.
	// The id part also takes '-', so a dashed id (valid for needs) gets a clear error.
	stepsRefRe = regexp.MustCompile(`\.steps\.([A-Za-z][A-Za-z0-9_-]*)(?:\.outputs\.([A-Za-z_][A-Za-z0-9_]*))?`)
	// OutputKeyRe is a valid output name (usable as a template field).
	OutputKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// envNameRe is a portable environment variable name.
	envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// OutputEnvName is the variable that points a step at its output pipe; a step's env cannot set it.
const OutputEnvName = "AUTOFLOW_OUTPUT"

// Lint checks references, regexps, templates and constraints and returns every problem (empty means OK).
func Lint(c *Config) []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	for _, name := range sortedKeys(c.Vars) {
		if !nameRe.MatchString(name) {
			add("var %q: name must start with a letter and contain only letters, digits, _ and -", name)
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
	if c.OTPKey != "" {
		s, ok := c.Secrets[c.OTPKey]
		switch src := s.Source(); {
		case !ok:
			add("otp_key: refers to unknown secret %q", c.OTPKey)
		case s.ProducesCodes():
			add("otp_key: secret %q is a %s source that produces codes; the master key needs a keychain, gopass, command or env source", c.OTPKey, src)
		case src == "pass":
			add("otp_key: secret %q is a pass source, which the master key itself protects; the master key needs a keychain, gopass, command or env source", c.OTPKey)
		}
	}
	if c.GopassKey != "" {
		s, ok := c.Secrets[c.GopassKey]
		switch src := s.Source(); {
		case !ok:
			add("gopass_key: refers to unknown secret %q", c.GopassKey)
		case src != "keychain" && src != "command" && src != "env":
			// gopass would need the passphrase to open itself; a code is no passphrase; a
			// pass source needs the master key, which otp_key may keep in gopass.
			add("gopass_key: secret %q is a %s source; the gopass passphrase needs a keychain, command or env source", c.GopassKey, src)
		}
	}
	const removed = "%s: autoflow keep was removed, so this section has no effect; delete it (sessions are renewed on demand by autoflow run and autoflow proxy)"
	if !c.Keep.IsZero() {
		add(removed, "keep")
	}
	if !c.Notify.IsZero() {
		add(removed, "notify")
	}
	for _, name := range c.FlowNames() {
		// After a handoff the terminal stays with the user until the process exits;
		// a second handoff in the same run would compete for the same stdin.
		if n := c.HandoffCount(name); n > 1 {
			add("flow %s: has %d handoff steps (including those pulled in by ensure); a run can hand the terminal back only once", name, n)
		}
	}
	lintEnsureCycles(c, add)
	return errs
}

func lintGroup(name string, members []string, add func(string, ...any)) {
	where := "inventory " + name
	if !nameRe.MatchString(name) {
		add("%s: name must start with a letter and contain only letters, digits, _ and -", where)
	}
	if len(members) == 0 {
		add("%s: group is empty", where)
	}
	seen := map[string]bool{}
	for _, m := range members {
		switch {
		case strings.TrimSpace(m) == "" || strings.ContainsAny(m, " \t\n,"):
			add("%s: member %q must not be empty or contain whitespace or commas", where, m)
		case strings.HasPrefix(m, "-"):
			add("%s: member %q must not start with - (it would be read as a command-line option)", where, m)
		case seen[m]:
			add("%s: duplicate member %q", where, m)
		}
		seen[m] = true
	}
}

func lintSecret(c *Config, name string, s Secret, add func(string, ...any)) {
	where := "secret " + name
	if !nameRe.MatchString(name) {
		add("%s: name must start with a letter and contain only letters, digits, _ and -", where)
	}
	switch s.Source() {
	case "":
		add("%s: set exactly one source (keychain / cotp / totp / otp / pass / gopass / command / env)", where)
	case "keychain":
		if s.Keychain.Service == "" {
			add("%s: keychain.service must not be empty", where)
		}
	case "otp":
		if s.OTP.Name == "" {
			add("%s: otp.name must not be empty (see autoflow otp list)", where)
		} else if !otpNameRe.MatchString(s.OTP.Name) {
			add("%s: otp.name %q is invalid: start with a letter; use letters, digits, ., _ and -", where, s.OTP.Name)
		}
	case "pass":
		if s.Pass.Name == "" {
			add("%s: pass.name must not be empty (see autoflow pass list)", where)
		} else if !otpNameRe.MatchString(s.Pass.Name) {
			add("%s: pass.name %q is invalid: start with a letter; use letters, digits, ., _ and -", where, s.Pass.Name)
		}
	case "gopass":
		g := s.Gopass
		switch {
		case g.Name == "":
			add("%s: gopass.name must not be empty (an entry as gopass list shows it)", where)
		case strings.HasPrefix(g.Name, "/") || strings.HasPrefix(g.Name, "-") || strings.TrimSpace(g.Name) != g.Name ||
			slices.ContainsFunc(strings.Split(g.Name, "/"), func(p string) bool { return p == "" || p == "." || p == ".." }):
			add("%s: gopass.name %q is invalid: a path such as work/vpn, without leading /, empty or . / .. parts", where, g.Name)
		}
		if g.Field != "" && strings.TrimSpace(g.Field) != g.Field {
			add("%s: gopass.field %q must not start or end with spaces", where, g.Field)
		}
	case "cotp":
		if s.Cotp.Issuer == "" {
			add("%s: cotp.issuer must not be empty", where)
		}
		if m := s.Cotp.Master; m != "" {
			if _, ok := c.Secrets[m]; !ok {
				add("%s: cotp.master refers to unknown secret %q", where, m)
			} else if m == name {
				add("%s: cotp.master must not refer to itself", where)
			}
		}
	case "totp":
		t := s.TOTP
		if t.Seed == "" {
			add("%s: totp.seed must not be empty (name of the secret holding the base32 seed)", where)
		} else if t.Seed == name {
			add("%s: totp.seed must not refer to itself", where)
		} else if seed, ok := c.Secrets[t.Seed]; !ok {
			add("%s: totp.seed refers to unknown secret %q", where, t.Seed)
		} else if src := seed.Source(); src == "totp" || src == "cotp" {
			add("%s: totp.seed must point to a secret that stores the seed, not a %s source", where, src)
		} else if src == "gopass" && seed.Gopass.OTP {
			add("%s: totp.seed must point to a secret that stores the seed, not a gopass source with otp: true (that one computes the code itself)", where)
		}
		if t.Digits != 0 && (t.Digits < 6 || t.Digits > 10) {
			add("%s: totp.digits must be between 6 and 10", where)
		}
		if t.Period < 0 {
			add("%s: totp.period must not be negative", where)
		}
		switch strings.ToLower(t.Algorithm) {
		case "", "sha1", "sha256", "sha512":
		default:
			add("%s: totp.algorithm must be sha1, sha256 or sha512", where)
		}
	case "command":
		if err := shellSyntax(s.Command); err != nil {
			add("%s: command shell syntax error at %w", where, err)
		}
	}
}

func lintFlow(c *Config, name string, f *Flow, add func(string, ...any)) {
	where := "flow " + name
	if !nameRe.MatchString(name) {
		add("%s: name must start with a letter and contain only letters, digits, _ and -", where)
	}
	if len(f.Steps) == 0 {
		add("%s: steps must not be empty", where)
	}
	if f.HasProxy() {
		if f.Check != nil {
			add("%s: a flow with a proxy step must not have a check (when it passes the flow is skipped and nothing is proxied); put the login it needs behind ensure", where)
		}
		if c.UsesHandoff(name) {
			add("%s: a flow with a proxy step cannot use handoff (stdin is the ssh stream, not a terminal)", where)
		}
	}
	for pname, p := range f.Params {
		if !nameRe.MatchString(pname) {
			add("%s: param %q name must start with a letter and contain only letters, digits, _ and -", where, pname)
		}
		if p.AllowFrom != "" {
			if _, ok := c.Inventory[p.AllowFrom]; !ok {
				add("%s: param %q: allow_from refers to unknown inventory group %q", where, pname, p.AllowFrom)
			}
		}
		if p.Default != "" && p.Restricted() && !slices.Contains(c.Allowed(p), p.Default) {
			add("%s: param %q: default %q is not in allow / allow_from", where, pname, p.Default)
		}
		if p.Required && p.Default != "" {
			add("%s: param %q sets both required and default", where, pname)
		}
	}
	// Outputs of sensitive registers must never appear in templates (they would end up in argv or logs).
	sensitive := map[string]bool{}
	for _, st := range append(append([]Step{}, f.Steps...), f.OnFail...) {
		if st.Sensitive && st.Register != "" {
			sensitive[st.Register] = true
		}
	}
	// Declared outputs per step id.
	outputs := map[string]map[string]bool{}    // id -> ordinary output keys
	secretOuts := map[string]map[string]bool{} // id -> sensitive output keys
	stepIDs := map[string]bool{}
	for _, st := range f.Steps {
		if st.ID == "" {
			continue
		}
		stepIDs[st.ID] = true
		outputs[st.ID], secretOuts[st.ID] = map[string]bool{}, map[string]bool{}
		for _, k := range st.Outputs {
			outputs[st.ID][k] = true
		}
		for _, k := range st.SensitiveOutputs {
			secretOuts[st.ID][k] = true
		}
	}
	checkTmpl := func(ctx, s string) {
		if err := tmpl.Check(s); err != nil {
			add("%s: %s template error: %w", where, ctx, err)
		}
		for _, m := range stepsRefRe.FindAllStringSubmatch(s, -1) {
			switch {
			case strings.Contains(m[1], "-"):
				add("%s: %s refers to step %q: templates cannot read an id with '-' after a dot; use an id without '-' (send_reg %s.<key> works either way)", where, ctx, m[1], m[1])
			case !stepIDs[m[1]]:
				add("%s: %s refers to step id %q, which no step has", where, ctx, m[1])
			case m[2] == "":
			case secretOuts[m[1]][m[2]]:
				add("%s: %s uses sensitive output %s.%s; send it with send_reg: %s.%s instead", where, ctx, m[1], m[2], m[1], m[2])
			case !outputs[m[1]][m[2]]:
				add("%s: %s uses output %q of step %q, which that step does not declare in outputs", where, ctx, m[2], m[1])
			}
		}
		for _, m := range regOutRe.FindAllStringSubmatch(s, -1) {
			if sensitive[m[1]] {
				add("%s: %s uses the output of sensitive register %q; sensitive values can only be sent with interact send_reg", where, ctx, m[1])
			}
		}
	}
	registered := map[string]bool{} // registers set so far, in the order lintSteps walks
	// checkWhen compiles a when expression and checks what it reads, as checkTmpl does for
	// templates. A when written as a template (the earlier form) gets a rewrite.
	checkWhen := func(ctx, kind, w string) {
		if w == "" {
			return
		}
		refs, err := when.Compile(w)
		switch {
		case err != nil && strings.Contains(w, "{{"):
			hint := `drop {{ }} and the leading dots, and compare explicitly, e.g. params.host != "" or reg.x.rc == 0`
			if e := when.FromTemplate(w); e != "" {
				hint = "write it as: " + e
			}
			add("%s: %s is an expression, not a template; %s", where, ctx, hint)
			return
		case err != nil:
			add("%s: %s: %w", where, ctx, err)
			return
		}
		for _, r := range refs {
			name := r.Path[0]
			switch r.Root {
			case "vars":
				if _, ok := c.Vars[name]; !ok {
					add("%s: %s reads vars.%s, which is not defined", where, ctx, name)
				}
			case "params":
				if _, ok := f.Params[name]; !ok {
					add("%s: %s reads params.%s, which the flow does not declare", where, ctx, name)
				}
			case "fail":
				if kind != "on_fail" {
					add("%s: %s reads fail, which is only set in on_fail", where, ctx)
				} else if name != "step" && name != "error" {
					add("%s: %s reads fail.%s; fail has step and error", where, ctx, name)
				}
			case "reg":
				// In a graph lintDAG checks that the register comes from a needed step.
				if (kind == "on_fail" || !f.IsDAG()) && !registered[name] {
					add("%s: %s uses register %q, which no earlier step registers", where, ctx, name)
				} else if len(r.Path) > 1 && r.Path[1] == "out" && sensitive[name] {
					add("%s: %s uses the output of sensitive register %q; sensitive values can only be sent with interact send_reg", where, ctx, name)
				}
			case "steps":
				switch {
				case !stepIDs[name]:
					add("%s: %s refers to step id %q, which no step has", where, ctx, name)
				case len(r.Path) < 3 || r.Path[1] != "outputs":
				case secretOuts[name][r.Path[2]]:
					add("%s: %s uses sensitive output %s.%s; send it with send_reg: %s.%s instead", where, ctx, name, r.Path[2], name, r.Path[2])
				case !outputs[name][r.Path[2]]:
					add("%s: %s uses output %q of step %q, which that step does not declare in outputs", where, ctx, r.Path[2], name)
				}
			}
		}
	}
	// A browser session name may use templates (e.g. web-{{.params.host}}) so one flow can keep
	// a session per target; the rendered name is validated when the step runs.
	checkState := func(ctx, state string) {
		if strings.Contains(state, "{{") {
			checkTmpl(ctx, state)
		} else if !SessionNameRe.MatchString(state) {
			add("%s: %s must be a session name (letters, digits, '.', '_' and '-'), optionally with templates", where, ctx)
		}
	}
	checkCmd := func(ctx string, cmd Command) {
		if cmd.IsZero() {
			add("%s: %s command is empty", where, ctx)
			return
		}
		checkTmpl(ctx, cmd.Shell)
		// A template that does not parse is reported above; its placeholder could be wrong.
		if cmd.Shell != "" && tmpl.Check(cmd.Shell) == nil {
			if err := shellSyntax(tmplPlaceholders(cmd.Shell)); err != nil {
				add("%s: %s shell syntax error at %w", where, ctx, err)
			}
		}
		for _, a := range cmd.Argv {
			checkTmpl(ctx, a)
		}
	}
	checkRe := func(ctx, re string) {
		if re == "" {
			return
		}
		if _, err := regexp.Compile(re); err != nil {
			add("%s: %s invalid regexp: %w", where, ctx, err)
		}
	}
	for i, g := range f.Guards {
		ctx := fmt.Sprintf("guards[%d]", i)
		if g.SSHDirect == "" {
			add("%s: %s configures no check (supported: ssh_direct)", where, ctx)
		}
		checkTmpl(ctx, g.SSHDirect)
	}
	if f.Check != nil && f.Check.Browser != nil {
		b := f.Check.Browser
		if !f.Check.Run.IsZero() || f.Check.OK != "" || f.Check.NotOK != "" || f.Check.Expires != "" || f.Check.ExpiresIn != "" {
			add("%s: check.browser cannot be combined with check.run / ok / not_ok / expires / expires_in", where)
		}
		checkState("check.browser.state", b.State)
		if b.Goto == "" {
			add("%s: check.browser.goto must not be empty", where)
		}
		checkTmpl("check.browser.goto", b.Goto)
		checkTmpl("check.browser.expect_selector", b.ExpectSelector)
		if b.ExpectURL == "" && b.ExpectSelector == "" {
			add("%s: check.browser needs expect_url and / or expect_selector", where)
		}
		checkRe("check.browser.expect_url", b.ExpectURL)
	} else if f.Check != nil {
		checkCmd("check.run", f.Check.Run)
		checkRe("check.ok", f.Check.OK)
		checkRe("check.not_ok", f.Check.NotOK)
		for ctx, re := range map[string]string{"check.expires": f.Check.Expires, "check.expires_in": f.Check.ExpiresIn} {
			if re == "" {
				continue
			}
			if r, err := regexp.Compile(re); err != nil {
				add("%s: %s invalid regexp: %w", where, ctx, err)
			} else if r.NumSubexp() < 1 {
				add("%s: %s needs at least one capture group; group 1 is the time or duration text", where, ctx)
			}
		}
		if f.Check.ExpiresLayout != "" && f.Check.Expires == "" {
			add("%s: check.expires_layout requires check.expires", where)
		}
	}
	if f.IsDAG() {
		// Order in the list does not matter in a graph: lintDAG checks that registers come
		// from needed steps instead.
		for _, st := range f.Steps {
			if st.Register != "" {
				registered[st.Register] = true
			}
		}
		lintDAG(c, name, f, add)
	} else {
		for i, st := range f.Steps {
			if st.ID != "" && !nameRe.MatchString(st.ID) {
				add("%s: steps[%d].id %q must start with a letter and contain only letters, digits, _ and -", where, i, st.ID)
			}
		}
		if f.MaxParallel != 0 {
			add("%s: max_parallel only applies when steps use needs", where)
		}
	}
	for i, st := range f.OnFail {
		if len(st.Needs) > 0 || st.ID != "" {
			add("%s: on_fail[%d]: on_fail runs in order; id and needs only apply to steps", where, i)
		}
	}
	// sendRegOK accepts a register name, or <id>.<key> for a declared output of a step that
	// runs earlier (any step in a graph flow: lintDAG checks it is needed).
	ranBefore := map[string]bool{}
	sendRegOK := func(name string) bool {
		id, key, dotted := strings.Cut(name, ".")
		if !dotted {
			return registered[name]
		}
		return (ranBefore[id] || f.IsDAG()) && (outputs[id][key] || secretOuts[id][key])
	}
	lintSteps := func(kind string, steps []Step) {
		pendingID := ""
		defer func() {
			if pendingID != "" {
				ranBefore[pendingID] = true
			}
		}()
		for i, s := range steps {
			if pendingID != "" {
				ranBefore[pendingID] = true
				pendingID = ""
			}
			ctx := fmt.Sprintf("%s[%d]", kind, i)
			if s.Name != "" {
				ctx += "(" + s.Name + ")"
			}
			checkWhen(ctx+".when", kind, s.When)
			if s.Retry != nil && s.Retry.Times < 0 {
				add("%s: %s.retry.times must not be negative", where, ctx)
			}
			if s.Sensitive && (s.Kind() != "run" || s.Register == "") {
				add("%s: %s.sensitive only applies to a run step with register", where, ctx)
			}
			if kind == "steps" && !f.IsDAG() {
				// In order, a step can only use results of steps before it.
				for _, ref := range StepIDRefs(s) {
					if stepIDs[ref] && !ranBefore[ref] {
						add("%s: %s uses step %q, which has not run yet at this point", where, ctx, ref)
					}
				}
			}
			if kind == "steps" && s.ID != "" {
				pendingID = s.ID // counts as run from the next step on
			}
			if len(s.Outputs)+len(s.SensitiveOutputs) > 0 {
				if s.ID == "" {
					add("%s: %s: outputs / sensitive_outputs need an id (they are read as {{.steps.<id>.outputs.<key>}})", where, ctx)
				}
				if kind != "steps" {
					add("%s: %s: outputs only apply to steps, not on_fail", where, ctx)
				}
				switch s.Kind() {
				case "run", "interact":
				case "browser":
					// A browser step has no $AUTOFLOW_OUTPUT: its outputs are what read actions took from the page.
					read := map[string]bool{}
					for _, a := range s.Browser.Actions {
						if a.Read != nil {
							read[a.Read.As] = true
						}
					}
					for _, k := range append(append([]string{}, s.Outputs...), s.SensitiveOutputs...) {
						if !read[k] {
							add("%s: %s: output %q of a browser step needs a read action with as: %s", where, ctx, k, k)
						}
					}
				default:
					add("%s: %s: outputs only apply to run, interact and browser steps", where, ctx)
				}
				seenOut := map[string]bool{}
				for _, k := range append(append([]string{}, s.Outputs...), s.SensitiveOutputs...) {
					if !OutputKeyRe.MatchString(k) {
						add("%s: %s: output name %q must start with a letter or _ and contain only letters, digits and _", where, ctx, k)
					}
					if seenOut[k] {
						add("%s: %s: output %q is declared twice", where, ctx, k)
					}
					seenOut[k] = true
				}
			}
			if len(s.Env) > 0 || s.Cwd != "" {
				if k := s.Kind(); k != "run" && k != "interact" {
					add("%s: %s: env and cwd only apply to run and interact steps", where, ctx)
				}
				for _, k := range sortedKeys(s.Env) {
					switch {
					case !envNameRe.MatchString(k):
						add("%s: %s.env: name %q must start with a letter or _ and contain only letters, digits and _", where, ctx, k)
					case k == OutputEnvName:
						add("%s: %s.env: %s is set by autoflow and cannot be overridden", where, ctx, k)
					}
					checkTmpl(ctx+".env."+k, s.Env[k])
				}
				checkTmpl(ctx+".cwd", s.Cwd)
			}
			if s.Register != "" {
				if !nameRe.MatchString(s.Register) {
					add("%s: %s.register name must start with a letter and contain only letters, digits, _ and -", where, ctx)
				}
				registered[s.Register] = true
			}
			switch s.Kind() {
			case "":
				add("%s: %s must set exactly one of run / interact / ensure / browser", where, ctx)
			case "run":
				checkCmd(ctx+".run", s.Run)
			case "interact":
				in := s.Interact
				checkCmd(ctx+".interact.run", in.Run)
				if in.Handoff && !in.EchoEnabled() {
					add("%s: %s.interact.handoff requires echo (output must be visible after the handoff)", where, ctx)
				}
				if in.Proxy {
					if in.Handoff {
						add("%s: %s.interact: proxy and handoff are mutually exclusive", where, ctx)
					}
					if kind != "steps" || i != len(steps)-1 {
						add("%s: %s.interact.proxy must be the last step of the flow (not in on_fail)", where, ctx)
					}
					if s.Retry != nil && s.Retry.Times > 0 {
						add("%s: %s: a proxy step cannot retry (the ssh stream may already be consumed)", where, ctx)
					}
				}
				// Without answers the step still has something to do when it waits for a
				// success pattern: start a program, and go on (or hand the terminal over) once
				// it is ready.
				if len(in.Answers) == 0 && len(in.Success) == 0 && !in.Proxy {
					add("%s: %s.interact needs answers, or a success pattern to wait for", where, ctx)
				}
				for j, a := range in.Answers {
					actx := fmt.Sprintf("%s.interact.answers[%d]", ctx, j)
					if a.Expect == "" {
						add("%s: %s.expect must not be empty", where, actx)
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
						add("%s: %s: send, text and send_reg are mutually exclusive", where, actx)
					case n == 0:
						add("%s: %s must set send (secret name), text (literal) or send_reg (register name)", where, actx)
					case a.Send != "":
						if _, ok := c.Secrets[a.Send]; !ok {
							add("%s: %s.send refers to unknown secret %q", where, actx, a.Send)
						}
					case a.SendReg != "":
						if !sendRegOK(a.SendReg) {
							add("%s: %s.send_reg refers to register %q, which does not exist or is defined after this step", where, actx, a.SendReg)
						}
					}
					if a.Max < 0 {
						add("%s: %s.max must not be negative", where, actx)
					}
				}
				for j, re := range in.Success {
					checkRe(fmt.Sprintf("%s.interact.success[%d]", ctx, j), re)
				}
				for j, re := range in.Fail {
					checkRe(fmt.Sprintf("%s.interact.fail[%d]", ctx, j), re)
				}
			case "browser":
				b := s.Browser
				bctx := ctx + ".browser"
				if b.State != "" { // empty: a fresh browser every time, nothing saved
					checkState(bctx+".state", b.State)
				}
				if len(b.Actions) == 0 {
					add("%s: %s.actions must not be empty", where, bctx)
				}
				for j, re := range b.Fail {
					checkRe(fmt.Sprintf("%s.fail[%d]", bctx, j), re)
				}
				readSoFar := map[string]bool{} // names read by the actions before this one
				for j, a := range b.Actions {
					actx := fmt.Sprintf("%s.actions[%d]", bctx, j)
					if a.If != nil {
						if !readSoFar[a.If.Read] {
							add("%s: %s.if.read refers to %q, which no earlier read action of this step reads", where, actx, a.If.Read)
						}
						if a.If.Match == "" {
							add("%s: %s.if.match must not be empty", where, actx)
						}
						checkRe(actx+".if.match", a.If.Match)
					}
					switch a.Kind() {
					case "":
						add("%s: %s must set exactly one of %s", where, actx, BrowserActionKinds)
					case "select":
						sl := a.Select
						if sl.Selector == "" {
							add("%s: %s.select.selector must not be empty", where, actx)
						}
						if (sl.Value == "") == (sl.Label == "") {
							add("%s: %s.select must set exactly one of value (the option's value attribute) or label (its text)", where, actx)
						}
						checkTmpl(actx+".select.selector", sl.Selector)
						checkTmpl(actx+".select.value", sl.Value)
						checkTmpl(actx+".select.label", sl.Label)
					case "read":
						rd := a.Read
						if rd.Selector == "" {
							add("%s: %s.read.selector must not be empty", where, actx)
						}
						checkTmpl(actx+".read.selector", rd.Selector)
						checkRe(actx+".read.match", rd.Match)
						switch {
						case !OutputKeyRe.MatchString(rd.As):
							add("%s: %s.read.as %q must start with a letter or _ and contain only letters, digits and _", where, actx, rd.As)
						case readSoFar[rd.As]:
							add("%s: %s.read.as %q is already read by an earlier action of this step", where, actx, rd.As)
						}
						readSoFar[rd.As] = true
					case "frame":
						checkTmpl(actx+".frame", *a.Frame)
					case "window":
						w := a.Window
						switch {
						case w.URL != "" && w.Which != "":
							add("%s: %s.window must be a word or {url: regexp}, not both", where, actx)
						case w.URL != "":
							checkRe(actx+".window.url", w.URL)
						case w.Which != "new" && w.Which != "main":
							add("%s: %s.window must be new (a window the actions have not been in), main, or {url: regexp}", where, actx)
						}
					case "goto":
						checkTmpl(actx+".goto", a.Goto)
					case "click":
						checkTmpl(actx+".click", a.Click)
					case "wait_for":
						checkTmpl(actx+".wait_for", a.WaitFor)
					case "wait_url":
						checkRe(actx+".wait_url", a.WaitURL)
					case "press":
						if a.Press.Selector == "" || a.Press.Key == "" {
							add("%s: %s.press needs selector and key", where, actx)
						}
						checkTmpl(actx+".press.selector", a.Press.Selector)
					case "fill":
						fl := a.Fill
						if fl.Selector == "" {
							add("%s: %s.fill.selector must not be empty", where, actx)
						}
						checkTmpl(actx+".fill.selector", fl.Selector)
						n := 0
						for _, v := range []string{fl.Send, fl.Text, fl.SendReg, fl.From} {
							if v != "" {
								n++
							}
						}
						switch {
						case n != 1:
							add("%s: %s.fill must set exactly one of send (secret name), text (literal), send_reg (register name) or from (a name read earlier in this step)", where, actx)
						case fl.From != "":
							if !readSoFar[fl.From] {
								add("%s: %s.fill.from refers to %q, which no earlier read action of this step reads", where, actx, fl.From)
							}
						case fl.Send != "":
							if _, ok := c.Secrets[fl.Send]; !ok {
								add("%s: %s.fill.send refers to unknown secret %q", where, actx, fl.Send)
							}
						case fl.SendReg != "":
							if !sendRegOK(fl.SendReg) {
								add("%s: %s.fill.send_reg refers to register %q, which does not exist or is defined after this step", where, actx, fl.SendReg)
							}
						default:
							checkTmpl(actx+".fill.text", fl.Text)
						}
					}
				}
			case "ensure":
				e := s.Ensure
				target, ok := c.Flows[e.Flow]
				if !ok {
					add("%s: %s.ensure refers to unknown flow %q", where, ctx, e.Flow)
					break
				}
				if target.Check == nil {
					add("%s: %s.ensure target flow %q has no check, so it cannot tell whether it is satisfied", where, ctx, e.Flow)
				}
				if target.HasProxy() {
					add("%s: %s.ensure target flow %q has a proxy step; only autoflow proxy can run it", where, ctx, e.Flow)
				}
				for k, v := range e.Params {
					if _, ok := target.Params[k]; !ok {
						add("%s: %s.ensure passes param %q, which flow %q does not declare", where, ctx, k, e.Flow)
					}
					checkTmpl(ctx+".ensure.params."+k, v)
				}
			}
		}
	}
	lintSteps("steps", f.Steps)
	lintSteps("on_fail", f.OnFail)
}

// lintEnsureCycles reports flows that ensure themselves, directly or through other flows:
// each ensure is an edge from the ensured flow to the flow that ensures it, and an edge that
// would close a cycle is reported.
func lintEnsureCycles(c *Config, add func(string, ...any)) {
	g := dag.NewDAG()
	for _, n := range c.FlowNames() {
		_ = g.AddVertexByID(n, n) // flow names are unique and non-empty
	}
	for _, n := range c.FlowNames() {
		f := c.Flows[n]
		self := false
		for _, s := range append(append([]Step{}, f.Steps...), f.OnFail...) {
			if s.Ensure == nil {
				continue
			}
			if m := s.Ensure.Flow; m == n {
				self = true
			} else if _, ok := c.Flows[m]; ok {
				if err := g.AddEdge(m, n); errors.As(err, new(dag.EdgeLoopError)) {
					add("ensure dependency cycle: %w", err)
				}
			}
		}
		if self {
			add("ensure dependency cycle: flow %s ensures itself", n)
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
