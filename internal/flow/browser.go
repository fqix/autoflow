package flow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fqix/autoflow/internal/browser"
	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/term"
	"github.com/fqix/autoflow/internal/tmpl"
)

const defaultBrowserTimeout = 2 * time.Minute

// sessionPath renders a browser state name (it may use templates) and returns its file; an
// empty name means no saved session.
func (r *Runner) sessionPath(state string, data tmpl.Data) (string, error) {
	if state == "" {
		return "", nil
	}
	name, err := tmpl.Render(state, data)
	if err != nil {
		return "", fmt.Errorf("browser state: %w", err)
	}
	if !config.SessionNameRe.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("%w: browser state %q is not a valid session name", ErrUsage, name)
	}
	return r.browserStatePath(name), nil
}

// DefaultStateDir returns $XDG_STATE_HOME/autoflow, else ~/.local/state/autoflow. It holds
// browser sessions, the OTP ledger and the proxy login locks.
func DefaultStateDir() string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		if home, err := os.UserHomeDir(); err == nil {
			base = filepath.Join(home, ".local", "state")
		}
	}
	return filepath.Join(base, "autoflow")
}

// browserStatePath returns the session file for a browser state name:
// <StateDir>/browser/<name>.json, with StateDir defaulting to DefaultStateDir.
func (r *Runner) browserStatePath(name string) string {
	dir := r.StateDir
	if dir == "" {
		dir = DefaultStateDir()
	}
	return filepath.Join(dir, "browser", name+".json")
}

// fillValue returns the value source of a fill: a secret, a register or a literal. For
// from (what a read action of the same step took from the page) value is nil: the browser
// package has it.
func (r *Runner) fillValue(f *config.BrowserFill, data tmpl.Data) (label string, secret bool, value func(context.Context) ([]byte, error), err error) {
	switch {
	case f.From != "":
		// Typed like a secret: it may be a one-time code, so it is not logged, and a run that
		// has submitted it is not retried.
		return "what was read as " + f.From, true, nil, nil
	case f.Send != "":
		name := f.Send
		return "secret " + name, true, func(ctx context.Context) ([]byte, error) { return r.Secrets.Resolve(ctx, name) }, nil
	case f.SendReg != "":
		name := f.SendReg
		return "register " + name, true, func(context.Context) ([]byte, error) { return sendRegValue(data, name) }, nil
	default:
		text, err := tmpl.Render(f.Text, data)
		if err != nil {
			return "", false, nil, err
		}
		return fmt.Sprintf("text %q", text), false, func(context.Context) ([]byte, error) { return []byte(text), nil }, nil
	}
}

func (r *Runner) browserStep(ctx context.Context, s config.Step, data tmpl.Data, depth int) (*tmpl.Reg, error) {
	b := s.Browser
	render := func(v string) (string, error) { return tmpl.Render(v, data) }
	actions := make([]browser.Action, 0, len(b.Actions))
	var plan []string
	for i, a := range b.Actions {
		ba := browser.Action{Kind: a.Kind()}
		var err error
		cond := ""
		if a.If != nil {
			ba.IfName = a.If.Read
			if ba.IfPattern, err = regexp.Compile(a.If.Match); err != nil {
				return nil, fmt.Errorf("browser.actions[%d]: %w: invalid if.match regexp: %w", i, ErrUsage, err)
			}
			cond = fmt.Sprintf("if what was read as %s matches /%s/: ", ba.IfName, a.If.Match)
		}
		planned := len(plan)
		switch ba.Kind {
		case "goto":
			ba.URL, err = render(a.Goto)
			plan = append(plan, "goto "+ba.URL)
		case "click":
			ba.Selector, err = render(a.Click)
			plan = append(plan, "click "+ba.Selector)
		case "wait_for":
			ba.Selector, err = render(a.WaitFor)
			plan = append(plan, "wait for "+ba.Selector)
		case "press":
			ba.Key = a.Press.Key
			ba.Selector, err = render(a.Press.Selector)
			plan = append(plan, "press "+ba.Key+" in "+ba.Selector)
		case "wait_url":
			ba.Pattern, err = regexp.Compile(a.WaitURL)
			if err != nil {
				err = fmt.Errorf("%w: invalid wait_url regexp: %w", ErrUsage, err)
			}
			plan = append(plan, "wait for the URL to match /"+a.WaitURL+"/")
		case "fill":
			ba.Name = a.Fill.From
			if ba.Selector, err = render(a.Fill.Selector); err == nil {
				ba.Label, ba.Secret, ba.Value, err = r.fillValue(a.Fill, data)
			}
			plan = append(plan, "fill "+ba.Selector+" with "+ba.Label)
		case "select":
			by := "value"
			if ba.Selector, err = render(a.Select.Selector); err == nil {
				if a.Select.Label != "" {
					by, ba.ByLabel = "label", true
					ba.Option, err = render(a.Select.Label)
				} else {
					ba.Option, err = render(a.Select.Value)
				}
			}
			plan = append(plan, fmt.Sprintf("select the option with %s %q in %s", by, ba.Option, ba.Selector))
		case "read":
			ba.Name = a.Read.As
			if ba.Selector, err = render(a.Read.Selector); err == nil && a.Read.Match != "" {
				if ba.Pattern, err = regexp.Compile(a.Read.Match); err != nil {
					err = fmt.Errorf("%w: invalid read.match regexp: %w", ErrUsage, err)
				}
			}
			plan = append(plan, "read "+ba.Selector+" as "+ba.Name)
		case "frame":
			ba.Selector, err = render(*a.Frame)
			if ba.Selector == "" {
				plan = append(plan, "back to the page")
			} else {
				plan = append(plan, "enter the frame "+ba.Selector)
			}
		case "window":
			switch {
			case a.Window.URL != "":
				ba.Window = "url"
				if ba.Pattern, err = regexp.Compile(a.Window.URL); err != nil {
					err = fmt.Errorf("%w: invalid window.url regexp: %w", ErrUsage, err)
				}
				plan = append(plan, "switch to the window at /"+a.Window.URL+"/")
			case a.Window.Which == "main":
				ba.Window = "main"
				plan = append(plan, "back to the main window")
			default:
				ba.Window = "new"
				plan = append(plan, "switch to the new window")
			}
		default:
			err = fmt.Errorf("%w: invalid browser action", ErrUsage)
		}
		if err != nil {
			return nil, fmt.Errorf("browser.actions[%d]: %w", i, err)
		}
		if cond != "" && len(plan) > planned {
			plan[planned] = cond + plan[planned]
		}
		actions = append(actions, ba)
	}
	fail := make([]*regexp.Regexp, 0, len(b.Fail))
	for _, f := range b.Fail {
		re, err := regexp.Compile(f)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid browser.fail regexp %q: %w", ErrUsage, f, err)
		}
		fail = append(fail, re)
	}
	statePath, err := r.sessionPath(b.State, data)
	if err != nil {
		return nil, err
	}
	if r.DryRun {
		mode := "headless"
		if b.Headed {
			mode = "headed"
		}
		session := "no saved session"
		if statePath != "" {
			session = "session " + statePath
		}
		r.logf(depth+1, "dry-run: [browser, %s] %s", mode, session)
		for _, p := range plan {
			r.logf(depth+1, "  %s", p)
		}
		return nil, nil
	}
	timeout := s.Timeout.D()
	if timeout <= 0 {
		timeout = defaultBrowserTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := browser.Run(cctx, browser.Options{
		StatePath: statePath,
		Headed:    b.Headed,
		Actions:   actions,
		Fail:      fail,
		Log:       func(format string, a ...any) { r.logf(depth+1, "↳ "+format, a...) },
	})
	reg := &tmpl.Reg{Out: res.URL}
	// What the read actions took from the page becomes the step's outputs, as far as it
	// declares them; the rest was only for this step.
	if hasOutputs(s) {
		reg.Outputs, reg.SecretOutputs = map[string]string{}, map[string][]byte{}
		for _, k := range s.Outputs {
			if v, ok := res.Read[k]; ok {
				reg.Outputs[k] = string(v)
			}
		}
		for _, k := range s.SensitiveOutputs {
			if v, ok := res.Read[k]; ok {
				reg.SecretOutputs[k] = append([]byte(nil), v...)
			}
		}
	}
	for _, v := range res.Read {
		wipe(v)
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			err = fmt.Errorf("%w (%s)", term.ErrTimeout, timeout)
		}
		if errors.Is(err, browser.ErrNotInstalled) {
			err = fmt.Errorf("%w: %w", ErrUsage, err)
		}
		if res.SecretSent {
			return reg, noRetry{err}
		}
		return reg, err
	}
	return reg, nil
}

// browserCheck runs a check.browser.
func (r *Runner) browserCheck(ctx context.Context, c *config.Check, data tmpl.Data) (bool, string, error) {
	b := c.Browser
	gotoURL, err := tmpl.Render(b.Goto, data)
	if err != nil {
		return false, "", fmt.Errorf("check.browser.goto: %w", err)
	}
	sel, err := tmpl.Render(b.ExpectSelector, data)
	if err != nil {
		return false, "", fmt.Errorf("check.browser.expect_selector: %w", err)
	}
	var want *regexp.Regexp
	if b.ExpectURL != "" {
		if want, err = regexp.Compile(b.ExpectURL); err != nil {
			return false, "", fmt.Errorf("%w: invalid check.browser.expect_url: %w", ErrUsage, err)
		}
	}
	timeout := c.Timeout.D()
	if timeout <= 0 {
		timeout = defaultCheckTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	statePath, err := r.sessionPath(b.State, data)
	if err != nil {
		return false, "", err
	}
	ok, why, err := browser.Check(cctx, browser.CheckOptions{
		StatePath: statePath, Goto: gotoURL, ExpectURL: want, ExpectSelector: sel, Timeout: timeout,
	})
	if err != nil {
		if errors.Is(err, browser.ErrNotInstalled) {
			return false, "", fmt.Errorf("%w: %w", ErrUsage, err)
		}
		if cctx.Err() != nil && ctx.Err() == nil {
			return false, fmt.Sprintf("check timed out after %s", timeout), nil
		}
		return false, "", fmt.Errorf("check.browser: %s", strings.TrimSpace(err.Error()))
	}
	return ok, why, nil
}
