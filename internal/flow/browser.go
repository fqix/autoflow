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

// browserStatePath returns the session file for a browser state name:
// <StateDir>/browser/<name>.json, with StateDir defaulting to ~/.local/state/autoflow.
func (r *Runner) browserStatePath(name string) string {
	dir := r.StateDir
	if dir == "" {
		base := os.Getenv("XDG_STATE_HOME")
		if base == "" {
			if home, err := os.UserHomeDir(); err == nil {
				base = filepath.Join(home, ".local", "state")
			}
		}
		dir = filepath.Join(base, "autoflow")
	}
	return filepath.Join(dir, "browser", name+".json")
}

// fillValue returns the value source of a fill: a secret, a register or a literal.
func (r *Runner) fillValue(f *config.BrowserFill, data tmpl.Data) (label string, secret bool, value func(context.Context) ([]byte, error), err error) {
	switch {
	case f.Send != "":
		name := f.Send
		return "secret " + name, true, func(ctx context.Context) ([]byte, error) { return r.Secrets.Resolve(ctx, name) }, nil
	case f.SendReg != "":
		name := f.SendReg
		return "register " + name, true, func(context.Context) ([]byte, error) {
			if v, ok := data.Secret[name]; ok {
				return append([]byte(nil), v...), nil
			}
			if reg, ok := data.Reg[name]; ok && !reg.Sensitive {
				return []byte(reg.Out), nil
			}
			return nil, fmt.Errorf("register %q has no value yet (an earlier step did not run or failed)", name)
		}, nil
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
			if ba.Selector, err = render(a.Fill.Selector); err == nil {
				ba.Label, ba.Secret, ba.Value, err = r.fillValue(a.Fill, data)
			}
			plan = append(plan, "fill "+ba.Selector+" with "+ba.Label)
		default:
			err = fmt.Errorf("%w: invalid browser action", ErrUsage)
		}
		if err != nil {
			return nil, fmt.Errorf("browser.actions[%d]: %w", i, err)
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
