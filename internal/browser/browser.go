// Package browser drives web logins in a real browser (Chromium through Playwright).
//
// A run loads a saved session (cookies and local storage) if there is one, performs the
// configured actions, and saves the session again when they all succeed, so later checks can
// tell whether logging in is needed at all. Secrets are only typed into the page; they never
// appear in logs or errors. There is no attempt to hide the automation from the site: a page
// that asks for a CAPTCHA or device verification should be listed in Fail and is handled by a
// person (Headed shows the window).
package browser

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fqix/autoflow/internal/term"
	"github.com/mxschmitt/playwright-go"
)

// ErrNotInstalled means the Playwright driver or Chromium has not been downloaded yet.
var ErrNotInstalled = errors.New("browser support is not installed; run: autoflow browser install")

const (
	defaultActionTimeout = 30 * time.Second
	pollInterval         = 250 * time.Millisecond
	pageTextMax          = 64 << 10
)

// Action is one step on the page. Value is called only when a fill happens, so OTPs are fresh.
type Action struct {
	Kind     string // goto, fill, click, press, wait_for, wait_url
	Selector string
	URL      string         // goto
	Key      string         // press
	Pattern  *regexp.Regexp // wait_url
	Label    string         // what a fill types, for logs (a secret name, never its value)
	Secret   bool
	Value    func(ctx context.Context) ([]byte, error)
}

// Options configures one login run.
type Options struct {
	StatePath string // session file to load before and save after; empty means none
	Headed    bool
	Actions   []Action
	Fail      []*regexp.Regexp
	// ActionTimeout bounds each action and wait (default 30s); the whole run is bounded by ctx.
	ActionTimeout time.Duration
	Log           func(format string, a ...any)
}

// Result reports what happened, also on failure.
type Result struct {
	SecretSent bool   // a secret was typed into the page: do not retry
	URL        string // the page URL when the run ended
}

// CheckOptions configures a session check.
type CheckOptions struct {
	StatePath      string
	Goto           string
	ExpectURL      *regexp.Regexp
	ExpectSelector string
	Timeout        time.Duration
}

// session is an open browser with one page.
type session struct {
	pw           *playwright.Playwright
	browser      playwright.Browser
	bctx         playwright.BrowserContext
	page         playwright.Page
	ignoredState string // why a saved session could not be loaded (fallback only)
}

// settle gives a navigation started by a click or key press a moment to finish, so the
// page text checked against Fail is the new page rather than an empty one in between.
func (s *session) settle() {
	_ = s.page.WaitForLoadState(playwright.PageWaitForLoadStateOptions{State: playwright.LoadStateNetworkidle, Timeout: playwright.Float(3000)})
}

// open starts Chromium with the saved session at statePath, if any. With fallback, a session
// file that cannot be loaded is ignored (fresh context, reported in session.ignoredState)
// instead of failing.
func open(ctx context.Context, statePath string, headed bool, timeout time.Duration, fallback bool) (*session, func(), error) {
	pw, err := playwright.Run(&playwright.RunOptions{Verbose: false, Stdout: io.Discard, Stderr: io.Discard})
	if err != nil {
		return nil, nil, fmt.Errorf("%w (%v)", ErrNotInstalled, err)
	}
	s := &session{pw: pw}
	cleanup := func() {
		if s.browser != nil {
			_ = s.browser.Close()
		}
		_ = pw.Stop()
	}
	s.browser, err = pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{Headless: new(!headed)})
	if err != nil {
		cleanup()
		if strings.Contains(err.Error(), "Executable doesn't exist") {
			return nil, nil, fmt.Errorf("%w (Chromium is missing)", ErrNotInstalled)
		}
		return nil, nil, fmt.Errorf("launch Chromium: %w", err)
	}
	var copts playwright.BrowserNewContextOptions
	if statePath != "" {
		if _, err := os.Stat(statePath); err == nil {
			copts.StorageStatePath = new(statePath)
		}
	}
	if s.bctx, err = s.browser.NewContext(copts); err != nil && copts.StorageStatePath != nil && fallback {
		s.ignoredState = firstLine(err.Error())
		s.bctx, err = s.browser.NewContext()
	}
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("open a browser context (session %s): %w", statePath, err)
	}
	if s.page, err = s.bctx.NewPage(); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("open a page: %w", err)
	}
	s.page.SetDefaultTimeout(float64(timeout.Milliseconds()))
	s.page.SetDefaultNavigationTimeout(float64(timeout.Milliseconds()))
	// Playwright calls do not take a context: closing the browser aborts whatever is running.
	stop := context.AfterFunc(ctx, func() { _ = s.browser.Close() })
	return s, func() { stop(); cleanup() }, nil
}

// pageText returns the visible text of the page (bounded), or "" when it cannot be read.
func (s *session) pageText() string {
	t, err := s.page.Locator("body").InnerText(playwright.LocatorInnerTextOptions{Timeout: playwright.Float(2000)})
	if err != nil {
		return ""
	}
	if len(t) > pageTextMax {
		t = t[:pageTextMax]
	}
	return t
}

func matchFail(fail []*regexp.Regexp, text string) *regexp.Regexp {
	for _, re := range fail {
		if re.MatchString(text) {
			return re
		}
	}
	return nil
}

// waitUntil polls cond and the fail patterns until cond holds, a fail pattern matches, the
// timeout passes or ctx ends.
func (s *session) waitUntil(ctx context.Context, what string, timeout time.Duration, fail []*regexp.Regexp, cond func() bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return nil
		}
		if re := matchFail(fail, s.pageText()); re != nil {
			return fmt.Errorf("%w (%s)", term.ErrFail, re)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: %s not reached within %s (page: %s)", term.ErrTimeout, what, timeout, s.page.URL())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// Run performs the actions and saves the session when they all succeed.
func Run(ctx context.Context, o Options) (Result, error) {
	var res Result
	logf := o.Log
	if logf == nil {
		logf = func(string, ...any) {}
	}
	timeout := o.ActionTimeout
	if timeout <= 0 {
		timeout = defaultActionTimeout
	}
	s, closeAll, err := open(ctx, o.StatePath, o.Headed, timeout, true)
	if err != nil {
		return res, err
	}
	defer closeAll()
	if s.ignoredState != "" {
		logf("ignoring the saved session, which cannot be loaded: %s", s.ignoredState)
	}
	var secrets [][]byte
	defer func() {
		for _, v := range secrets {
			wipe(v)
		}
	}()
	scrub := func(err error) error {
		msg := err.Error()
		changed := false
		for _, v := range secrets {
			if len(v) > 0 && strings.Contains(msg, string(v)) {
				msg = strings.ReplaceAll(msg, string(v), "******")
				changed = true
			}
		}
		if changed {
			return errors.New(msg)
		}
		return err
	}
	fail := func(i int, a Action, err error) (Result, error) {
		res.URL = s.page.URL()
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, fmt.Errorf("action %d (%s): %w", i+1, a.Kind, scrub(err))
	}
	for i, a := range o.Actions {
		var err error
		switch a.Kind {
		case "goto":
			logf("goto %s", a.URL)
			_, err = s.page.Goto(a.URL)
		case "fill":
			var v []byte
			if v, err = a.Value(ctx); err != nil {
				return fail(i, a, fmt.Errorf("get %s: %w", a.Label, err))
			}
			if a.Secret {
				secrets = append(secrets, v)
				res.SecretSent = true
			}
			logf("fill %s with %s", a.Selector, a.Label)
			err = s.page.Locator(a.Selector).First().Fill(string(v))
			if !a.Secret {
				wipe(v)
			}
		case "click":
			logf("click %s", a.Selector)
			if err = s.page.Locator(a.Selector).First().Click(); err == nil {
				s.settle()
			}
		case "press":
			logf("press %s in %s", a.Key, a.Selector)
			if err = s.page.Locator(a.Selector).First().Press(a.Key); err == nil {
				s.settle()
			}
		case "wait_for":
			logf("wait for %s", a.Selector)
			loc := s.page.Locator(a.Selector).First()
			err = s.waitUntil(ctx, a.Selector, timeout, o.Fail, func() bool {
				ok, _ := loc.IsVisible()
				return ok
			})
		case "wait_url":
			logf("wait for the URL to match /%s/", a.Pattern)
			err = s.waitUntil(ctx, "URL /"+a.Pattern.String()+"/", timeout, o.Fail, func() bool {
				return a.Pattern.MatchString(s.page.URL())
			})
		default:
			err = fmt.Errorf("unknown action")
		}
		if err != nil {
			return fail(i, a, err)
		}
		// A wrong password or a challenge often shows up right after a click or a key press.
		if re := matchFail(o.Fail, s.pageText()); re != nil {
			return fail(i, a, fmt.Errorf("%w (%s)", term.ErrFail, re))
		}
	}
	res.URL = s.page.URL()
	if o.StatePath != "" {
		if err := saveState(s.bctx, o.StatePath); err != nil {
			return res, err
		}
		logf("saved the session to %s", o.StatePath)
	}
	return res, nil
}

// saveState writes the session through a private temp file and renames it into place.
func saveState(bctx playwright.BrowserContext, path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The file holds cookies: keep the directory private even if it existed before.
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(name) }()
	if _, err := bctx.StorageState(playwright.BrowserContextStorageStateOptions{Path: new(name)}); err != nil {
		return fmt.Errorf("save the browser session: %w", err)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Check opens Goto with the saved session and reports whether the page lands where a logged-in
// user would (ExpectURL) and / or shows ExpectSelector.
func Check(ctx context.Context, o CheckOptions) (bool, string, error) {
	if _, err := os.Stat(o.StatePath); err != nil {
		return false, "no saved browser session", nil
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = defaultActionTimeout
	}
	s, closeAll, err := open(ctx, o.StatePath, false, timeout, true)
	if err != nil {
		return false, "", err
	}
	defer closeAll()
	if s.ignoredState != "" {
		return false, "the saved session cannot be loaded: " + s.ignoredState, nil
	}
	if _, err := s.page.Goto(o.Goto); err != nil {
		if ctx.Err() != nil {
			return false, "", ctx.Err()
		}
		return false, fmt.Sprintf("cannot open %s: %v", o.Goto, firstLine(err.Error())), nil
	}
	var loc playwright.Locator
	if o.ExpectSelector != "" {
		loc = s.page.Locator(o.ExpectSelector).First()
	}
	ok := func() bool {
		if o.ExpectURL != nil && !o.ExpectURL.MatchString(s.page.URL()) {
			return false
		}
		if loc != nil {
			v, _ := loc.IsVisible()
			return v
		}
		return true
	}
	// Single-page apps often check the session with a request after the first paint and then
	// route to their login page: let the network settle, then require the logged-in state to
	// hold for a second before believing it.
	s.settle()
	var since time.Time
	stable := func() bool {
		if !ok() {
			since = time.Time{}
			return false
		}
		if since.IsZero() {
			since = time.Now()
		}
		return time.Since(since) >= time.Second
	}
	if err := s.waitUntil(ctx, "a logged-in page", min(timeout, 10*time.Second), nil, stable); err != nil {
		if ctx.Err() != nil {
			return false, "", ctx.Err()
		}
		return false, "landed on " + s.page.URL(), nil
	}
	return true, "session valid at " + s.page.URL(), nil
}

// Install downloads the Playwright driver and Chromium. withDeps also installs the system
// libraries Chromium needs on Linux (requires root).
func Install(stdout, stderr io.Writer, withDeps bool) error {
	return playwright.Install(&playwright.RunOptions{
		Browsers: []string{"chromium"},
		WithDeps: withDeps,
		Verbose:  true,
		Stdout:   stdout,
		Stderr:   stderr,
	})
}

// Ready reports whether a headless Chromium can be started.
func Ready(ctx context.Context) error {
	_, closeAll, err := open(ctx, "", false, 10*time.Second, false)
	if err != nil {
		return err
	}
	closeAll()
	return nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
