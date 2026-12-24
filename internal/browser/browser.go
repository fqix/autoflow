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
	"github.com/google/renameio/v2"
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
	Kind     string         // goto, fill, click, press, select, read, wait_for, wait_url, frame, window
	Selector string         // the element; for frame, the iframe ("" is the page itself)
	URL      string         // goto
	Key      string         // press
	Pattern  *regexp.Regexp // wait_url; read: what to keep of the text (nil: all of it)
	Label    string         // what a fill types, for logs (a secret name, never its value)
	Secret   bool
	Value    func(ctx context.Context) ([]byte, error)
	Option   string // select: the option's value attribute, or its label when ByLabel
	ByLabel  bool
	Name     string // read: the name the text is kept under; fill: the name to type (Value is nil)
	Window   string // window: "new", "main" or "url" (the window whose URL matches Pattern)
	// IfName and IfPattern are a condition on any action: it runs only when what was read
	// as IfName matches IfPattern.
	IfName    string
	IfPattern *regexp.Regexp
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
	// Read holds what the read actions took from the page, by name. The caller owns the
	// values and wipes them; they are only complete when the run succeeded.
	Read map[string][]byte
}

// CheckOptions configures a session check.
type CheckOptions struct {
	StatePath      string
	Goto           string
	ExpectURL      *regexp.Regexp
	ExpectSelector string
	Timeout        time.Duration
}

// session is an open browser. page is the window the actions act on (main is the one the
// run started in), and frame, when set, an iframe of it that they act inside.
type session struct {
	pw           *playwright.Playwright
	browser      playwright.Browser
	bctx         playwright.BrowserContext
	page         playwright.Page
	main         playwright.Page
	frame        playwright.FrameLocator
	ignoredState string // why a saved session could not be loaded (fallback only)
}

// locator finds an element in the frame the actions are in, else on the page.
func (s *session) locator(selector string) playwright.Locator {
	if s.frame != nil {
		return s.frame.Locator(selector).First()
	}
	return s.page.Locator(selector).First()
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
	s.main = s.page
	s.bctx.SetDefaultTimeout(float64(timeout.Milliseconds())) // also for windows the page opens
	s.bctx.SetDefaultNavigationTimeout(float64(timeout.Milliseconds()))
	// Playwright calls do not take a context: closing the browser aborts whatever is running.
	stop := context.AfterFunc(ctx, func() { _ = s.browser.Close() })
	return s, func() { stop(); cleanup() }, nil
}

// pageText returns the visible text of the page (bounded), or "" when it cannot be read.
// Inside a frame the frame's text follows: a page does not include the text of its iframes.
func (s *session) pageText() string {
	opts := playwright.LocatorInnerTextOptions{Timeout: playwright.Float(2000)}
	t, _ := s.page.Locator("body").InnerText(opts)
	if s.frame != nil {
		if ft, err := s.frame.Locator("body").First().InnerText(opts); err == nil {
			t += "\n" + ft
		}
	}
	if len(t) > pageTextMax {
		t = t[:pageTextMax]
	}
	return t
}

// readText is what a read action takes from an element: the value of a form control, the
// visible text of anything else.
const readText = `el => (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement) ? el.value : el.innerText`

// newWindow waits for a window and makes it the one the actions act on: one whose URL
// matches url, or without url one that is not in seen.
func (s *session) newWindow(ctx context.Context, timeout time.Duration, fail []*regexp.Regexp, seen map[playwright.Page]bool, url *regexp.Regexp) error {
	var found playwright.Page
	what := "a new window"
	if url != nil {
		what = "a window at /" + url.String() + "/"
	}
	err := s.waitUntil(ctx, what, timeout, fail, func() bool {
		for _, p := range s.bctx.Pages() {
			if p.IsClosed() {
				continue
			}
			if (url == nil && !seen[p]) || (url != nil && url.MatchString(p.URL())) {
				found = p
				return true
			}
		}
		return false
	})
	if err != nil {
		return err
	}
	seen[found] = true
	s.page, s.frame = found, nil
	s.settle()
	return nil
}

// scrubText masks the secrets in an error message. A value of fewer than four bytes (a
// digit that was read from the page, say) is masked only where it stands alone: as a
// plain substring it would also take the "3" out of "Timeout 30000ms exceeded".
func scrubText(msg string, secrets [][]byte) string {
	for _, v := range secrets {
		if len(v) == 0 {
			continue
		}
		if len(v) >= 4 {
			msg = strings.ReplaceAll(msg, string(v), "******")
			continue
		}
		var b strings.Builder
		rest := msg
		for {
			i := strings.Index(rest, string(v))
			if i < 0 {
				break
			}
			end := i + len(v)
			if (i > 0 && wordByte(rest[i-1])) || (end < len(rest) && wordByte(rest[end])) {
				b.WriteString(rest[:end])
			} else {
				b.WriteString(rest[:i])
				b.WriteString("******")
			}
			rest = rest[end:]
		}
		b.WriteString(rest)
		msg = b.String()
	}
	return msg
}

func wordByte(c byte) bool {
	return c == '_' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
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
	res.Read = map[string][]byte{}
	seen := map[playwright.Page]bool{s.main: true} // windows the actions have been in
	scrub := func(err error) error {
		if msg := scrubText(err.Error(), secrets); msg != err.Error() {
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
		if a.IfPattern != nil {
			// Nothing read under that name (its read was skipped) is no match either. The log
			// does not say why in terms of the text, which may be a secret.
			if text, ok := res.Read[a.IfName]; !ok || !a.IfPattern.Match(text) {
				logf("skip %s: what was read as %s does not match /%s/", a.Kind, a.IfName, a.IfPattern)
				continue
			}
		}
		switch a.Kind {
		case "goto":
			logf("goto %s", a.URL)
			_, err = s.page.Goto(a.URL)
		case "fill":
			var v []byte
			if a.Value == nil { // what a read action took from the page
				read, ok := res.Read[a.Name]
				if !ok {
					return fail(i, a, fmt.Errorf("nothing was read as %q", a.Name))
				}
				v = append([]byte(nil), read...)
			} else if v, err = a.Value(ctx); err != nil {
				return fail(i, a, fmt.Errorf("get %s: %w", a.Label, err))
			}
			if a.Secret {
				secrets = append(secrets, v)
				res.SecretSent = true
			}
			logf("fill %s with %s", a.Selector, a.Label)
			err = s.locator(a.Selector).Fill(string(v))
			if !a.Secret {
				wipe(v)
			}
		case "click":
			logf("click %s", a.Selector)
			if err = s.locator(a.Selector).Click(); err == nil {
				s.settle()
			}
		case "press":
			logf("press %s in %s", a.Key, a.Selector)
			if err = s.locator(a.Selector).Press(a.Key); err == nil {
				s.settle()
			}
		case "select":
			want := playwright.SelectOptionValues{Values: &[]string{a.Option}}
			by := "value"
			if a.ByLabel {
				want, by = playwright.SelectOptionValues{Labels: &[]string{a.Option}}, "label"
			}
			logf("select the option with %s %q in %s", by, a.Option, a.Selector)
			_, err = s.locator(a.Selector).SelectOption(want)
		case "read":
			logf("read %s as %s", a.Selector, a.Name)
			var got any
			if got, err = s.locator(a.Selector).Evaluate(readText, nil); err != nil {
				break
			}
			text := strings.TrimSpace(fmt.Sprint(got))
			if a.Pattern != nil {
				m := a.Pattern.FindStringSubmatch(text)
				if m == nil {
					// The text may be the secret itself: say what failed, not what was read.
					err = fmt.Errorf("the text of %s does not match /%s/", a.Selector, a.Pattern)
					break
				}
				text = m[len(m)-1]
				if len(m) > 1 {
					text = m[1]
				}
			}
			if text == "" {
				err = fmt.Errorf("%s has no text to read", a.Selector)
				break
			}
			if old, ok := res.Read[a.Name]; ok {
				wipe(old)
			}
			res.Read[a.Name] = []byte(text)
			secrets = append(secrets, []byte(text)) // keep it out of error messages as well
		case "frame":
			if a.Selector == "" {
				logf("back to the page")
				s.frame = nil
				break
			}
			logf("enter the frame %s", a.Selector)
			// Looked for where the actions are now, so a frame inside a frame can be entered.
			// It only has to be in the document: a frame that is not shown can still be read.
			s.frame = s.locator(a.Selector).ContentFrame()
			err = s.waitUntil(ctx, "frame "+a.Selector, timeout, o.Fail, func() bool {
				n, _ := s.frame.Owner().Count()
				return n > 0
			})
		case "window":
			if a.Window == "main" {
				logf("back to the main window")
				s.page, s.frame = s.main, nil
				break
			}
			if a.Window == "url" {
				logf("switch to the window at /%s/", a.Pattern)
				err = s.newWindow(ctx, timeout, o.Fail, seen, a.Pattern)
				break
			}
			logf("switch to the new window")
			err = s.newWindow(ctx, timeout, o.Fail, seen, nil)
		case "wait_for":
			logf("wait for %s", a.Selector)
			loc := s.locator(a.Selector)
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

// saveState writes the session to a private temp file, syncs it to disk and renames it into
// place: a crash leaves the old session or the new one, never an empty file.
func saveState(bctx playwright.BrowserContext, path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The file holds cookies: keep the directory private even if it existed before.
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	f, err := renameio.NewPendingFile(path, renameio.WithTempDir(dir), renameio.WithStaticPermissions(0o600))
	if err != nil {
		return err
	}
	defer f.Cleanup() //nolint:errcheck // does nothing after the rename
	// Playwright opens the temp file by its name and writes it.
	if _, err := bctx.StorageState(playwright.BrowserContextStorageStateOptions{Path: new(f.Name())}); err != nil {
		return fmt.Errorf("save the browser session: %w", err)
	}
	return f.CloseAtomicallyReplace()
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
