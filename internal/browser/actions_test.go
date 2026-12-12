package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/term"
)

// formSite has the pages the select, read, frame and window actions are for. A login on any
// of them sets a session cookie, and /home shows who is signed in.
type formSite struct {
	*httptest.Server
	code string // what /code shows and wants back
}

func newFormSite(t *testing.T) *formSite {
	t.Helper()
	s := &formSite{code: "731985"}
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", body)
	}
	signIn := func(w http.ResponseWriter) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
	}
	mux := http.NewServeMux()
	// /form wants the second option of a drop-down, besides the password.
	mux.HandleFunc("/form", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			page(w, `<form method="post" action="/form"><input id="pass" name="pass" type="password">
				<select name="mode"><option value="no">Do not sign me in</option><option value="yes">Please sign me in</option></select>
				<button type="submit">Sign in</button></form>`)
			return
		}
		if r.FormValue("pass") != fakePass || r.FormValue("mode") != "yes" {
			page(w, `<p>Invalid username or password</p>`)
			return
		}
		signIn(w)
		http.Redirect(w, r, "/home", http.StatusSeeOther)
	})
	// /code shows a code in three ways (text, a sentence, an input's value) and wants it back.
	mux.HandleFunc("/code", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			page(w, fmt.Sprintf(`<p>Enter <code id="code"> %[1]s </code> below.</p>
				<p id="hint">Your code is %[1]s today</p><input id="token" value="tok-%[1]s" readonly>
				<form method="post" action="/code"><input name="code"></form>`, s.code))
			return
		}
		if r.FormValue("code") != s.code {
			page(w, `<p>Invalid verification code</p>`)
			return
		}
		signIn(w)
		http.Redirect(w, r, "/home", http.StatusSeeOther)
	})
	// /inner is a login form that stays where it is: inside a frame, or in a window of its own.
	mux.HandleFunc("/inner", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			page(w, `<form method="post" action="/inner"><input id="pass" name="pass" type="password">
				<button type="submit">Sign in</button></form>`)
			return
		}
		if r.FormValue("pass") != fakePass {
			page(w, `<p>Invalid username or password</p>`)
			return
		}
		signIn(w)
		page(w, `<p id="in">Signed in</p>`)
	})
	mux.HandleFunc("/framed", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<h1>Outer page</h1><iframe id="login" src="/inner" style="width:400px;height:200px"></iframe>`)
	})
	// /nested has the framed login one frame deeper; /hidden has a frame that is not shown.
	mux.HandleFunc("/nested", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<h1>Outermost page</h1><iframe id="outer" src="/framed" style="width:500px;height:300px"></iframe>`)
	})
	mux.HandleFunc("/hidden", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<h1>Page</h1><iframe id="quiet" src="/code" style="visibility:hidden;width:0;height:0;border:0"></iframe>`)
	})
	// /popups opens two windows at once: only one of them is the login.
	mux.HandleFunc("/popups", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<button id="open" onclick="window.open('/home', 'a', 'width=300,height=200'); window.open('/inner', 'b', 'width=400,height=300')">Log in</button>`)
	})
	mux.HandleFunc("/popup", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<button id="open" onclick="window.open('/inner', '_blank', 'width=400,height=300')">Log in</button>`)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err != nil || c.Value != "ok" {
			page(w, `<p id="anon">Not signed in</p>`)
			return
		}
		page(w, `<h1 id="welcome">Welcome alice</h1>`)
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// runLogged runs the actions with a short action timeout and returns the log with the result.
func runLogged(t *testing.T, actions []Action) (Result, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var log strings.Builder
	res, err := Run(ctx, Options{Actions: actions, Fail: failPatterns, ActionTimeout: 10 * time.Second,
		Log: func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) }})
	return res, log.String(), err
}

func TestSelectOption(t *testing.T) {
	needBrowser(t)
	site := newFormSite(t)
	form := func(sel Action) []Action {
		return []Action{
			{Kind: "goto", URL: site.URL + "/form"},
			{Kind: "fill", Selector: "#pass", Label: "secret pw", Secret: true, Value: val(fakePass)},
			sel,
			{Kind: "click", Selector: "text=Sign in"},
			{Kind: "wait_for", Selector: "#welcome"},
		}
	}
	for name, sel := range map[string]Action{
		"by value": {Kind: "select", Selector: "select[name=mode]", Option: "yes"},
		"by label": {Kind: "select", Selector: "select[name=mode]", Option: "Please sign me in", ByLabel: true},
	} {
		if res, log, err := runLogged(t, form(sel)); err != nil || !strings.HasSuffix(res.URL, "/home") {
			t.Errorf("%s: %v %+v\n%s", name, err, res, log)
		}
	}
	// The other option is refused by the site, and an option that does not exist by the action.
	if _, _, err := runLogged(t, form(Action{Kind: "select", Selector: "select[name=mode]", Option: "no"})); !errors.Is(err, term.ErrFail) {
		t.Errorf("the wrong option: want a fail-pattern error, got %v", err)
	}
	_, _, err := runLogged(t, form(Action{Kind: "select", Selector: "select[name=mode]", Option: "maybe"}))
	if err == nil || !strings.Contains(err.Error(), "action 3 (select)") {
		t.Errorf("a missing option: want the select action to fail, got %v", err)
	}
}

func TestReadAndFillFromIt(t *testing.T) {
	needBrowser(t)
	site := newFormSite(t)
	res, log, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/code"},
		{Kind: "read", Selector: "#code", Name: "code"}, // trimmed text
		{Kind: "read", Selector: "#hint", Name: "hinted", Pattern: regexp.MustCompile(`code is (\d+)`)},
		{Kind: "read", Selector: "#hint", Name: "whole", Pattern: regexp.MustCompile(`\d+ today`)},
		{Kind: "read", Selector: "#token", Name: "token"}, // an input: its value
		{Kind: "fill", Selector: "input[name=code]", Name: "code", Label: "what was read as code", Secret: true},
		{Kind: "press", Selector: "input[name=code]", Key: "Enter"},
		{Kind: "wait_for", Selector: "#welcome"},
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	want := map[string]string{"code": site.code, "hinted": site.code, "whole": site.code + " today", "token": "tok-" + site.code}
	for k, v := range want {
		if string(res.Read[k]) != v {
			t.Errorf("read %s = %q, want %q", k, res.Read[k], v)
		}
	}
	if !res.SecretSent {
		t.Error("typing what was read counts as sending a secret: the run must not be retried")
	}
	if strings.Contains(log, site.code) {
		t.Errorf("what was read leaked into the log:\n%s", log)
	}

	// A text that does not match, an element without text, and a name that was never read.
	_, _, err = runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/code"},
		{Kind: "read", Selector: "#hint", Name: "x", Pattern: regexp.MustCompile(`^\d+$`)},
	})
	if err == nil || !strings.Contains(err.Error(), "does not match") || strings.Contains(err.Error(), site.code) {
		t.Errorf("no match: want an error that does not quote the text, got %v", err)
	}
	_, _, err = runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/code"},
		{Kind: "read", Selector: "input[name=code]", Name: "x"},
	})
	if err == nil || !strings.Contains(err.Error(), "has no text to read") {
		t.Errorf("empty: got %v", err)
	}
	_, _, err = runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/code"},
		{Kind: "fill", Selector: "input[name=code]", Name: "never", Label: "what was read as never", Secret: true},
	})
	if err == nil || !strings.Contains(err.Error(), `nothing was read as "never"`) {
		t.Errorf("unread name: got %v", err)
	}
}

func TestFrame(t *testing.T) {
	needBrowser(t)
	site := newFormSite(t)
	login := func(pass string) []Action {
		return []Action{
			{Kind: "goto", URL: site.URL + "/framed"},
			{Kind: "frame", Selector: "#login"},
			{Kind: "fill", Selector: "#pass", Label: "secret pw", Secret: true, Value: val(pass)},
			{Kind: "click", Selector: "text=Sign in"},
			{Kind: "wait_for", Selector: "#in"}, // inside the frame
			{Kind: "frame", Selector: ""},
			{Kind: "wait_for", Selector: "text=Outer page"}, // on the page again
			{Kind: "goto", URL: site.URL + "/home"},
			{Kind: "wait_for", Selector: "#welcome"},
		}
	}
	if _, log, err := runLogged(t, login(fakePass)); err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	// The text of the frame is checked against the fail patterns as well.
	if _, log, err := runLogged(t, login("wrong-pass-xyz")); !errors.Is(err, term.ErrFail) {
		t.Fatalf("a wrong password inside the frame: want a fail-pattern error, got %v\n%s", err, log)
	}
	// Without entering the frame its elements are not on the page; a frame that is not there times out.
	_, _, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/framed"},
		{Kind: "wait_for", Selector: "#pass"},
	})
	if !errors.Is(err, term.ErrTimeout) {
		t.Errorf("outside the frame: want a timeout, got %v", err)
	}
	_, _, err = runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/framed"},
		{Kind: "frame", Selector: "#no-such-frame"},
	})
	if !errors.Is(err, term.ErrTimeout) {
		t.Errorf("a missing frame: want a timeout, got %v", err)
	}
}

func TestNewWindow(t *testing.T) {
	needBrowser(t)
	site := newFormSite(t)
	res, log, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/popup"},
		{Kind: "click", Selector: "#open"},
		{Kind: "window", Window: "new"},
		{Kind: "fill", Selector: "#pass", Label: "secret pw", Secret: true, Value: val(fakePass)},
		{Kind: "click", Selector: "text=Sign in"},
		{Kind: "wait_for", Selector: "#in"},
		{Kind: "window", Window: "main"},
		{Kind: "wait_for", Selector: "#open"}, // the first window again
		{Kind: "goto", URL: site.URL + "/home"},
		{Kind: "wait_for", Selector: "#welcome"}, // the two windows share the session
	})
	if err != nil || !strings.HasSuffix(res.URL, "/home") {
		t.Fatalf("%v %+v\n%s", err, res, log)
	}
	// No window opens: the action waits, then times out.
	_, _, err = runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/popup"},
		{Kind: "window", Window: "new"},
	})
	if !errors.Is(err, term.ErrTimeout) || !strings.Contains(err.Error(), "a new window") {
		t.Errorf("no new window: want a timeout, got %v", err)
	}
}

func TestNestedAndHiddenFrame(t *testing.T) {
	needBrowser(t)
	site := newFormSite(t)
	// A frame is looked for inside the frame the actions are in.
	if _, log, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/nested"},
		{Kind: "frame", Selector: "#outer"},
		{Kind: "frame", Selector: "#login"},
		{Kind: "fill", Selector: "#pass", Label: "secret pw", Secret: true, Value: val(fakePass)},
		{Kind: "click", Selector: "text=Sign in"},
		{Kind: "wait_for", Selector: "#in"},
		{Kind: "frame", Selector: ""},
		{Kind: "wait_for", Selector: "text=Outermost page"},
	}); err != nil {
		t.Fatalf("nested frames: %v\n%s", err, log)
	}
	// From the page the inner frame is not there: it is one level down.
	if _, _, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/nested"},
		{Kind: "frame", Selector: "#login"},
	}); !errors.Is(err, term.ErrTimeout) {
		t.Errorf("the inner frame from the page: want a timeout, got %v", err)
	}
	// A frame that is not shown can be entered and read.
	res, log, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/hidden"},
		{Kind: "frame", Selector: "#quiet"},
		{Kind: "read", Selector: "#token", Name: "token"},
	})
	if err != nil || string(res.Read["token"]) != "tok-"+site.code {
		t.Fatalf("hidden frame: %v read=%q\n%s", err, res.Read["token"], log)
	}
}

func TestWindowByURL(t *testing.T) {
	needBrowser(t)
	site := newFormSite(t)
	if _, log, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/popups"},
		{Kind: "click", Selector: "#open"},
		{Kind: "window", Window: "url", Pattern: regexp.MustCompile(`/inner$`)},
		{Kind: "fill", Selector: "#pass", Label: "secret pw", Secret: true, Value: val(fakePass)},
		{Kind: "click", Selector: "text=Sign in"},
		{Kind: "wait_for", Selector: "#in"},
		{Kind: "window", Window: "url", Pattern: regexp.MustCompile(`/home$`)}, // the other one
		{Kind: "wait_for", Selector: "#anon"},                                  // loaded before the login
		{Kind: "window", Window: "main"},
		{Kind: "wait_for", Selector: "#open"},
	}); err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	_, _, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/popups"},
		{Kind: "click", Selector: "#open"},
		{Kind: "window", Window: "url", Pattern: regexp.MustCompile(`/nowhere$`)},
	})
	if !errors.Is(err, term.ErrTimeout) || !strings.Contains(err.Error(), "a window at /") {
		t.Errorf("no window at that address: want a timeout, got %v", err)
	}
}

func TestIfRunsAnActionOnlyWhenTheTextMatches(t *testing.T) {
	needBrowser(t)
	site := newFormSite(t)
	res, log, err := runLogged(t, []Action{
		{Kind: "goto", URL: site.URL + "/code"},
		{Kind: "read", Selector: "#hint", Name: "hint"},
		{Kind: "read", Selector: "#code", Name: "code"},
		// The first fill would be wrong, and is skipped; the second one runs.
		{Kind: "fill", Selector: "input[name=code]", Label: "text", Value: val("000000"), IfName: "hint", IfPattern: regexp.MustCompile(`code was`)},
		{Kind: "fill", Selector: "input[name=code]", Name: "code", Label: "what was read as code", Secret: true, IfName: "hint", IfPattern: regexp.MustCompile(`code is \d+`)},
		// A name that was never read matches nothing.
		{Kind: "goto", URL: site.URL + "/form", IfName: "never", IfPattern: regexp.MustCompile(`.*`)},
		{Kind: "press", Selector: "input[name=code]", Key: "Enter"},
		{Kind: "wait_for", Selector: "#welcome"},
	})
	if err != nil || !strings.HasSuffix(res.URL, "/home") {
		t.Fatalf("%v %+v\n%s", err, res, log)
	}
	for _, want := range []string{"skip fill: what was read as hint does not match /code was/", "skip goto: what was read as never does not match"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, site.code) {
		t.Errorf("what was read leaked into the log:\n%s", log)
	}
}
