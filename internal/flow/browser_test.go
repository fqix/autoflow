package flow

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/browser"
)

// webSite is a one-page login (password only) with a session cookie.
func webSite(t *testing.T, logins *atomic.Int64) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.FormValue("pass") == os.Getenv("WANT_PW") {
			logins.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "ok", Path: "/", Expires: time.Now().Add(time.Hour)})
			http.Redirect(w, r, "/home", http.StatusSeeOther)
			return
		}
		msg := ""
		if r.Method == http.MethodPost {
			msg = "<p>Login failed</p>"
		}
		fmt.Fprintf(w, `<html><body>%s<form method="post"><input id="pass" name="pass" type="password"><button>Go</button></form></body></html>`, msg)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("s"); err != nil || c.Value != "ok" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		fmt.Fprint(w, `<html><body><div id="me">alice</div></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

const browserDoc = `
secrets:
  pw: {env: TEST_PW}
flows:
  web:
    check:
      browser: {state: web, goto: "$URL/home", expect_selector: "#me"}
    steps:
      - browser:
          state: web
          actions:
            - goto: "$URL/login"
            - fill: {selector: "#pass", send: pw}
            - click: "text=Go"
            - wait_url: '/home$'
          fail: ['Login failed']
`

func TestBrowserFlowLogsInOnceThenSkips(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := browser.Ready(ctx); err != nil {
		if os.Getenv("AUTOFLOW_BROWSER_TESTS") == "1" {
			t.Fatalf("browser not ready: %v", err)
		}
		t.Skipf("browser not installed: %v", err)
	}
	e := newEnv(t)
	var logins atomic.Int64
	site := webSite(t, &logins)
	stateDir := filepath.Join(e.dir, "state")
	r := e.runner(strings.ReplaceAll(browserDoc, "$URL", site.URL), func(r *Runner) { r.StateDir = stateDir })
	if err := r.Run(ctx, "web", nil); err != nil {
		t.Fatalf("first run: %v\n%s", err, e.stderr.String())
	}
	if out, _ := r.RunOutcome(ctx, "web", nil); !out.Skipped || logins.Load() != 1 {
		t.Fatalf("second run should be skipped by the browser check: %+v logins=%d\n%s", out, logins.Load(), e.stderr.String())
	}
	if _, err := os.Stat(filepath.Join(stateDir, "browser", "web.json")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.stderr.String(), os.Getenv("TEST_PW")) {
		t.Fatal("the password leaked into the log")
	}
	// A wrong password is a fail-pattern abort (exit 4) and is not retried.
	t.Setenv("TEST_PW", "nope")
	_ = os.RemoveAll(stateDir)
	r = e.runner(strings.ReplaceAll(browserDoc, "$URL", site.URL), func(r *Runner) { r.StateDir = stateDir })
	if err := r.Run(ctx, "web", nil); ExitCode(err) != 4 {
		t.Fatalf("wrong password: exit %d (%v)", ExitCode(err), err)
	}
}

func TestBrowserDryRunAndNotInstalled(t *testing.T) {
	e := newEnv(t)
	r := e.runner(strings.ReplaceAll(browserDoc, "$URL", "https://example.invalid"), func(r *Runner) {
		r.DryRun = true
		r.Force = true
		r.StateDir = filepath.Join(e.dir, "st")
	})
	if err := r.Run(context.Background(), "web", nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"dry-run: [browser, headless] session " + filepath.Join(e.dir, "st", "browser", "web.json"),
		"fill #pass with secret pw", "wait for the URL to match //home$/"} {
		if !strings.Contains(e.stderr.String()+e.stdout.String(), want) {
			t.Errorf("dry-run output lacks %q:\n%s", want, e.stderr.String())
		}
	}
}

func TestBrowserSessionNameTemplates(t *testing.T) {
	e := newEnv(t)
	doc := `
flows:
  web:
    params: {host: {required: true}}
    steps:
      - browser:
          state: "web-{{.params.host}}"
          actions: [{goto: "https://{{.params.host}}/"}]
`
	r := e.runner(doc, func(r *Runner) { r.DryRun = true; r.StateDir = filepath.Join(e.dir, "st") })
	if err := r.Run(context.Background(), "web", map[string]string{"host": "grafana.a.example"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.stderr.String(), filepath.Join(e.dir, "st", "browser", "web-grafana.a.example.json")) {
		t.Fatalf("templated session path missing:\n%s", e.stderr.String())
	}
	if err := r.Run(context.Background(), "web", map[string]string{"host": "../../etc"}); ExitCode(err) != 2 {
		t.Fatalf("a rendered name with path parts must be refused: %v", err)
	}
}

func TestBrowserWithoutState(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  w:
    steps:
      - browser: {actions: [{goto: "https://example.invalid/"}]}
`, func(r *Runner) { r.DryRun = true })
	if err := r.Run(context.Background(), "w", nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.stderr.String(), "dry-run: [browser, headless] no saved session") {
		t.Fatalf("output:\n%s", e.stderr.String())
	}
}

// codeSite shows a code, wants the right option of a drop-down, and takes the code back.
func codeSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/code", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.FormValue("code") == "246810" && r.FormValue("mode") == "yes" {
				fmt.Fprint(w, `<html><body><div id="me">alice</div><span id="ticket">T-77</span></body></html>`)
				return
			}
			fmt.Fprint(w, `<html><body><p>Login failed</p></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body><p>Your code: <b id="code">246810</b></p><form method="post">
			<select name="mode"><option value="no">No</option><option value="yes">Yes please</option></select>
			<input name="code"><button>Go</button></form></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

const readDoc = `
flows:
  web:
    steps:
      - id: login
        browser:
          actions:
            - goto: "$URL/code"
            - read: {selector: "#code", as: code}
            - select: {selector: "select[name=mode]", label: "Yes please"}
            - fill: {selector: "input[name=code]", from: code}
            - click: "text=Go"
            - wait_for: "#me"
            - read: {selector: "#ticket", as: ticket, match: 'T-(\d+)'}
          fail: ['Login failed']
        outputs: [ticket]
        sensitive_outputs: [code]
      - run: [sh, -c, 'echo "ticket $1"', sh, "{{.steps.login.outputs.ticket}}"]
      - interact:
          run: [sh, -c, 'printf "Code: "; read -r c; if [ "$c" = 246810 ]; then echo accepted; else echo refused; exit 1; fi']
          answers: [{expect: 'Code: $', send_reg: login.code}]
          success: ['accepted']
`

// What read takes from the page fills a field of the same step, and reaches later steps as
// the step's outputs: an ordinary one in a template, a sensitive one through send_reg only.
func TestBrowserReadBecomesOutputs(t *testing.T) {
	needsBrowser(t)
	site := codeSite(t)
	e := newEnv(t)
	r := e.runner(strings.ReplaceAll(readDoc, "$URL", site.URL))
	if err := r.Run(context.Background(), "web", nil); err != nil {
		t.Fatalf("run: %v\n%s", err, e.stderr.String())
	}
	out := e.stderr.String() + e.stdout.String()
	for _, want := range []string{"read #code as code", `select the option with label "Yes please" in select[name=mode]`,
		"fill input[name=code] with what was read as code", "ticket 77", "answered register login.code", "accepted"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "246810") {
		t.Errorf("the code that was read leaked:\n%s", out)
	}
}

// The same in a dependency graph: the steps that need the browser step get its outputs, also
// when they run side by side.
func TestBrowserOutputsInADependencyGraph(t *testing.T) {
	needsBrowser(t)
	site := codeSite(t)
	e := newEnv(t)
	r := e.runner(strings.ReplaceAll(`
flows:
  web:
    steps:
      - id: login
        browser:
          actions:
            - goto: "$URL/code"
            - read: {selector: "#code", as: code}
            - select: {selector: "select[name=mode]", label: "Yes please"}
            - fill: {selector: "input[name=code]", from: code}
            - click: "text=Go"
            - wait_for: "#me"
            - read: {selector: "#ticket", as: ticket, match: 'T-(\d+)'}
        outputs: [ticket]
        sensitive_outputs: [code]
      - id: side
        run: [echo, side]
      - id: show
        needs: [login, side]
        run: [sh, -c, 'echo "ticket $1"', sh, "{{.steps.login.outputs.ticket}}"]
      - id: send
        needs: [login]
        interact:
          run: [sh, -c, 'printf "Code: "; read -r c; if [ "$c" = 246810 ]; then echo accepted; else echo refused; exit 1; fi']
          answers: [{expect: 'Code: $', send_reg: login.code}]
          success: ['accepted']
`, "$URL", site.URL))
	if err := r.Run(context.Background(), "web", nil); err != nil {
		t.Fatalf("run: %v\n%s", err, e.stderr.String())
	}
	out := e.stderr.String() + e.stdout.String()
	for _, want := range []string{"ticket 77", "answered register login.code", "accepted"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "246810") {
		t.Errorf("the code that was read leaked:\n%s", out)
	}
}

func TestBrowserNewActionsDryRun(t *testing.T) {
	e := newEnv(t)
	r := e.runner(`
flows:
  w:
    steps:
      - id: s
        browser:
          actions:
            - goto: "https://example.invalid/"
            - frame: "#login"
            - select: {selector: "select", value: "{{.params.mode}}"}
            - read: {selector: "#code", as: code}
            - fill: {selector: "#in", from: code}
            - frame: ""
            - window: new
            - window: {url: '/login$'}
            - if: {read: code, match: '^\d+$'}
              click: "#go"
            - window: main
        outputs: [code]
      - run: [echo, "{{.steps.s.outputs.code}}"]
    params: {mode: {default: yes}}
`, func(r *Runner) { r.DryRun = true })
	if err := r.Run(context.Background(), "w", nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"enter the frame #login", `select the option with value "yes" in select`, "read #code as code",
		"fill #in with what was read as code", "back to the page", "switch to the new window", "switch to the window at //login$/",
		"if what was read as code matches /^\\d+$/: click #go", "back to the main window", "dry-run: echo ‹s.code›"} {
		if !strings.Contains(e.stderr.String(), want) {
			t.Errorf("dry-run output lacks %q:\n%s", want, e.stderr.String())
		}
	}
}

// needsBrowser skips unless Chromium starts; with AUTOFLOW_BROWSER_TESTS=1 it fails instead.
func needsBrowser(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := browser.Ready(ctx); err != nil {
		if os.Getenv("AUTOFLOW_BROWSER_TESTS") == "1" {
			t.Fatalf("browser not ready: %v", err)
		}
		t.Skipf("browser not installed: %v", err)
	}
}
