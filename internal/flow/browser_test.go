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
