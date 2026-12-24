package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/term"
)

const (
	fakeUser = "alice"
	fakePass = "s3cret-pass"
	fakeOTP  = "424242"
)

// fakeSite is a login site with a password page, an OTP page and a dashboard behind a
// session cookie. Sessions issued before a reset are no longer accepted.
type fakeSite struct {
	*httptest.Server
	generation atomic.Int64
	logins     atomic.Int64
}

func newFakeSite(t *testing.T) *fakeSite {
	t.Helper()
	s := &fakeSite{}
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", body)
	}
	loginForm := func(w http.ResponseWriter, msg string) {
		page(w, msg+`<form method="post" action="/login">
			<input id="user" name="user"><input id="pass" name="pass" type="password">
			<button type="submit">Sign in</button></form>`)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			loginForm(w, "")
			return
		}
		if r.FormValue("user") != fakeUser || r.FormValue("pass") != fakePass {
			loginForm(w, `<p class="error">Invalid username or password</p>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: "1", Path: "/"})
		http.Redirect(w, r, "/otp", http.StatusSeeOther)
	})
	mux.HandleFunc("/otp", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("pre"); err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			page(w, `<form method="post" action="/otp"><label>Verification code</label>
				<input name="otp" autocomplete="one-time-code"></form>`) // submitted with Enter
			return
		}
		if r.FormValue("otp") != fakeOTP {
			page(w, `<p>Invalid verification code</p>`)
			return
		}
		s.logins.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: fmt.Sprint(s.generation.Load()), Path: "/", Expires: time.Now().Add(time.Hour)})
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
	})
	// /app is a single-page app: the shell always loads, then a script asks /api/me and routes
	// to /login when the session is not valid (the trap for a naive check).
	mux.HandleFunc("/app", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<div id="root">loading</div><script>
			fetch('/api/me').then(r => { if (r.status !== 200) { location.href = '/login'; return; }
				document.getElementById('root').innerHTML = '<h1 id="welcome">Welcome alice</h1>'; });
		</script>`)
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		c, err := r.Cookie("session")
		if err != nil || c.Value != fmt.Sprint(s.generation.Load()) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"user":"alice"}`)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value != fmt.Sprint(s.generation.Load()) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		page(w, `<h1 id="welcome">Welcome alice</h1>`)
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// needBrowser skips unless Chromium starts; with AUTOFLOW_BROWSER_TESTS=1 it fails instead,
// so CI cannot silently skip the browser job.
func needBrowser(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := Ready(ctx); err != nil {
		if os.Getenv("AUTOFLOW_BROWSER_TESTS") == "1" {
			t.Fatalf("browser not ready: %v", err)
		}
		t.Skipf("browser not installed (autoflow browser install): %v", err)
	}
}

func val(s string) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) { return []byte(s), nil }
}

func loginActions(base, pass string) []Action {
	return []Action{
		{Kind: "goto", URL: base + "/dashboard"}, // redirected to the login page
		{Kind: "fill", Selector: "#user", Label: "text", Value: val(fakeUser)},
		{Kind: "fill", Selector: "#pass", Label: "secret pw", Secret: true, Value: val(pass)},
		{Kind: "click", Selector: "text=Sign in"},
		{Kind: "fill", Selector: "input[name=otp]", Label: "secret otp", Secret: true, Value: val(fakeOTP)},
		{Kind: "press", Selector: "input[name=otp]", Key: "Enter"},
		{Kind: "wait_url", Pattern: regexp.MustCompile(`/dashboard$`)},
		{Kind: "wait_for", Selector: "#welcome"},
	}
}

var failPatterns = []*regexp.Regexp{regexp.MustCompile(`Invalid (username or password|verification code)`)}

func TestLoginSavesSessionAndCheckUsesIt(t *testing.T) {
	needBrowser(t)
	site := newFakeSite(t)
	state := filepath.Join(t.TempDir(), "browser", "fake.json")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	check := CheckOptions{StatePath: state, Goto: site.URL + "/dashboard", ExpectURL: regexp.MustCompile(`/dashboard$`), ExpectSelector: "#welcome"}

	if ok, why, err := Check(ctx, check); err != nil || ok || why != "no saved browser session" {
		t.Fatalf("before login: %v %q %v", ok, why, err)
	}
	var log strings.Builder
	res, err := Run(ctx, Options{StatePath: state, Actions: loginActions(site.URL, fakePass), Fail: failPatterns,
		Log: func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) }})
	if err != nil {
		t.Fatalf("login: %v\n%s", err, log.String())
	}
	if !strings.HasSuffix(res.URL, "/dashboard") || !res.SecretSent || site.logins.Load() != 1 {
		t.Fatalf("result %+v logins=%d", res, site.logins.Load())
	}
	if strings.Contains(log.String(), fakePass) || strings.Contains(log.String(), fakeOTP) {
		t.Fatalf("a secret leaked into the log:\n%s", log.String())
	}
	info, err := os.Stat(state)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("session file: %v %v", info, err)
	}
	if b, _ := os.ReadFile(state); !strings.Contains(string(b), `"session"`) {
		t.Fatalf("session cookie not saved: %s", b)
	}
	if ok, why, err := Check(ctx, check); err != nil || !ok {
		t.Fatalf("check with the saved session: %v %q %v", ok, why, err)
	}
	// The server ends the session: the check now lands on the login page.
	site.generation.Add(1)
	if ok, why, err := Check(ctx, check); err != nil || ok || !strings.Contains(why, "/login") {
		t.Fatalf("check after the session ended: %v %q %v", ok, why, err)
	}
}

func TestWrongPasswordFailsFastWithoutLeaking(t *testing.T) {
	needBrowser(t)
	site := newFakeSite(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	state := filepath.Join(t.TempDir(), "s.json")
	start := time.Now()
	res, err := Run(ctx, Options{StatePath: state, Actions: loginActions(site.URL, "wrong-pass-xyz"), Fail: failPatterns, ActionTimeout: 20 * time.Second})
	if !errors.Is(err, term.ErrFail) || !res.SecretSent {
		t.Fatalf("want a fail-pattern error with SecretSent, got %v %+v", err, res)
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("the fail pattern should stop the run early, took %s", d)
	}
	if strings.Contains(err.Error(), "wrong-pass-xyz") {
		t.Fatalf("the password leaked into the error: %v", err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("no session may be saved after a failed login")
	}
}

func TestWaitTimesOutAndCancelStops(t *testing.T) {
	needBrowser(t)
	site := newFakeSite(t)
	ctx := context.Background()
	_, err := Run(ctx, Options{ActionTimeout: 2 * time.Second, Actions: []Action{
		{Kind: "goto", URL: site.URL + "/login"},
		{Kind: "wait_for", Selector: "#never-there"},
	}})
	if !errors.Is(err, term.ErrTimeout) {
		t.Fatalf("want a timeout, got %v", err)
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	_, err = Run(cctx, Options{ActionTimeout: time.Minute, Actions: []Action{
		{Kind: "goto", URL: site.URL + "/login"},
		{Kind: "wait_for", Selector: "#never-there"},
	}})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 20*time.Second {
		t.Fatalf("cancel should stop the run: %v after %s", err, time.Since(start))
	}
}

func TestMatchFail(t *testing.T) {
	if matchFail(failPatterns, "all good") != nil || matchFail(failPatterns, "x Invalid username or password y") == nil {
		t.Fatal("matchFail")
	}
}

func TestCheckWaitsForSinglePageAppRedirect(t *testing.T) {
	needBrowser(t)
	site := newFakeSite(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	state := filepath.Join(t.TempDir(), "spa.json")
	if _, err := Run(ctx, Options{StatePath: state, Actions: loginActions(site.URL, fakePass), Fail: failPatterns}); err != nil {
		t.Fatal(err)
	}
	// URL-only check on the SPA shell: valid session -> ok; ended session -> the script
	// routes to /login after the first paint and the check must notice.
	check := CheckOptions{StatePath: state, Goto: site.URL + "/app", ExpectURL: regexp.MustCompile(`/app$`)}
	if ok, why, err := Check(ctx, check); err != nil || !ok {
		t.Fatalf("valid session: %v %q %v", ok, why, err)
	}
	site.generation.Add(1)
	if ok, why, err := Check(ctx, check); err != nil || ok || !strings.Contains(why, "/login") {
		t.Fatalf("ended session must not pass on the SPA shell: %v %q %v", ok, why, err)
	}
}

func TestCorruptSessionAndLateFailAndDirMode(t *testing.T) {
	needBrowser(t)
	site := newFakeSite(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "browser")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "s.json")
	_ = os.WriteFile(state, []byte("{not json"), 0o644)
	check := CheckOptions{StatePath: state, Goto: site.URL + "/dashboard", ExpectSelector: "#welcome"}
	if ok, why, err := Check(ctx, check); err != nil || ok || !strings.Contains(why, "cannot be loaded") {
		t.Fatalf("corrupt session check: %v %q %v", ok, why, err)
	}
	var log strings.Builder
	if _, err := Run(ctx, Options{StatePath: state, Actions: loginActions(site.URL, fakePass), Fail: failPatterns,
		Log: func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) }}); err != nil {
		t.Fatalf("a corrupt session must not block the login: %v", err)
	}
	if !strings.Contains(log.String(), "ignoring the saved session") {
		t.Fatalf("log: %s", log.String())
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Fatalf("session dir mode %v", info.Mode().Perm())
	}
	// The new session replaces the old file whole: private, and no temp file stays behind.
	if info, _ := os.Stat(state); info.Mode().Perm() != 0o600 {
		t.Fatalf("session file mode %v", info.Mode().Perm())
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Fatalf("files next to the session: %v", files)
	}
	if ok, why, err := Check(ctx, check); err != nil || !ok {
		t.Fatalf("check with the saved session: %v %q %v", ok, why, err)
	}
	// A login whose last action is the click: the error page that follows must still count.
	_, err := Run(ctx, Options{Actions: []Action{
		{Kind: "goto", URL: site.URL + "/login"},
		{Kind: "fill", Selector: "#user", Label: "text", Value: val(fakeUser)},
		{Kind: "fill", Selector: "#pass", Label: "secret", Secret: true, Value: val("bad")},
		{Kind: "click", Selector: "text=Sign in"},
	}, Fail: failPatterns})
	if !errors.Is(err, term.ErrFail) {
		t.Fatalf("a wrong password on the last click must fail: %v", err)
	}
}

// A secret is masked wherever it shows up in an error message; a very short one (a digit
// that was read from the page) only where it stands alone, so that the rest stays readable.
func TestScrubText(t *testing.T) {
	for _, c := range []struct {
		msg    string
		secret []string
		want   string
	}{
		{"fill #pw with hunter22: Timeout 30000ms exceeded", []string{"hunter22"}, "fill #pw with ******: Timeout 30000ms exceeded"},
		{"Timeout 30000ms exceeded, got 3", []string{"3"}, "Timeout 30000ms exceeded, got ******"},
		{`<b id="n">42</b> is not 420 or x42`, []string{"42"}, `<b id="n">******</b> is not 420 or x42`},
		{"3", []string{"3"}, "******"},
		{"验证码7，共7位", []string{"7"}, "验证码******，共******位"},
		{"abc and abcd", []string{"abcd", "", "abc"}, "****** and ******"},
		{"nothing to hide", nil, "nothing to hide"},
	} {
		var secrets [][]byte
		for _, v := range c.secret {
			secrets = append(secrets, []byte(v))
		}
		if got := scrubText(c.msg, secrets); got != c.want {
			t.Errorf("scrubText(%q, %q) = %q, want %q", c.msg, c.secret, got, c.want)
		}
	}
}
