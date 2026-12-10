package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// proxyDoc's proxy step stands in for `ssh -W`: it asks for a password on /dev/tty, then
// prints a banner and echoes the stream.
const proxyDoc = `
secrets:
  pw: {env: PROXY_PW}
flows:
  jump:
    params: {target: {required: true}}
    steps:
      - name: pre
        run: [sh, -c, "echo pre-step-output"]
      - name: tunnel
        interact:
          run: [sh, -c, 'printf "Password: " >/dev/tty; read pw </dev/tty; [ "$pw" = "$1" ] || { echo denied >&2; exit 255; }; printf "SSH-2.0-%s\r\n" "$2"; cat', sh, right-pw, "{{.params.target}}"]
          answers: [{expect: 'Password: $', send: pw}]
          echo: false
          proxy: true
`

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func runProxy(t *testing.T, cfg string, payload string, args ...string) (int, string, string) {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inR.Close() }()
	go func() {
		_, _ = inW.WriteString(payload)
		time.Sleep(200 * time.Millisecond)
		_ = inW.Close()
	}()
	var out, errb lockedBuf
	state := filepath.Join(t.TempDir(), "state", "keep.json")
	o, err := parse("proxy", append(args, "-c", cfg, "--state", state), &errb)
	if err != nil {
		t.Fatal(err)
	}
	code := cmdProxy(o, inR, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCLIProxy(t *testing.T) {
	cfg := writeConfig(t, proxyDoc)
	t.Setenv("PROXY_PW", "right-pw")
	code, out, errs := runProxy(t, cfg, "payload\x00\r\n", "jump", "-p", "target=db01:22")
	if code != exitOK || out != "SSH-2.0-db01:22\r\npayload\x00\r\n" {
		t.Fatalf("exit %d out %q\nstderr: %s", code, out, errs)
	}
	if errs != "" {
		t.Fatalf("quiet by default: stderr should be empty, got %q", errs)
	}
	// -v shows progress on stderr, never on stdout.
	code, out, errs = runProxy(t, cfg, "", "jump", "-p", "target=db01:22", "-v")
	if code != exitOK || out != "SSH-2.0-db01:22\r\n" || !strings.Contains(errs, "pre-step-output") || !strings.Contains(errs, "answered secret pw") {
		t.Fatalf("-v: exit %d out %q\nstderr: %s", code, out, errs)
	}
	if strings.Contains(errs, "right-pw") {
		t.Fatal("the password leaked into the log")
	}
	// A failed login prints the held-back log and the error; nothing reaches stdout.
	t.Setenv("PROXY_PW", "wrong-pw")
	code, out, errs = runProxy(t, cfg, "", "jump", "-p", "target=db01:22")
	if code == exitOK || out != "" || !strings.Contains(errs, "pre-step-output") || !strings.Contains(errs, "❌ autoflow proxy jump") || !strings.Contains(errs, "denied") {
		t.Fatalf("failure: exit %d out %q\nstderr: %s", code, out, errs)
	}
	if strings.Contains(errs, "wrong-pw") {
		t.Fatal("the password leaked into the error output")
	}
}

func TestCLIProxyUsageErrors(t *testing.T) {
	cfg := writeConfig(t, proxyDoc+"  plain: {steps: [{run: [true]}]}\n")
	t.Setenv("PROXY_PW", "x")
	if code, _, errs := runProxy(t, cfg, "", "plain"); code != exitUsage || !strings.Contains(errs, "has no proxy step") {
		t.Fatalf("flow without a proxy step: %d %s", code, errs)
	}
	if code, _, errs := runProxy(t, cfg, "", "nope"); code != exitUsage || !strings.Contains(errs, "does not exist") {
		t.Fatalf("unknown flow: %d %s", code, errs)
	}
	if code, _, errs := run("run", "jump", "-c", cfg, "-p", "target=x:22"); code != exitUsage || !strings.Contains(errs, "ProxyCommand autoflow proxy") {
		t.Fatalf("autoflow run on a proxy flow: %d %s", code, errs)
	}
	if code, _, errs := run("run", "jump", "-c", cfg, "--targets", "a,b"); code != exitUsage || !strings.Contains(errs, "proxy step") {
		t.Fatalf("batch on a proxy flow: %d %s", code, errs)
	}
}
