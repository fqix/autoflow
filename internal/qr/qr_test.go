package qr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/fqix/autoflow/internal/secret"
)

func uri(label, seed string) string {
	return "otpauth://totp/" + label + "?" + "secret=" + seed + "&issuer=Demo"
}

const seed = "JBSWY3DPEHPK3PXP"

// writeQR renders text as a QR code image with qrencode.
func writeQR(t *testing.T, text, name string) string {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
	case "linux":
		if _, err := exec.LookPath("zbarimg"); err != nil {
			t.Skip("zbarimg not installed")
		}
	default:
		t.Skip("QR decoding needs macOS or Linux")
	}
	if _, err := exec.LookPath("qrencode"); err != nil {
		t.Skip("qrencode not installed")
	}
	p := filepath.Join(t.TempDir(), name)
	if out, err := exec.Command("qrencode", "-o", p, text).CombinedOutput(); err != nil {
		t.Fatalf("qrencode: %v %s", err, out)
	}
	return p
}

// TestDecodesRealImages uses the real decoder of this OS: CoreImage on macOS, zbarimg on Linux.
func TestDecodesRealImages(t *testing.T) {
	want := uri("Demo:alice", seed)
	png := writeQR(t, want, "demo.png")
	d := NewDecoder(secret.ExecRunner)
	ctx := context.Background()
	got, err := d.OTPAuth(ctx, png)
	if err != nil || string(got) != want {
		t.Fatalf("png: %q %v", got, err)
	}
	if runtime.GOOS == "darwin" {
		// A small, lossy JPEG like a cropped screenshot still decodes.
		jpg := filepath.Join(t.TempDir(), "small.jpg")
		if out, err := exec.Command("sips", "-s", "format", "jpeg", "-s", "formatOptions", "40", "-Z", "80", png, "--out", jpg).CombinedOutput(); err != nil {
			t.Fatalf("sips: %v %s", err, out)
		}
		if got, err := d.OTPAuth(ctx, jpg); err != nil || string(got) != want {
			t.Fatalf("jpeg: %q %v", got, err)
		}
	}
	other := writeQR(t, "https://example.com", "url.png")
	if _, err := d.OTPAuth(ctx, other); err == nil || !strings.Contains(err.Error(), "not an otpauth") {
		t.Fatalf("a non-otpauth QR code should fail: %v", err)
	}
	if _, err := d.OTPAuth(ctx, filepath.Join(t.TempDir(), "missing.png")); err == nil {
		t.Fatal("a missing file should fail")
	}
	notImage := filepath.Join(t.TempDir(), "x.png")
	_ = os.WriteFile(notImage, []byte("not an image"), 0o600)
	if _, err := d.OTPAuth(ctx, notImage); err == nil {
		t.Fatal("a corrupt image should fail")
	} else if runtime.GOOS == "darwin" && !strings.Contains(err.Error(), "cannot read the image") {
		t.Fatalf("corrupt image: %v", err)
	}
}

// TestClipboardRealOsascript only reads the clipboard: whatever it holds, osascript has to run
// the script, not reject its arguments.
func TestClipboardRealOsascript(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("CoreImage is macOS only")
	}
	payloads, err := NewDecoder(secret.ExecRunner).Payloads(context.Background(), Clipboard)
	for _, p := range payloads {
		clear(p)
	}
	if err != nil && !errors.Is(err, ErrNoImage) {
		t.Fatalf("clipboard: %v", err)
	}
}

// osascript takes an argument after the script that starts with a dash for one of its own
// options, so none may: the clipboard is asked for with no argument at all.
func TestCoreImageArgs(t *testing.T) {
	var calls [][]string
	run := func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		return []byte(uri("A:a", seed)), nil
	}
	d := Decoder{Run: run, GOOS: "darwin"}
	png := filepath.Join(t.TempDir(), "x.png")
	_ = os.WriteFile(png, []byte("png"), 0o600)
	for _, src := range []string{Clipboard, png} {
		if _, err := d.OTPAuth(context.Background(), src); err != nil {
			t.Fatalf("%s: %v", src, err)
		}
	}
	want := [][]string{
		{"osascript", "-l", "JavaScript", "-e", coreImageScript},
		{"osascript", "-l", "JavaScript", "-e", coreImageScript, png},
	}
	if !slices.EqualFunc(calls, want, slices.Equal) {
		t.Fatalf("osascript calls:\n%q\nwant\n%q", calls, want)
	}
}

// fakeRunner answers osascript / zbarimg with a fixed output, creates the capture file for
// screencapture / grim, and returns PNG bytes for clipboard readers.
func fakeRunner(payload string, captureOK bool, calls *[]string) Runner {
	return func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, name)
		switch name {
		case "osascript", "zbarimg":
			if name == "zbarimg" {
				if info, err := os.Stat(args[len(args)-1]); err != nil || info.Mode().Perm()&0o077 != 0 {
					return nil, errors.New("zbarimg: image missing or not private")
				}
				if payload == "" {
					return nil, exitErr(4)
				}
			}
			return []byte(payload), nil
		case "screencapture", "grim", "gnome-screenshot":
			if captureOK {
				return nil, os.WriteFile(args[len(args)-1], []byte("png"), 0o600)
			}
			return nil, nil // user pressed Esc: no file
		case "slurp":
			return []byte("10,10 100x100\n"), nil
		case "wl-paste", "xclip":
			return []byte("png-bytes"), nil
		}
		return nil, errors.New("unexpected " + name)
	}
}

type exitErr int

func (e exitErr) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitErr) ExitCode() int { return int(e) }

func TestOTPAuthSelection(t *testing.T) {
	var calls []string
	mk := func(osa string) Decoder { return Decoder{Run: fakeRunner(osa, true, &calls), GOOS: "darwin"} }
	ctx := context.Background()
	const migration = "otpauth-migration://offline?data=abc"
	cases := map[string]struct {
		osa, want, wantErr string
	}{
		"one":       {"https://x\n" + uri("A:a", seed) + "\n", uri("A:a", seed), ""},
		"migration": {migration, migration, ""},
		"two":       {uri("A:a", seed) + "\n" + uri("B:b", seed), "", "2 otpauth QR codes"},
		"mixed":     {uri("A:a", seed) + "\n" + migration, "", "otp import --qr"},
		"other":     {"https://x", "", "not an otpauth:// link"},
		"none":      {"", "", "no QR code found"},
		"noimage":   {"ERR:NO_IMAGE", "", "clipboard holds no image"},
	}
	for name, c := range cases {
		got, err := mk(c.osa).OTPAuth(ctx, Clipboard)
		if c.wantErr == "" {
			if err != nil || string(got) != c.want {
				t.Errorf("%s: %q %v", name, got, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", name, c.wantErr, err)
		}
		if err != nil && strings.Contains(err.Error(), seed) {
			t.Errorf("%s: the error must not contain the seed", name)
		}
	}
	// OTPLinks keeps every OTP code, of both kinds, and drops the rest.
	links, err := mk("https://x\n"+uri("A:a", seed)+"\n"+migration+"\n"+uri("B:b", seed)).OTPLinks(ctx, Clipboard)
	if err != nil || len(links) != 3 || string(links[0]) != uri("A:a", seed) || string(links[1]) != migration || string(links[2]) != uri("B:b", seed) {
		t.Errorf("OTPLinks: %q %v", links, err)
	}
}

func tempDirs(t *testing.T) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(os.TempDir(), "autoflow-qr-*"))
	return m
}

func TestScreenCaptureIsRemovedAndCancelHandled(t *testing.T) {
	var calls []string
	d := Decoder{Run: fakeRunner(uri("A:a", seed), true, &calls), GOOS: "darwin"}
	before := tempDirs(t)
	got, err := d.OTPAuth(context.Background(), Screen)
	if err != nil || string(got) != uri("A:a", seed) || strings.Join(calls, ",") != "screencapture,osascript" {
		t.Fatalf("screen: %q %v %v", got, err, calls)
	}
	if after := tempDirs(t); len(after) != len(before) {
		t.Fatalf("the capture temp dir must be removed after decoding: before=%v after=%v", before, after)
	}
	calls = nil
	d = Decoder{Run: fakeRunner("", false, &calls), GOOS: "darwin"}
	if _, err := d.OTPAuth(context.Background(), Screen); err == nil || !strings.Contains(err.Error(), "Screen Recording") {
		t.Fatalf("a cancelled capture should fail with a permission hint: %v", err)
	}
}

// linuxDecoder fakes a Linux desktop session with the given env and installed tools.
func linuxDecoder(run Runner, env map[string]string, tools ...string) Decoder {
	installed := map[string]bool{}
	for _, t := range tools {
		installed[t] = true
	}
	return Decoder{
		Run:    run,
		GOOS:   "linux",
		Getenv: func(k string) string { return env[k] },
		Look: func(name string) (string, error) {
			if installed[name] {
				return "/usr/bin/" + name, nil
			}
			return "", exec.ErrNotFound
		},
	}
}

func TestLinuxClipboardAndScreen(t *testing.T) {
	ctx := context.Background()
	want := uri("A:a", seed)
	wayland := map[string]string{"WAYLAND_DISPLAY": "wayland-0"}
	x11 := map[string]string{"DISPLAY": ":0"}
	cases := []struct {
		name      string
		src       string
		env       map[string]string
		tools     []string
		wantCalls string
	}{
		{"wayland clipboard", Clipboard, wayland, []string{"wl-paste", "zbarimg"}, "wl-paste,zbarimg"},
		{"x11 clipboard", Clipboard, x11, []string{"xclip", "zbarimg"}, "xclip,zbarimg"},
		{"wayland screen", Screen, wayland, []string{"grim", "slurp", "zbarimg"}, "slurp,grim,zbarimg"},
		{"gnome screen", Screen, x11, []string{"gnome-screenshot", "zbarimg"}, "gnome-screenshot,zbarimg"},
	}
	for _, c := range cases {
		var calls []string
		before := tempDirs(t)
		d := linuxDecoder(fakeRunner(want, true, &calls), c.env, c.tools...)
		got, err := d.OTPAuth(ctx, c.src)
		if err != nil || string(got) != want || strings.Join(calls, ",") != c.wantCalls {
			t.Errorf("%s: %q %v calls=%v", c.name, got, err, calls)
		}
		if after := tempDirs(t); len(after) != len(before) {
			t.Errorf("%s: temp image not removed: %v", c.name, after)
		}
	}
}

func TestLinuxMissingToolsAndNoCode(t *testing.T) {
	ctx := context.Background()
	var calls []string
	run := fakeRunner("", true, &calls)
	img := filepath.Join(t.TempDir(), "x.png")
	_ = os.WriteFile(img, []byte("png"), 0o600)

	checks := []struct {
		name, src string
		env       map[string]string
		tools     []string
		wantErr   string
	}{
		{"no zbarimg", img, nil, nil, "apt install zbar-tools"},
		{"no clipboard tool", Clipboard, map[string]string{"DISPLAY": ":0"}, []string{"zbarimg"}, "wl-paste"},
		{"no display", Clipboard, nil, []string{"xclip", "zbarimg"}, "graphical session"},
		{"no capture tool", Screen, map[string]string{"DISPLAY": ":0"}, []string{"zbarimg"}, "grim+slurp"},
		{"no code (exit 4)", img, nil, []string{"zbarimg"}, "no QR code found"},
	}
	for _, c := range checks {
		_, err := linuxDecoder(run, c.env, c.tools...).OTPAuth(ctx, c.src)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", c.name, c.wantErr, err)
		}
	}
	// A cancelled region selection (no file written) is reported as such.
	calls = nil
	d := linuxDecoder(fakeRunner("", false, &calls), map[string]string{"DISPLAY": ":0"}, "gnome-screenshot", "zbarimg")
	if _, err := d.OTPAuth(ctx, Screen); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Errorf("cancelled capture: %v", err)
	}
}

func TestUnsupportedOS(t *testing.T) {
	var calls []string
	d := Decoder{Run: fakeRunner("", true, &calls), GOOS: "windows"}
	for _, src := range []string{Clipboard, Screen, "x.png"} {
		if _, err := d.Payloads(context.Background(), src); err == nil || !strings.Contains(err.Error(), "macOS and Linux") {
			t.Errorf("%s: %v", src, err)
		}
	}
	if len(calls) != 0 {
		t.Errorf("no tool should run on an unsupported OS: %v", calls)
	}
}

func TestFileNamedLikeKeyword(t *testing.T) {
	// ./clipboard is a file path, not the clipboard keyword.
	dir := t.TempDir()
	wd, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile("clipboard", []byte("png"), 0o600)
	var calls []string
	d := Decoder{Run: fakeRunner(uri("A:a", seed), true, &calls), GOOS: "darwin"}
	if _, err := d.OTPAuth(context.Background(), "./clipboard"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "osascript" {
		t.Fatalf("calls: %v", calls)
	}
}

func TestLinuxClipboardErrors(t *testing.T) {
	env := map[string]string{"WAYLAND_DISPLAY": "wayland-0"}
	for _, c := range []struct{ msg, want string }{
		{"wl-paste failed: exit status 1: No suitable type of content copied", "clipboard holds no image"},
		{"wl-paste failed: exit status 1: Failed to connect to a Wayland server", "Failed to connect"},
	} {
		run := func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, errors.New(c.msg) }
		_, err := linuxDecoder(run, env, "wl-paste", "zbarimg").OTPAuth(context.Background(), Clipboard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.msg, err)
		}
	}
}
