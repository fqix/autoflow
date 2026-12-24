package qr

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/fqix/autoflow/internal/secret"
)

func uri(label, seed string) string {
	return "otpauth://totp/" + label + "?" + "secret=" + seed + "&issuer=Demo"
}

const seed = "JBSWY3DPEHPK3PXP"

// qrImage renders texts as QR codes next to each other.
func qrImage(t *testing.T, texts ...string) *image.Gray {
	t.Helper()
	const size = 300
	img := image.NewGray(image.Rect(0, 0, size*len(texts), size))
	for i, text := range texts {
		code, err := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, size, size, nil)
		if err != nil {
			t.Fatal(err)
		}
		draw.Draw(img, image.Rect(size*i, 0, size*(i+1), size), code, image.Point{}, draw.Src)
	}
	return img
}

func pngBytes(t *testing.T, img image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDecodesRealImages uses the real decoders: gozxing, as on Linux, on any OS, and CoreImage
// on macOS.
func TestDecodesRealImages(t *testing.T) {
	t.Run("linux", func(t *testing.T) { testRealImages(t, Decoder{GOOS: "linux"}) })
	t.Run("darwin", func(t *testing.T) {
		if runtime.GOOS != "darwin" {
			t.Skip("CoreImage is macOS only")
		}
		testRealImages(t, NewDecoder(secret.ExecRunner))
	})
}

func testRealImages(t *testing.T, d Decoder) {
	ctx := context.Background()
	want := uri("Demo:alice", seed)
	img := qrImage(t, want)
	// A small, lossy JPEG like a cropped screenshot.
	small := image.NewGray(image.Rect(0, 0, 100, 100))
	for y := range 100 {
		for x := range 100 {
			small.Set(x, y, img.At(x*3+1, y*3+1))
		}
	}
	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, small, &jpeg.Options{Quality: 40}); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"demo.png": pngBytes(t, img), "small.jpg": jpg.Bytes()} {
		if got, err := d.OTPAuth(ctx, writeFile(t, name, data)); err != nil || string(got) != want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	two := writeFile(t, "two.png", pngBytes(t, qrImage(t, want, uri("Demo:bob", seed))))
	if links, err := d.OTPLinks(ctx, two); err != nil || len(links) != 2 {
		t.Errorf("two codes: %q %v", links, err)
	}
	for _, c := range []struct {
		name    string
		data    []byte
		wantErr string
	}{
		{"url.png", pngBytes(t, qrImage(t, "https://example.com")), "not an otpauth"},
		{"blank.png", pngBytes(t, image.NewGray(image.Rect(0, 0, 200, 200))), "no QR code found"},
		{"corrupt.png", []byte("not an image"), "cannot read the image"},
	} {
		if _, err := d.OTPAuth(ctx, writeFile(t, c.name, c.data)); err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", c.name, c.wantErr, err)
		}
	}
	if _, err := d.OTPAuth(ctx, filepath.Join(t.TempDir(), "missing.png")); err == nil {
		t.Error("a missing file should fail")
	}
}

// An app with a dark theme shows a light code on a dark background; and a text outside ASCII
// has to come out as it went in.
func TestDecodeImageDarkAndUnicode(t *testing.T) {
	want := uri("公司:zoé", seed)
	code, err := qrcode.NewQRCodeWriter().Encode(want, gozxing.BarcodeFormat_QR_CODE, 300, 300,
		map[gozxing.EncodeHintType]any{gozxing.EncodeHintType_CHARACTER_SET: "UTF-8"})
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewGray(image.Rect(0, 0, 300, 300))
	draw.Draw(img, img.Bounds(), code, image.Point{}, draw.Src)
	for i := range img.Pix {
		img.Pix[i] = 0xff - img.Pix[i]
	}
	if got, err := decodeImage(pngBytes(t, img)); err != nil || len(got) != 1 || string(got[0]) != want {
		t.Fatalf("%q %v", got, err)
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

// fakeRunner answers osascript with a fixed output. The capture tools create their file with
// img in it, and the clipboard readers return img.
func fakeRunner(payload string, img []byte, captureOK bool, calls *[]string) Runner {
	return func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, name)
		switch name {
		case "osascript":
			return []byte(payload), nil
		case "screencapture", "grim", "gnome-screenshot":
			if captureOK {
				return nil, os.WriteFile(args[len(args)-1], img, 0o600)
			}
			return nil, nil // user pressed Esc: no file
		case "slurp":
			return []byte("10,10 100x100\n"), nil
		case "wl-paste", "xclip":
			return bytes.Clone(img), nil // the caller wipes it
		}
		return nil, errors.New("unexpected " + name)
	}
}

func TestOTPAuthSelection(t *testing.T) {
	var calls []string
	mk := func(osa string) Decoder { return Decoder{Run: fakeRunner(osa, nil, true, &calls), GOOS: "darwin"} }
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
	d := Decoder{Run: fakeRunner(uri("A:a", seed), nil, true, &calls), GOOS: "darwin"}
	before := tempDirs(t)
	got, err := d.OTPAuth(context.Background(), Screen)
	if err != nil || string(got) != uri("A:a", seed) || strings.Join(calls, ",") != "screencapture,osascript" {
		t.Fatalf("screen: %q %v %v", got, err, calls)
	}
	if after := tempDirs(t); len(after) != len(before) {
		t.Fatalf("the capture temp dir must be removed after decoding: before=%v after=%v", before, after)
	}
	calls = nil
	d = Decoder{Run: fakeRunner("", nil, false, &calls), GOOS: "darwin"}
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
	png := pngBytes(t, qrImage(t, want))
	wayland := map[string]string{"WAYLAND_DISPLAY": "wayland-0"}
	x11 := map[string]string{"DISPLAY": ":0"}
	cases := []struct {
		name      string
		src       string
		env       map[string]string
		tools     []string
		wantCalls string
	}{
		{"wayland clipboard", Clipboard, wayland, []string{"wl-paste"}, "wl-paste"},
		{"x11 clipboard", Clipboard, x11, []string{"xclip"}, "xclip"},
		{"wayland screen", Screen, wayland, []string{"grim", "slurp"}, "slurp,grim"},
		{"gnome screen", Screen, x11, []string{"gnome-screenshot"}, "gnome-screenshot"},
	}
	for _, c := range cases {
		var calls []string
		before := tempDirs(t)
		d := linuxDecoder(fakeRunner("", png, true, &calls), c.env, c.tools...)
		got, err := d.OTPAuth(ctx, c.src)
		if err != nil || string(got) != want || strings.Join(calls, ",") != c.wantCalls {
			t.Errorf("%s: %q %v calls=%v", c.name, got, err, calls)
		}
		if after := tempDirs(t); len(after) != len(before) {
			t.Errorf("%s: temp image not removed: %v", c.name, after)
		}
	}
}

func TestLinuxMissingTools(t *testing.T) {
	ctx := context.Background()
	var calls []string
	run := fakeRunner("", nil, true, &calls)

	checks := []struct {
		name, src string
		env       map[string]string
		tools     []string
		wantErr   string
	}{
		{"no clipboard tool", Clipboard, map[string]string{"DISPLAY": ":0"}, nil, "wl-paste"},
		{"no display", Clipboard, nil, []string{"xclip"}, "graphical session"},
		{"no capture tool", Screen, map[string]string{"DISPLAY": ":0"}, nil, "grim+slurp"},
	}
	for _, c := range checks {
		_, err := linuxDecoder(run, c.env, c.tools...).OTPAuth(ctx, c.src)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", c.name, c.wantErr, err)
		}
	}
	// A cancelled region selection (no file written) is reported as such.
	calls = nil
	d := linuxDecoder(fakeRunner("", nil, false, &calls), map[string]string{"DISPLAY": ":0"}, "gnome-screenshot")
	if _, err := d.OTPAuth(ctx, Screen); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Errorf("cancelled capture: %v", err)
	}
}

func TestUnsupportedOS(t *testing.T) {
	var calls []string
	d := Decoder{Run: fakeRunner("", nil, true, &calls), GOOS: "windows"}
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
	d := Decoder{Run: fakeRunner(uri("A:a", seed), nil, true, &calls), GOOS: "darwin"}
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
		_, err := linuxDecoder(run, env, "wl-paste").OTPAuth(context.Background(), Clipboard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.msg, err)
		}
	}
}
