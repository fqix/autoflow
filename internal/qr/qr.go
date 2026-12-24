// Package qr reads otpauth:// QR codes from an image file, the clipboard or a screen region.
//
// macOS uses the built-in CoreImage QR detector through osascript (JavaScript for
// Automation). Linux decodes PNG, JPEG and GIF images with gozxing, and needs tools only to get
// the image: wl-paste or xclip for the clipboard, and grim+slurp, gnome-screenshot, spectacle or
// ImageMagick's import for screen regions.
package qr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/gif" // formats decodeImage reads
	_ "image/jpeg"
	_ "image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/makiuchi-d/gozxing"
	multiqr "github.com/makiuchi-d/gozxing/multi/qrcode"
)

// Source values for Decode besides a file path. A file literally named "clipboard" or
// "screen" can be given as ./clipboard or ./screen.
const (
	Clipboard = "clipboard" // image on the clipboard (e.g. a screenshot copied to it)
	Screen    = "screen"    // interactively select a screen region
)

// Runner runs a command and returns its stdout (secret.ExecRunner in production).
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// ErrNoImage means the clipboard holds no image.
var ErrNoImage = errors.New("the clipboard holds no image")

// coreImageScript decodes every QR code in the image file its argument names, or in the clipboard
// image when it has no argument, and prints one payload per line. (osascript takes an argument
// that starts with a dash for one of its own options, so no marker such as --clipboard.)
const coreImageScript = `ObjC.import('Foundation'); ObjC.import('CoreImage'); ObjC.import('AppKit');
function run(argv) {
  var img;
  if (argv.length === 0) {
    var pb = $.NSPasteboard.generalPasteboard;
    var data = pb.dataForType($.NSPasteboardTypePNG);
    if (data.isNil()) data = pb.dataForType($.NSPasteboardTypeTIFF);
    if (data.isNil()) return 'ERR:NO_IMAGE';
    img = $.CIImage.imageWithData(data);
  } else {
    img = $.CIImage.imageWithContentsOfURL($.NSURL.fileURLWithPath(argv[0]));
  }
  if (img.isNil()) return 'ERR:UNREADABLE';
  var det = $.CIDetector.detectorOfTypeContextOptions($.CIDetectorTypeQRCode, $(), $({CIDetectorAccuracy: $.CIDetectorAccuracyHigh}));
  var feats = det.featuresInImage(img);
  var out = [];
  for (var i = 0; i < feats.count; i++) out.push(ObjC.unwrap(feats.objectAtIndex(i).messageString));
  return out.join('\n');
}`

var (
	errNoImageMark    = []byte("ERR:NO_IMAGE")
	errUnreadableMark = []byte("ERR:UNREADABLE")
)

// Decoder reads QR payloads. Fields are replaceable for tests.
type Decoder struct {
	Run    Runner
	GOOS   string
	Look   func(string) (string, error) // exec.LookPath
	Getenv func(string) string          // os.Getenv
}

// NewDecoder uses the real tools for the current OS.
func NewDecoder(run Runner) Decoder {
	return Decoder{Run: run, GOOS: runtime.GOOS, Look: exec.LookPath, Getenv: os.Getenv}
}

func (d Decoder) has(tool string) bool {
	look := d.Look
	if look == nil {
		look = exec.LookPath
	}
	_, err := look(tool)
	return err == nil
}

func (d Decoder) env(key string) string {
	if d.Getenv == nil {
		return os.Getenv(key)
	}
	return d.Getenv(key)
}

// Payloads returns every QR payload found in source (a file path, Clipboard or Screen).
// Callers should wipe the returned slices: they may contain secrets.
func (d Decoder) Payloads(ctx context.Context, source string) ([][]byte, error) {
	switch d.GOOS {
	case "darwin", "linux":
	default:
		return nil, fmt.Errorf("reading QR codes is supported on macOS and Linux, not %s", d.GOOS)
	}
	switch source {
	case Clipboard:
		if d.GOOS == "darwin" {
			return d.coreImage(ctx, "")
		}
		return d.linuxClipboard(ctx)
	case Screen:
		return d.screen(ctx)
	}
	if _, err := os.Stat(source); err != nil {
		return nil, fmt.Errorf("read image %s: %w", source, err)
	}
	if d.GOOS == "darwin" {
		return d.coreImage(ctx, source)
	}
	return decodeFile(source)
}

// coreImage decodes the image file img, or the clipboard image when img is "".
func (d Decoder) coreImage(ctx context.Context, img string) ([][]byte, error) {
	args := []string{"-l", "JavaScript", "-e", coreImageScript}
	if img != "" {
		abs, err := filepath.Abs(img)
		if err != nil {
			return nil, err
		}
		args = append(args, abs)
	}
	out, err := d.Run(ctx, nil, "osascript", args...)
	if err != nil {
		return nil, fmt.Errorf("CoreImage QR detection: %w", err)
	}
	switch trimmed := bytes.TrimSpace(out); {
	case bytes.Equal(trimmed, errNoImageMark):
		return nil, ErrNoImage
	case bytes.Equal(trimmed, errUnreadableMark):
		return nil, errors.New("cannot read the image (unsupported format or corrupt file)")
	}
	return splitLines(out), nil
}

// decodeFile is decodeImage for an image file.
func decodeFile(path string) ([][]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read image: %w", err)
	}
	defer wipe(data)
	return decodeImage(data)
}

// decodeImage returns the text of every QR code in an image, none when it has no readable one.
func decodeImage(data []byte) ([][]byte, error) {
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("cannot read the image (it has to be PNG, JPEG or GIF): %w", err)
	}
	hints := map[gozxing.DecodeHintType]any{
		gozxing.DecodeHintType_TRY_HARDER:    true,
		gozxing.DecodeHintType_CHARACTER_SET: "UTF-8", // for codes that do not name their encoding
	}
	src := gozxing.NewLuminanceSourceFromImage(img)
	// A light code on a dark background (an app's dark theme) is only found when inverted.
	for _, s := range []gozxing.LuminanceSource{src, src.Invert()} {
		bmp, err := gozxing.NewBinaryBitmap(gozxing.NewHybridBinarizer(s))
		if err != nil {
			return nil, err
		}
		codes, _ := multiqr.NewQRCodeMultiReader().DecodeMultiple(bmp, hints) // the error only says that there is none
		if len(codes) > 0 {
			res := make([][]byte, len(codes))
			for i, c := range codes {
				res[i] = []byte(c.GetText())
			}
			return res, nil
		}
	}
	return nil, nil
}

// withTempImage gives fill a path in a private temp dir; the dir is removed by cleanup
// because the image itself encodes the secret.
func withTempImage(fill func(path string) error) (string, func(), error) {
	dir, err := os.MkdirTemp("", "autoflow-qr-")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	img := filepath.Join(dir, "capture.png")
	if err := fill(img); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return img, cleanup, nil
}

func (d Decoder) linuxClipboard(ctx context.Context) ([][]byte, error) {
	var data []byte
	var err error
	switch {
	case d.env("WAYLAND_DISPLAY") != "" && d.has("wl-paste"):
		data, err = d.Run(ctx, nil, "wl-paste", "--no-newline", "--type", "image/png")
	case d.env("DISPLAY") != "" && d.has("xclip"):
		data, err = d.Run(ctx, nil, "xclip", "-selection", "clipboard", "-t", "image/png", "-o")
	default:
		return nil, errors.New("reading the clipboard on Linux needs wl-paste (Wayland: wl-clipboard) or xclip (X11) and a graphical session")
	}
	if err != nil {
		// Both tools fail with a message like these when the clipboard holds no PNG.
		msg := strings.ToLower(err.Error())
		for _, s := range []string{"not available", "no suitable type", "nothing is copied", "no selection"} {
			if strings.Contains(msg, s) {
				return nil, ErrNoImage
			}
		}
		return nil, fmt.Errorf("read the clipboard: %w", err)
	}
	if len(data) == 0 {
		return nil, ErrNoImage
	}
	defer wipe(data)
	return decodeImage(data)
}

func (d Decoder) screen(ctx context.Context) ([][]byte, error) {
	var capture func(ctx context.Context, path string) error
	if d.GOOS == "darwin" {
		capture = func(ctx context.Context, p string) error {
			_, err := d.Run(ctx, nil, "screencapture", "-i", "-x", p)
			return err
		}
	} else {
		var err error
		if capture, err = d.linuxCapture(); err != nil {
			return nil, err
		}
	}
	img, cleanup, err := withTempImage(func(p string) error { return capture(ctx, p) })
	if err != nil {
		return nil, fmt.Errorf("screen capture: %w", err)
	}
	defer cleanup()
	if _, err := os.Stat(img); err != nil {
		if d.GOOS == "darwin" {
			return nil, errors.New("screen capture produced no image: it was cancelled, or this terminal lacks the Screen Recording permission (System Settings → Privacy & Security → Screen Recording)")
		}
		return nil, errors.New("screen capture produced no image (cancelled?)")
	}
	if d.GOOS == "darwin" {
		return d.coreImage(ctx, img)
	}
	return decodeFile(img)
}

// linuxCapture picks a region-capture tool for the current session.
func (d Decoder) linuxCapture() (func(context.Context, string) error, error) {
	switch {
	case d.env("WAYLAND_DISPLAY") != "" && d.has("grim") && d.has("slurp"):
		return func(ctx context.Context, p string) error {
			geom, err := d.Run(ctx, nil, "slurp")
			if err != nil {
				return err
			}
			_, err = d.Run(ctx, nil, "grim", "-g", strings.TrimSpace(string(geom)), p)
			return err
		}, nil
	case d.has("gnome-screenshot"):
		return func(ctx context.Context, p string) error {
			_, err := d.Run(ctx, nil, "gnome-screenshot", "-a", "-f", p)
			return err
		}, nil
	case d.has("spectacle"):
		return func(ctx context.Context, p string) error {
			_, err := d.Run(ctx, nil, "spectacle", "-r", "-b", "-n", "-o", p)
			return err
		}, nil
	case d.env("DISPLAY") != "" && d.has("import"):
		return func(ctx context.Context, p string) error {
			_, err := d.Run(ctx, nil, "import", p)
			return err
		}, nil
	}
	return nil, errors.New("selecting a screen region on Linux needs grim+slurp (Wayland), gnome-screenshot, spectacle or ImageMagick import, and a graphical session")
}

func splitLines(out []byte) [][]byte {
	var res [][]byte
	for line := range bytes.SplitSeq(out, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) > 0 {
			res = append(res, append([]byte(nil), line...))
		}
	}
	wipe(out)
	return res
}

// OTPLinks returns every OTP payload in source: otpauth:// links and Google Authenticator
// export codes (otpauth-migration://, each carrying several accounts). Other QR codes in the
// image are ignored. Callers should wipe the returned slices.
func (d Decoder) OTPLinks(ctx context.Context, source string) ([][]byte, error) {
	payloads, err := d.Payloads(ctx, source)
	if err != nil {
		return nil, err
	}
	var found [][]byte
	for _, p := range payloads {
		lower := bytes.ToLower(p)
		if bytes.HasPrefix(lower, []byte("otpauth://")) || bytes.HasPrefix(lower, []byte("otpauth-migration://")) {
			found = append(found, p)
		} else {
			wipe(p)
		}
	}
	switch {
	case len(found) > 0:
		return found, nil
	case len(payloads) == 0:
		return nil, errors.New("no QR code found in the image")
	default:
		return nil, errors.New("the QR code is not an otpauth:// link")
	}
}

// OTPAuth returns the single OTP payload in source (see OTPLinks for the two kinds). It
// reports a clear error when the image has no QR code or more than one OTP code.
func (d Decoder) OTPAuth(ctx context.Context, source string) ([]byte, error) {
	found, err := d.OTPLinks(ctx, source)
	if err != nil {
		return nil, err
	}
	if len(found) == 1 {
		return found[0], nil
	}
	for _, p := range found {
		wipe(p)
	}
	return nil, fmt.Errorf("the image has %d otpauth QR codes; capture or crop it to just one, or import them all with `autoflow otp import --qr`", len(found))
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
