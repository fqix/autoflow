package term

import (
	"bytes"
	"strings"
	"testing"

	"github.com/clipperhouse/displaywidth"
)

func TestWriteTableAligns(t *testing.T) {
	var b bytes.Buffer
	WriteTable(&b, []string{"Name", "Issuer", "Digits"}, [][]string{
		{"jumpserver", "JumpServer", "6"},
		{"vpn", "", "8"},
	})
	want := "" +
		"| Name       | Issuer     | Digits |\n" +
		"| ---------- | ---------- | ------ |\n" +
		"| jumpserver | JumpServer | 6      |\n" +
		"| vpn        |            | 8      |\n"
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

// Emoji and CJK take two terminal columns, so they get less padding than their rune count suggests.
func TestWriteTableWideCharacters(t *testing.T) {
	var b bytes.Buffer
	WriteTable(&b, []string{"Entry", "Status"}, [][]string{
		{"teleport", "✅ ok"},
		{"jms host=开发机", "🛑 disabled"},
		{"vpn", "🟡 unsatisfied"},
	})
	want := "" +
		"| Entry           | Status         |\n" +
		"| --------------- | -------------- |\n" +
		"| teleport        | ✅ ok          |\n" +
		"| jms host=开发机 | 🛑 disabled    |\n" +
		"| vpn             | 🟡 unsatisfied |\n"
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(b.String()), "\n") {
		if w := displaywidth.String(line); w != displaywidth.String("| Entry           | Status         |") {
			t.Errorf("line is %d columns wide: %q", w, line)
		}
	}
}

// One long note must not pad every other row out to its length.
func TestWriteTableCapsPadding(t *testing.T) {
	long := strings.Repeat("x", 90)
	var b bytes.Buffer
	WriteTable(&b, []string{"Target", "Note"}, [][]string{{"a", long}, {"b", "ok"}})
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 4 || !strings.Contains(lines[2], long) {
		t.Fatalf("table:\n%s", b.String())
	}
	if w := displaywidth.String(lines[3]); w != displaywidth.String("| Target | ")+maxPad+len(" |") {
		t.Fatalf("a short row should be padded to the cap only, got %d columns: %q", w, lines[3])
	}
}

// The widths the tables rely on, so that an update of the library that changes one shows up.
func TestDisplayWidth(t *testing.T) {
	for s, want := range map[string]int{
		"":             0,
		"abc":          3,
		"✅":            2,
		"❌ x":          4,
		"⏳⏩🔁🛑❓🟡💤📝":     16,
		"中文":           4,
		"e\u0301":      1, // combining accent
		"a\u200bb":     2, // zero-width space
		"é":            1,
		"\u26a0":       1, // warning sign, text presentation
		"\u26a0\ufe0f": 2, // the same with the emoji presentation selector
		"\U0001f321":   1, // thermometer: East Asian Width neutral
		"a\tb":         2, // control characters take no column of their own
		"↳ › ‹x›":      7,
		"👍🏽":           2, // one emoji with a skin tone
		"👨\u200d👩":     2, // and one joined from two
	} {
		if got := displaywidth.String(s); got != want {
			t.Errorf("width of %q = %d, want %d", s, got, want)
		}
	}
}

// Control characters in a cell would break the row in a terminal.
func TestWriteTableControlCharacters(t *testing.T) {
	var b bytes.Buffer
	WriteTable(&b, []string{"Target", "Note"}, [][]string{{"a", "exit 1:\tdenied\nmore"}, {"b", "ok"}})
	want := "" +
		"| Target | Note                |\n" +
		"| ------ | ------------------- |\n" +
		"| a      | exit 1: denied more |\n" +
		"| b      | ok                  |\n"
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}
