package term

import (
	"io"
	"strings"
	"unicode"

	"github.com/clipperhouse/displaywidth"
)

// maxPad caps how far a column is padded: one long cell (an error note, say) should not
// stretch every other row past the terminal width. Longer cells simply stick out.
const maxPad = 40

// WriteTable prints rows as a table with aligned columns. The output is still a Markdown
// table (it can be pasted as one), padded so that it also reads as a table in a terminal.
// Cells are measured in terminal columns: emoji and CJK characters take two.
func WriteTable(w io.Writer, header []string, rows [][]string) {
	widths := make([]int, len(header))
	for i, h := range header {
		widths[i] = displaywidth.String(h)
	}
	for _, row := range rows {
		for i := range min(len(row), len(widths)) {
			widths[i] = max(widths[i], min(displaywidth.String(oneLine(row[i])), maxPad))
		}
	}
	var b strings.Builder
	line := func(cells []string) {
		b.WriteByte('|')
		for i, width := range widths {
			cell := ""
			if i < len(cells) {
				cell = oneLine(cells[i])
			}
			b.WriteByte(' ')
			b.WriteString(cell)
			if pad := width - displaywidth.String(cell); pad > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
			b.WriteString(" |")
		}
		b.WriteByte('\n')
	}
	line(header)
	// The spaces around the dashes matter: a font with ligatures draws |--- as one shape, and
	// some terminals then place the bars of this row off the columns.
	rule := make([]string, len(widths))
	for i, width := range widths {
		rule[i] = strings.Repeat("-", width)
	}
	line(rule)
	for _, row := range rows {
		line(row)
	}
	_, _ = io.WriteString(w, b.String())
}

// oneLine replaces tabs, line breaks and other control characters with a space: a terminal
// would expand or obey them and break the row.
func oneLine(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}
