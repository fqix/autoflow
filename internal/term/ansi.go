package term

import "io"

// ansiStripper removes terminal control sequences (CSI, OSC, ...) from forwarded output,
// such as the ESC]11;? and ESC[6n queries tsh sends at startup, so logs stay readable.
// State is kept across writes, so sequences split between writes are handled.
type ansiStripper struct {
	w     io.Writer
	state int
}

const (
	stNormal = iota
	stEsc    // saw ESC
	stCSI    // ESC [ ... until 0x40–0x7E
	stOSC    // ESC ] ... until BEL or ESC \
	stOSCEsc // saw ESC inside OSC
)

func (a *ansiStripper) Write(p []byte) (int, error) {
	out := make([]byte, 0, len(p))
	for _, c := range p {
		switch a.state {
		case stNormal:
			if c == 0x1b {
				a.state = stEsc
				continue
			}
			// Keep LF, CR and TAB; drop other C0 controls (such as BEL).
			if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
				continue
			}
			out = append(out, c)
		case stEsc:
			switch c {
			case '[':
				a.state = stCSI
			case ']', 'P', '_', '^':
				a.state = stOSC
			default:
				a.state = stNormal // two-byte sequence such as ESC =
			}
		case stCSI:
			if c >= 0x40 && c <= 0x7e {
				a.state = stNormal
			}
		case stOSC:
			switch c {
			case 0x07:
				a.state = stNormal
			case 0x1b:
				a.state = stOSCEsc
			}
		case stOSCEsc:
			if c == '\\' {
				a.state = stNormal
			} else {
				a.state = stOSC
			}
		}
	}
	if len(out) > 0 {
		if _, err := a.w.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}
