package term

import "io"

// ansiStripper 去掉转发输出里的终端控制序列（CSI、OSC 等），
// 例如 tsh 启动时发出的终端查询 ESC]11;? 和 ESC[6n，避免在日志里显示成乱码。
// 状态跨 Write 保留，序列被拆在两次 Write 之间也能正确处理。
type ansiStripper struct {
	w     io.Writer
	state int
}

const (
	stNormal = iota
	stEsc    // 读到 ESC
	stCSI    // ESC [ ... 直到 0x40–0x7E
	stOSC    // ESC ] ... 直到 BEL 或 ESC \
	stOSCEsc // OSC 中读到 ESC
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
			// 保留换行、回车、制表符，丢弃其他 C0 控制字符（如 BEL）。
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
				a.state = stNormal // 两字节序列，如 ESC =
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
