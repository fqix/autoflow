//go:build darwin || linux

package term

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"
)

// Raw-mode helpers implemented with termios ioctls from the standard library,
// so handoff does not need golang.org/x/term.

func getTermios(fd uintptr) (*syscall.Termios, error) {
	var t syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlGetTermios, uintptr(unsafe.Pointer(&t))); e != 0 {
		return nil, e
	}
	return &t, nil
}

func setTermios(fd uintptr, t *syscall.Termios) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlSetTermios, uintptr(unsafe.Pointer(t))); e != 0 {
		return e
	}
	return nil
}

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool { return isTerminal(f) }

// isTerminal reports whether f is a terminal.
func isTerminal(f *os.File) bool {
	_, err := getTermios(f.Fd())
	return err == nil
}

// makeRaw puts the terminal into raw mode (like cfmakeraw) and returns a function
// that restores the previous state.
func makeRaw(f *os.File) (restore func(), err error) {
	fd := f.Fd()
	old, err := getTermios(fd)
	if err != nil {
		return nil, err
	}
	raw := *old
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Oflag &^= syscall.OPOST
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	if err := setTermios(fd, &raw); err != nil {
		return nil, err
	}
	return func() { _ = setTermios(fd, old) }, nil
}

// ErrPromptTimeout means nothing was entered before a prompt gave up.
var ErrPromptTimeout = errors.New("no input")

// ReadSecretLine reads one line from f. When f is a terminal the prompt is written to
// out and the terminal's echo is turned off while reading: out shows a * for every
// character typed instead, so the secret is not shown on screen but the typing is.
func ReadSecretLine(f *os.File, out io.Writer, prompt string) ([]byte, error) {
	return ReadSecretLineTimeout(f, out, prompt, 0)
}

// ReadSecretLineTimeout is ReadSecretLine that gives up with ErrPromptTimeout when no full
// line arrived within wait (0 waits forever). The terminal gets its echo back either way.
// After a timeout the read itself may still be blocked on f, so the caller should not go on
// reading from f.
func ReadSecretLineTimeout(f *os.File, out io.Writer, prompt string, wait time.Duration) ([]byte, error) {
	terminal := isTerminal(f)
	if terminal {
		fd := f.Fd()
		old, err := getTermios(fd)
		if err != nil {
			return nil, err
		}
		// Not canonical: the line is edited here, so that every key shows a *. ISIG stays
		// on, so that Ctrl-C still interrupts.
		noEcho := *old
		noEcho.Lflag &^= syscall.ECHO | syscall.ICANON
		noEcho.Cc[syscall.VMIN] = 1
		noEcho.Cc[syscall.VTIME] = 0
		if err := setTermios(fd, &noEcho); err != nil {
			return nil, err
		}
		defer func() { _ = setTermios(fd, old) }()
		// A signal would kill us before the defer runs and leave the terminal without echo:
		// restore it first, then exit like an interrupted command.
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		done := make(chan struct{})
		defer func() { signal.Stop(sigs); close(done) }()
		go func() {
			select {
			case <-sigs:
				_ = setTermios(fd, old)
				_, _ = io.WriteString(out, "\n")
				os.Exit(130)
			case <-done:
			}
		}()
		_, _ = io.WriteString(out, prompt)
	}
	read := func() ([]byte, error) {
		if terminal {
			return readStars(f, out)
		}
		var line []byte
		buf := make([]byte, 1)
		for len(line) < 64<<10 {
			n, err := f.Read(buf)
			if n > 0 {
				if buf[0] == '\n' {
					break
				}
				line = append(line, buf[0])
			}
			if err != nil {
				if err == io.EOF && len(line) > 0 {
					break
				}
				return line, err
			}
		}
		return bytes.TrimRight(line, "\r"), nil
	}
	if wait <= 0 {
		return read()
	}
	type result struct {
		line []byte
		err  error
	}
	got := make(chan result, 1)
	go func() {
		line, err := read()
		got <- result{line, err}
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case r := <-got:
		return r.line, r.err
	case <-timer.C:
		if terminal {
			_, _ = io.WriteString(out, "\n")
		}
		return nil, ErrPromptTimeout
	}
}

// readStars reads a line from a terminal that neither echoes nor edits: it writes a * to out
// for every character, erases the last one on Backspace and the whole line on Ctrl-U, and
// returns io.EOF on Ctrl-D in an empty line. Other control characters are dropped.
func readStars(f *os.File, out io.Writer) ([]byte, error) {
	// Room for any usual secret, so that growing it leaves no copy behind.
	line := make([]byte, 0, 1024)
	erase := func() {
		// A character is its lead byte and the UTF-8 continuation bytes after it.
		for len(line) > 0 {
			b := line[len(line)-1]
			line[len(line)-1] = 0
			line = line[:len(line)-1]
			if b&0xC0 != 0x80 {
				_, _ = io.WriteString(out, "\b \b")
				return
			}
		}
	}
	buf := make([]byte, 1)
	for len(line) < 64<<10 {
		n, err := f.Read(buf)
		if n > 0 {
			switch b := buf[0]; {
			case b == '\n' || b == '\r':
				_, _ = io.WriteString(out, "\n")
				return line, nil
			case b == 0x7f || b == 0x08: // Backspace, Ctrl-H
				erase()
			case b == 0x15: // Ctrl-U
				for len(line) > 0 {
					erase()
				}
			case b == 0x04: // Ctrl-D
				if len(line) == 0 {
					_, _ = io.WriteString(out, "\n")
					return nil, io.EOF
				}
			case b < 0x20:
			default:
				line = append(line, b)
				if b&0xC0 != 0x80 {
					_, _ = io.WriteString(out, "*")
				}
			}
		}
		if err != nil {
			_, _ = io.WriteString(out, "\n")
			if err == io.EOF && len(line) > 0 {
				return line, nil
			}
			return line, err
		}
	}
	_, _ = io.WriteString(out, "\n")
	return line, nil
}
