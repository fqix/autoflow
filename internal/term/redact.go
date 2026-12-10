package term

import (
	"bytes"
	"io"
)

// Mask replaces secrets in output.
const Mask = "******"

// redactor replaces secrets that were sent with Mask.
//
// A secret may be split across writes, so a tail that could be the start of a secret is held
// back until the next Write or flush; anything else is written immediately.
type redactor struct {
	w       io.Writer
	secrets [][]byte
	pending []byte
}

func (r *redactor) add(s []byte) {
	if len(s) == 0 {
		return
	}
	r.secrets = append(r.secrets, s)
}

// partialTail returns the length of the longest suffix of pending that is a proper
// prefix of some secret.
func (r *redactor) partialTail() int {
	best := 0
	for _, s := range r.secrets {
		for k := min(len(s)-1, len(r.pending)); k > best; k-- {
			if bytes.Equal(r.pending[len(r.pending)-k:], s[:k]) {
				best = k
				break
			}
		}
	}
	return best
}

// redact returns a masked copy.
func (r *redactor) redact(p []byte) []byte {
	out := append([]byte(nil), p...)
	for _, s := range r.secrets {
		out = bytes.ReplaceAll(out, s, []byte(Mask))
	}
	return out
}

func (r *redactor) Write(p []byte) {
	r.pending = append(r.pending, p...)
	// Hold back only a tail that could be the beginning of a secret, so ordinary
	// output (e.g. a shell prompt after handoff) is shown immediately.
	hold := r.partialTail()
	cut := len(r.pending) - hold
	if cut <= 0 {
		return
	}
	// Never cut inside a complete secret: move the cut back to where that secret starts.
	for _, s := range r.secrets {
		start := 0
		for {
			i := bytes.Index(r.pending[start:], s)
			if i < 0 {
				break
			}
			i += start
			if i < cut && i+len(s) > cut {
				cut = i
			}
			start = i + 1
		}
	}
	_, _ = r.w.Write(r.redact(r.pending[:cut]))
	r.pending = append(r.pending[:0], r.pending[cut:]...)
}

func (r *redactor) flush() {
	if len(r.pending) > 0 {
		_, _ = r.w.Write(r.redact(r.pending))
		wipe(r.pending)
		r.pending = r.pending[:0]
	}
}

// wipe zeroes stored secrets; called when the session ends.
func (r *redactor) wipe() {
	for _, s := range r.secrets {
		wipe(s)
	}
	r.secrets = nil
}
