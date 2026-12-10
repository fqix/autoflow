package term

import (
	"bytes"
	"io"
)

// Mask 是秘密在输出中的替换文本。
const Mask = "******"

// redactor 把已发送的秘密从输出中替换为 Mask。
//
// 秘密可能被拆在两次 Write 之间，因此末尾保留至多「最长秘密长度 - 1」个字节暂不输出，
// 等下一次 Write 或 flush 时再判断。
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

func (r *redactor) maxLen() int {
	m := 0
	for _, s := range r.secrets {
		if len(s) > m {
			m = len(s)
		}
	}
	return m
}

// redact 返回替换后的副本。
func (r *redactor) redact(p []byte) []byte {
	out := append([]byte(nil), p...)
	for _, s := range r.secrets {
		out = bytes.ReplaceAll(out, s, []byte(Mask))
	}
	return out
}

func (r *redactor) Write(p []byte) {
	r.pending = append(r.pending, p...)
	hold := r.maxLen() - 1
	if hold < 0 {
		hold = 0
	}
	cut := len(r.pending) - hold
	if cut <= 0 {
		return
	}
	// 切点不能落在一个完整秘密的中间：落在中间就把切点前移到该秘密的起点。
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

// wipe 清零保存的秘密，会话结束时调用。
func (r *redactor) wipe() {
	for _, s := range r.secrets {
		wipe(s)
	}
	r.secrets = nil
}
