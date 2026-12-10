package secret

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"strings"
	"time"
)

// TOTP 按 RFC 6238 计算验证码。seed 是 base32 编码的种子（允许小写、空格和缺省填充）。
// period 默认 30 秒，digits 默认 6 位，algorithm 默认 sha1。
func TOTP(seed []byte, now time.Time, period, digits int, algorithm string) ([]byte, error) {
	if period <= 0 {
		period = 30
	}
	if digits <= 0 {
		digits = 6
	}
	if digits > 10 {
		return nil, fmt.Errorf("digits 不能超过 10")
	}
	var h func() hash.Hash
	switch strings.ToLower(algorithm) {
	case "", "sha1":
		h = sha1.New
	case "sha256":
		h = sha256.New
	case "sha512":
		h = sha512.New
	default:
		return nil, fmt.Errorf("不支持的算法 %q", algorithm)
	}
	key, err := decodeSeed(seed)
	if err != nil {
		return nil, err
	}
	defer Wipe(key)
	return hotp(key, uint64(now.Unix())/uint64(period), digits, h), nil
}

// decodeSeed 规整并解码 base32 种子。
func decodeSeed(seed []byte) ([]byte, error) {
	clean := make([]byte, 0, len(seed)+8)
	for _, c := range seed {
		switch {
		case c == ' ' || c == '-' || c == '\t' || c == '\n' || c == '\r':
			continue
		case c >= 'a' && c <= 'z':
			clean = append(clean, c-'a'+'A')
		default:
			clean = append(clean, c)
		}
	}
	defer Wipe(clean)
	for len(clean)%8 != 0 {
		clean = append(clean, '=')
	}
	key := make([]byte, base32.StdEncoding.DecodedLen(len(clean)))
	n, err := base32.StdEncoding.Decode(key, clean)
	if err != nil {
		Wipe(key)
		return nil, fmt.Errorf("种子不是有效的 base32")
	}
	if n == 0 {
		return nil, fmt.Errorf("种子为空")
	}
	return key[:n], nil
}

// hotp 按 RFC 4226 计算，返回定长十进制数字。
func hotp(key []byte, counter uint64, digits int, h func() hash.Hash) []byte {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(h, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint64(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	code := fmt.Sprintf("%0*d", digits, uint64(bin)%mod)
	Wipe(sum)
	return []byte(code)
}
