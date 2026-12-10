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

// TOTP computes a code per RFC 6238. seed is base32 (lower case, spaces and missing padding are fine).
// period defaults to 30s, digits to 6 and algorithm to sha1.
func TOTP(seed []byte, now time.Time, period, digits int, algorithm string) ([]byte, error) {
	if period <= 0 {
		period = 30
	}
	if digits <= 0 {
		digits = 6
	}
	if digits > 10 {
		return nil, fmt.Errorf("digits must not exceed 10")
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
		return nil, fmt.Errorf("unsupported algorithm %q", algorithm)
	}
	key, err := decodeSeed(seed)
	if err != nil {
		return nil, err
	}
	defer Wipe(key)
	return hotp(key, uint64(now.Unix())/uint64(period), digits, h), nil
}

// decodeSeed normalizes and decodes a base32 seed.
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
		return nil, fmt.Errorf("the seed is not valid base32")
	}
	if n == 0 {
		return nil, fmt.Errorf("the seed is empty")
	}
	return key[:n], nil
}

// hotp computes RFC 4226 HOTP and returns a fixed-width decimal code.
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
