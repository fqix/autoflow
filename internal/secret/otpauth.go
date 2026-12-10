package secret

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// OTPKey is a TOTP account: the base32 seed plus the parameters needed to compute codes.
type OTPKey struct {
	Secret    []byte // base32 seed; wipe with Wipe after use
	Issuer    string
	Account   string
	Algorithm string // SHA1 / SHA256 / SHA512
	Digits    int
	Period    int
}

// Meta returns the non-secret parameters.
func (k OTPKey) Meta() OTPMeta {
	return OTPMeta{Issuer: k.Issuer, Account: k.Account, Algorithm: k.Algorithm, Digits: k.Digits, Period: k.Period}
}

// OTPMeta is the non-secret part of an OTP account, safe to show and to store as a keychain comment.
type OTPMeta struct {
	Name      string `json:"name"`
	Issuer    string `json:"issuer,omitempty"`
	Account   string `json:"account,omitempty"`
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
}

func (m OTPMeta) encode() string {
	v := url.Values{}
	v.Set("issuer", m.Issuer)
	v.Set("account", m.Account)
	v.Set("algorithm", m.Algorithm)
	v.Set("digits", strconv.Itoa(m.Digits))
	v.Set("period", strconv.Itoa(m.Period))
	return v.Encode()
}

func decodeMeta(name, s string) OTPMeta {
	m := OTPMeta{Name: name}
	v, err := url.ParseQuery(s)
	if err != nil {
		return m
	}
	m.Issuer, m.Account, m.Algorithm = v.Get("issuer"), v.Get("account"), v.Get("algorithm")
	m.Digits, _ = strconv.Atoi(v.Get("digits"))
	m.Period, _ = strconv.Atoi(v.Get("period"))
	return m
}

// ParseOTPInput accepts an otpauth://totp/ URI or a bare base32 seed. For a bare seed the
// defaults (SHA1, 6 digits, 30s) apply and def fills issuer / account.
func ParseOTPInput(in []byte, def OTPKey) (OTPKey, error) {
	s := strings.TrimSpace(string(in))
	if s == "" {
		return OTPKey{}, errors.New("输入为空")
	}
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		return ParseOTPURI(s)
	}
	k := def
	k.Secret = []byte(normalizeSeed(s))
	return k.normalize()
}

// ParseOTPURI parses otpauth://totp/LABEL?secret=...&issuer=...&algorithm=...&digits=...&period=...
// Error messages never include the secret.
func ParseOTPURI(s string) (OTPKey, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return OTPKey{}, errors.New("不是有效的 otpauth:// 链接")
	}
	if !strings.EqualFold(u.Scheme, "otpauth") {
		return OTPKey{}, errors.New("不是 otpauth:// 链接")
	}
	if !strings.EqualFold(u.Host, "totp") {
		return OTPKey{}, fmt.Errorf("只支持 totp，不支持 %q", u.Host)
	}
	q := u.Query()
	k := OTPKey{Secret: []byte(normalizeSeed(q.Get("secret"))), Algorithm: q.Get("algorithm")}
	label := strings.TrimPrefix(u.Path, "/")
	if issuer, account, ok := strings.Cut(label, ":"); ok {
		k.Issuer, k.Account = strings.TrimSpace(issuer), strings.TrimSpace(account)
	} else {
		k.Account = strings.TrimSpace(label)
	}
	if iss := q.Get("issuer"); iss != "" {
		k.Issuer = iss // the issuer parameter wins over the label prefix
	}
	if d := q.Get("digits"); d != "" {
		if k.Digits, err = strconv.Atoi(d); err != nil {
			return OTPKey{}, fmt.Errorf("digits %q 无效", d)
		}
	}
	if p := q.Get("period"); p != "" {
		if k.Period, err = strconv.Atoi(p); err != nil {
			return OTPKey{}, fmt.Errorf("period %q 无效", p)
		}
	}
	return k.normalize()
}

// normalize fills defaults and validates; the seed must decode as base32.
func (k OTPKey) normalize() (OTPKey, error) {
	if len(k.Secret) == 0 {
		return OTPKey{}, errors.New("缺少 secret")
	}
	switch strings.ToUpper(k.Algorithm) {
	case "", "SHA1":
		k.Algorithm = "SHA1"
	case "SHA256", "SHA512":
		k.Algorithm = strings.ToUpper(k.Algorithm)
	default:
		return OTPKey{}, fmt.Errorf("不支持的算法 %q", k.Algorithm)
	}
	if k.Digits == 0 {
		k.Digits = 6
	}
	if k.Digits < 6 || k.Digits > 10 {
		return OTPKey{}, fmt.Errorf("digits 必须在 6–10 之间，实际 %d", k.Digits)
	}
	if k.Period == 0 {
		k.Period = 30
	}
	if k.Period < 1 {
		return OTPKey{}, fmt.Errorf("period 必须为正数，实际 %d", k.Period)
	}
	key, err := decodeSeed(k.Secret)
	if err != nil {
		return OTPKey{}, err
	}
	Wipe(key)
	return k, nil
}

// URI renders the key as an otpauth://totp/ URI (contains the secret).
func (k OTPKey) URI() string {
	label := k.Account
	if k.Issuer != "" {
		label = k.Issuer + ":" + k.Account
	}
	q := url.Values{}
	q.Set("secret", string(k.Secret))
	if k.Issuer != "" {
		q.Set("issuer", k.Issuer)
	}
	q.Set("algorithm", k.Algorithm)
	q.Set("digits", strconv.Itoa(k.Digits))
	q.Set("period", strconv.Itoa(k.Period))
	return (&url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + label, RawQuery: q.Encode()}).String()
}

// normalizeSeed upper-cases the seed and removes spaces, dashes and padding.
func normalizeSeed(s string) string {
	s = strings.ToUpper(s)
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '\t', '\n', '\r', '=':
			return -1
		}
		return r
	}, s)
}
