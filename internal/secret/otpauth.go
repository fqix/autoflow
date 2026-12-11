package secret

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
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
	// Sealed says the stored value is encrypted with the master key. Like the rest of the
	// metadata it is kept in the clear next to the value, for listing only.
	Sealed bool `json:"sealed,omitempty"`
}

func (m OTPMeta) encode() string {
	v := url.Values{}
	v.Set("issuer", m.Issuer)
	v.Set("account", m.Account)
	v.Set("algorithm", m.Algorithm)
	v.Set("digits", strconv.Itoa(m.Digits))
	v.Set("period", strconv.Itoa(m.Period))
	if m.Sealed {
		v.Set("sealed", "1")
	}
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
	m.Sealed = v.Get("sealed") == "1"
	return m
}

// ParseOTPInput accepts an otpauth://totp/ URI or a bare base32 seed. For a bare seed the
// defaults (SHA1, 6 digits, 30s) apply and def fills issuer / account.
func ParseOTPInput(in []byte, def OTPKey) (OTPKey, error) {
	s := strings.TrimSpace(string(in))
	if s == "" {
		return OTPKey{}, errors.New("empty input")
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
		return OTPKey{}, errors.New("not a valid otpauth:// link")
	}
	if !strings.EqualFold(u.Scheme, "otpauth") {
		return OTPKey{}, errors.New("not an otpauth:// link")
	}
	if !strings.EqualFold(u.Host, "totp") {
		return OTPKey{}, fmt.Errorf("only totp is supported, not %q", u.Host)
	}
	q := u.Query()
	k := OTPKey{Secret: []byte(normalizeSeed(q.Get("secret"))), Algorithm: q.Get("algorithm")}
	k.Issuer, k.Account = splitLabel(strings.TrimPrefix(u.Path, "/"))
	if iss := q.Get("issuer"); iss != "" {
		k.Issuer = cleanLabel(iss) // the issuer parameter wins over the label prefix
	}
	if d := q.Get("digits"); d != "" {
		if k.Digits, err = strconv.Atoi(d); err != nil {
			return OTPKey{}, fmt.Errorf("invalid digits %q", d)
		}
	}
	if p := q.Get("period"); p != "" {
		if k.Period, err = strconv.Atoi(p); err != nil {
			return OTPKey{}, fmt.Errorf("invalid period %q", p)
		}
	}
	return k.normalize()
}

// splitLabel splits an account label of the form "Issuer:account"; without a colon the
// whole label is the account.
func splitLabel(label string) (issuer, account string) {
	if issuer, account, ok := strings.Cut(label, ":"); ok {
		return cleanLabel(issuer), cleanLabel(account)
	}
	return "", cleanLabel(label)
}

// cleanLabel trims s and replaces control characters with spaces. Issuer and account come
// from QR codes and links and are printed on the terminal, where an escape sequence or a
// line break could forge output.
func cleanLabel(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s))
}

// normalize fills defaults and validates; the seed must decode as base32.
func (k OTPKey) normalize() (OTPKey, error) {
	if len(k.Secret) == 0 {
		return OTPKey{}, errors.New("missing secret")
	}
	switch strings.ToUpper(k.Algorithm) {
	case "", "SHA1":
		k.Algorithm = "SHA1"
	case "SHA256", "SHA512":
		k.Algorithm = strings.ToUpper(k.Algorithm)
	default:
		return OTPKey{}, fmt.Errorf("unsupported algorithm %q", k.Algorithm)
	}
	if k.Digits == 0 {
		k.Digits = 6
	}
	if k.Digits < 6 || k.Digits > 10 {
		return OTPKey{}, fmt.Errorf("digits must be between 6 and 10, got %d", k.Digits)
	}
	if k.Period == 0 {
		k.Period = 30
	}
	if k.Period < 1 {
		return OTPKey{}, fmt.Errorf("period must be positive, got %d", k.Period)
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
