package secret

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// OTPMigration is the content of one Google Authenticator export code
// (otpauth-migration://offline?data=...). The app splits a large export over several codes;
// BatchIndex (from 0) and BatchSize tell which one this is.
type OTPMigration struct {
	Keys       []OTPKey // the usable TOTP accounts; wipe each Secret after use
	Skipped    []string // one line per account that cannot be used; never contains a seed
	BatchIndex int
	BatchSize  int
}

// Wipe zeroes the seeds of every key.
func (m OTPMigration) Wipe() {
	for _, k := range m.Keys {
		Wipe(k.Secret)
	}
}

// IsOTPMigration reports whether in is an otpauth-migration:// link.
func IsOTPMigration(in []byte) bool {
	// Compared as bytes: in may be a seed, and a string copy of it could not be wiped.
	const prefix = "otpauth-migration://"
	in = bytes.TrimSpace(in)
	return len(in) >= len(prefix) && bytes.EqualFold(in[:len(prefix)], []byte(prefix))
}

// Protobuf wire types.
const (
	pbVarint  = 0
	pbFixed64 = 1
	pbBytes   = 2
	pbFixed32 = 5
)

var errMigrationData = errors.New("the export code is damaged or not a Google Authenticator export")

// pbWalk calls fn for every field of a protobuf message: a varint field arrives in v, a
// length-delimited one in body (a sub-slice of b). Fixed-width fields are skipped.
func pbWalk(b []byte, fn func(num, wire int, v uint64, body []byte)) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return errMigrationData
		}
		b = b[n:]
		num, wire := int(tag>>3), int(tag&7)
		switch wire {
		case pbVarint:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return errMigrationData
			}
			b = b[n:]
			fn(num, wire, v, nil)
		case pbBytes:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return errMigrationData
			}
			end := n + int(l)
			fn(num, wire, 0, b[n:end])
			b = b[end:]
		case pbFixed64, pbFixed32:
			width := 8
			if wire == pbFixed32 {
				width = 4
			}
			if len(b) < width {
				return errMigrationData
			}
			b = b[width:]
		default:
			return errMigrationData
		}
	}
	return nil
}

// migrationEntry is MigrationPayload.OtpParameters: secret=1 (raw bytes), name=2, issuer=3,
// algorithm=4, digits=5, type=6. The counter and unique id that follow are not needed.
type migrationEntry struct {
	secret       []byte
	name, issuer string
	algorithm    uint64 // 0 unspecified, 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
	digits       uint64 // 0 unspecified, 1 six, 2 eight
	kind         uint64 // 0 unspecified, 1 HOTP, 2 TOTP
}

func (e migrationEntry) key() (OTPKey, error) {
	switch e.kind {
	case 0, 2:
	case 1:
		return OTPKey{}, errors.New(`only totp is supported, not "hotp"`)
	default:
		return OTPKey{}, fmt.Errorf("unsupported OTP type %d", e.kind)
	}
	k := OTPKey{Period: 30}
	k.Issuer, k.Account = splitLabel(e.name)
	if e.issuer != "" {
		k.Issuer = e.issuer // the issuer field wins over the name prefix
	}
	switch e.algorithm {
	case 0, 1:
		k.Algorithm = "SHA1"
	case 2:
		k.Algorithm = "SHA256"
	case 3:
		k.Algorithm = "SHA512"
	case 4:
		return OTPKey{}, errors.New(`unsupported algorithm "MD5"`)
	default:
		return OTPKey{}, fmt.Errorf("unsupported algorithm %d", e.algorithm)
	}
	switch e.digits {
	case 0, 1:
		k.Digits = 6
	case 2:
		k.Digits = 8
	default:
		return OTPKey{}, fmt.Errorf("unsupported digit count %d", e.digits)
	}
	if len(e.secret) == 0 {
		return OTPKey{}, errors.New("missing secret")
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	seed := make([]byte, enc.EncodedLen(len(e.secret)))
	enc.Encode(seed, e.secret)
	k.Secret = seed
	k, err := k.normalize()
	if err != nil {
		Wipe(seed)
	}
	return k, err
}

// ParseOTPMigration parses an otpauth-migration://offline?data=... link. Accounts that
// cannot be used (HOTP, MD5) are reported in Skipped instead of failing the whole code.
// Error messages never include a secret.
func ParseOTPMigration(in []byte) (OTPMigration, error) {
	u, err := url.Parse(strings.TrimSpace(string(in)))
	if err != nil || !strings.EqualFold(u.Scheme, "otpauth-migration") {
		return OTPMigration{}, errors.New("not an otpauth-migration:// link")
	}
	// The data is standard base64. Some QR readers leave its '+' unescaped, which the query
	// parser turns into a space; URL-safe base64 and missing padding are accepted too.
	data := strings.NewReplacer(" ", "+", "-", "+", "_", "/").Replace(u.Query().Get("data"))
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(data, "="))
	if err != nil || len(raw) == 0 {
		return OTPMigration{}, errMigrationData
	}
	defer Wipe(raw) // entry secrets below are sub-slices of raw
	var m OTPMigration
	var entries []migrationEntry
	var inner error
	err = pbWalk(raw, func(num, wire int, v uint64, body []byte) {
		switch {
		case num == 1 && wire == pbBytes:
			var e migrationEntry
			if err := pbWalk(body, func(num, wire int, v uint64, body []byte) {
				switch {
				case num == 1 && wire == pbBytes:
					e.secret = body
				case num == 2 && wire == pbBytes:
					e.name = string(body)
				case num == 3 && wire == pbBytes:
					e.issuer = cleanLabel(string(body))
				case num == 4 && wire == pbVarint:
					e.algorithm = v
				case num == 5 && wire == pbVarint:
					e.digits = v
				case num == 6 && wire == pbVarint:
					e.kind = v
				}
			}); err != nil {
				inner = err
			}
			entries = append(entries, e)
		case num == 3 && wire == pbVarint:
			m.BatchSize = int(v)
		case num == 4 && wire == pbVarint:
			m.BatchIndex = int(v)
		}
	})
	if err != nil || inner != nil {
		return OTPMigration{}, errMigrationData
	}
	if len(entries) == 0 {
		return OTPMigration{}, errors.New("the export code carries no accounts")
	}
	for i, e := range entries {
		k, err := e.key()
		if err != nil {
			issuer, account := splitLabel(e.name)
			if e.issuer != "" {
				issuer = e.issuer
			}
			m.Skipped = append(m.Skipped, fmt.Sprintf("account %d (%s / %s): %v", i+1, dash(issuer), dash(account), err))
			continue
		}
		m.Keys = append(m.Keys, k)
	}
	return m, nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
