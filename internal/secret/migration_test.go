package secret

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"strings"
	"testing"
)

// pbMsg builds protobuf messages for the tests.
type pbMsg []byte

func (b pbMsg) varint(num int, v uint64) pbMsg {
	return binary.AppendUvarint(binary.AppendUvarint(b, uint64(num)<<3|pbVarint), v)
}

func (b pbMsg) bytes(num int, body []byte) pbMsg {
	b = binary.AppendUvarint(binary.AppendUvarint(b, uint64(num)<<3|pbBytes), uint64(len(body)))
	return append(b, body...)
}

// migrationAccount is one OtpParameters message; zero enum values are left out as the app does.
func migrationAccount(secret []byte, name, issuer string, algorithm, digits, kind uint64) pbMsg {
	e := pbMsg{}.bytes(1, secret).bytes(2, []byte(name))
	if issuer != "" {
		e = e.bytes(3, []byte(issuer))
	}
	for i, v := range []uint64{algorithm, digits, kind} {
		if v != 0 {
			e = e.varint(4+i, v)
		}
	}
	return e
}

func migrationLink(payload []byte) string {
	return "otpauth-migration://offline?data=" + url.QueryEscape(base64.StdEncoding.EncodeToString(payload))
}

// demoSeedRaw is demoSeed as the raw bytes a migration payload carries.
var demoSeedRaw = []byte("Hello!\xde\xad\xbe\xef")

func TestParseOTPMigrationGoogleExample(t *testing.T) {
	// The example from Google's documentation of the format: one TOTP account with every
	// optional field left at its default.
	m, err := ParseOTPMigration([]byte(" otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC\n"))
	if err != nil || len(m.Keys) != 1 || len(m.Skipped) != 0 {
		t.Fatalf("parse: %+v %v", m, err)
	}
	k := m.Keys[0]
	if string(k.Secret) != demoSeed || k.Issuer != "Example" || k.Account != "alice@google.com" ||
		k.Algorithm != "SHA1" || k.Digits != 6 || k.Period != 30 {
		t.Fatalf("parsed %+v", k)
	}
	// The stored form is the otpauth:// URI, so it must survive that round trip.
	back, err := ParseOTPURI(k.URI())
	if err != nil || string(back.Secret) != demoSeed || back.Issuer != "Example" || back.Account != "alice@google.com" {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	m.Wipe()
	if bytes.Contains(k.Secret, []byte("JBSW")) {
		t.Fatal("Wipe must zero the seed")
	}
}

func TestParseOTPMigrationBatch(t *testing.T) {
	other := []byte("1234567890") // GEZDGNBVGY3TQOJQ
	payload := pbMsg{}.
		bytes(1, migrationAccount(demoSeedRaw, "Teleport:alice", "Teleport", 1, 1, 2)).
		bytes(1, migrationAccount(other, "bob", "", 2, 2, 2)).
		bytes(1, migrationAccount(demoSeedRaw, "Old:counter", "Old", 1, 1, 1)).
		bytes(1, migrationAccount(demoSeedRaw, "weak", "Legacy", 4, 1, 2)).
		// Fields this parser does not know must be skipped: counter, unique id, fixed-width ones.
		bytes(1, append(migrationAccount(other, "Prefix:carol", "Wins", 3, 0, 0).varint(7, 9).bytes(8, []byte("id")),
			9<<3|pbFixed32, 1, 2, 3, 4, 10<<3|pbFixed64, 1, 2, 3, 4, 5, 6, 7, 8)).
		varint(2, 1).varint(3, 3).varint(4, 1).varint(5, 12345)
	m, err := ParseOTPMigration([]byte(migrationLink(payload)))
	if err != nil {
		t.Fatal(err)
	}
	if m.BatchSize != 3 || m.BatchIndex != 1 || len(m.Keys) != 3 || len(m.Skipped) != 2 {
		t.Fatalf("batch: %+v", m)
	}
	want := []OTPKey{
		{Secret: []byte(demoSeed), Issuer: "Teleport", Account: "alice", Algorithm: "SHA1", Digits: 6, Period: 30},
		{Secret: []byte("GEZDGNBVGY3TQOJQ"), Account: "bob", Algorithm: "SHA256", Digits: 8, Period: 30},
		{Secret: []byte("GEZDGNBVGY3TQOJQ"), Issuer: "Wins", Account: "carol", Algorithm: "SHA512", Digits: 6, Period: 30},
	}
	for i, k := range m.Keys {
		w := want[i]
		if string(k.Secret) != string(w.Secret) || k.Issuer != w.Issuer || k.Account != w.Account ||
			k.Algorithm != w.Algorithm || k.Digits != w.Digits || k.Period != w.Period {
			t.Errorf("key %d: got %+v, want %+v", i, k, w)
		}
	}
	skipped := strings.Join(m.Skipped, "\n")
	if !strings.Contains(m.Skipped[0], "account 3 (Old / counter): only totp is supported") ||
		!strings.Contains(m.Skipped[1], `account 4 (Legacy / weak): unsupported algorithm "MD5"`) {
		t.Fatalf("skipped:\n%s", skipped)
	}
	if strings.Contains(skipped, demoSeed) || strings.Contains(skipped, string(demoSeedRaw)) {
		t.Fatal("a skipped line must not contain the seed")
	}
}

// Names come from a QR code and are printed: control characters must not get through, in an
// imported account or in the line about a skipped one.
func TestParseOTPMigrationCleansLabels(t *testing.T) {
	payload := pbMsg{}.
		bytes(1, migrationAccount(demoSeedRaw, "a\x1b[2Jb:al\nice", "Ev\ril", 0, 0, 2)).
		bytes(1, migrationAccount(demoSeedRaw, "x\ny", "Old\x1b[0m", 0, 0, 1))
	m, err := ParseOTPMigration([]byte(migrationLink(payload)))
	if err != nil || len(m.Keys) != 1 || len(m.Skipped) != 1 {
		t.Fatalf("parse: %+v %v", m, err)
	}
	if k := m.Keys[0]; k.Issuer != "Ev il" || k.Account != "al ice" {
		t.Fatalf("labels: %q %q", k.Issuer, k.Account)
	}
	if m.Skipped[0] != `account 2 (Old [0m / x y): only totp is supported, not "hotp"` {
		t.Fatalf("skipped: %q", m.Skipped[0])
	}
}

func TestParseOTPMigrationEncodings(t *testing.T) {
	// A payload whose base64 has '+', '/' and padding, so each variant below really differs.
	var payload []byte
	var std string
	for pad := 0; pad < 12; pad++ {
		payload = pbMsg{}.bytes(1, migrationAccount(bytes.Repeat([]byte{0xfb, 0xef, 0xbe, 0xff}, 5), strings.Repeat("x", pad+1), "Enc", 0, 0, 2))
		std = base64.StdEncoding.EncodeToString(payload)
		if strings.Contains(std, "+") && strings.Contains(std, "/") && strings.HasSuffix(std, "=") {
			break
		}
	}
	if !strings.Contains(std, "+") || !strings.Contains(std, "/") || !strings.HasSuffix(std, "=") {
		t.Fatalf("the test payload needs +, / and padding in its base64: %s", std)
	}
	ref, err := ParseOTPMigration([]byte(migrationLink(payload)))
	if err != nil || len(ref.Keys) != 1 {
		t.Fatalf("escaped: %+v %v", ref, err)
	}
	for name, data := range map[string]string{
		"unescaped (a QR reader that leaves + alone)": std,
		"url-safe":   strings.NewReplacer("+", "-", "/", "_").Replace(std),
		"no padding": url.QueryEscape(strings.TrimRight(std, "=")),
	} {
		m, err := ParseOTPMigration([]byte("OTPAUTH-MIGRATION://offline?data=" + data))
		if err != nil || len(m.Keys) != 1 || string(m.Keys[0].Secret) != string(ref.Keys[0].Secret) || m.Keys[0].Issuer != "Enc" {
			t.Errorf("%s: %+v %v", name, m, err)
		}
	}
}

func TestParseOTPMigrationRejects(t *testing.T) {
	good := pbMsg{}.bytes(1, migrationAccount(demoSeedRaw, "A:a", "A", 1, 1, 2))
	for name, in := range map[string]string{
		"scheme":      "otpauth://totp/x?secret=" + demoSeed,
		"no data":     "otpauth-migration://offline",
		"base64":      "otpauth-migration://offline?data=%21%21%21",
		"truncated":   migrationLink(good[:len(good)-3]),
		"wire type":   migrationLink(append(pbMsg{}, 1<<3|7, 0)),
		"bad varint":  migrationLink([]byte{0x80}),
		"no accounts": migrationLink(pbMsg{}.varint(2, 1)),
	} {
		m, err := ParseOTPMigration([]byte(in))
		if err == nil {
			t.Errorf("%s: want an error, got %+v", name, m)
		} else if strings.Contains(err.Error(), demoSeed) || strings.Contains(err.Error(), "Hello") {
			t.Errorf("%s: the error must not contain the seed: %v", name, err)
		}
	}
	if !IsOTPMigration([]byte("  OTPAuth-Migration://offline?data=x")) || IsOTPMigration([]byte("otpauth://totp/x")) || IsOTPMigration(nil) {
		t.Fatal("IsOTPMigration")
	}
}
