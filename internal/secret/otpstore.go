package secret

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// OTPService is the keychain service name for OTP accounts managed by autoflow.
// Each account is a generic password with service=OTPService, account=<name> and the
// otpauth:// URI as its value; non-secret parameters are kept in the item's comment.
const OTPService = "autoflow-otp"

// ErrOTPNotFound means no OTP account has the given name.
var ErrOTPNotFound = errors.New("OTP 账号不存在")

var otpNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// ValidOTPName reports whether name can be used for an OTP account.
func ValidOTPName(name string) bool { return otpNameRe.MatchString(name) }

// OTPStore keeps OTP accounts in the macOS keychain through the security(1) tool.
// Keychain is a keychain file path; empty means the user's default keychain.
type OTPStore struct {
	Run      Runner
	Keychain string
}

func (s OTPStore) kc() []string {
	if s.Keychain == "" {
		return nil
	}
	return []string{s.Keychain}
}

// Add stores the key under name. An existing account is replaced only with overwrite.
// The URI goes to security(1) on stdin (security -i), never in argv, so ps cannot see it.
func (s OTPStore) Add(ctx context.Context, name string, k OTPKey, overwrite bool) error {
	if !ValidOTPName(name) {
		return fmt.Errorf("名字 %q 无效：以字母开头，只含字母、数字和 . _ -", name)
	}
	if !overwrite {
		if _, err := s.find(ctx, name); err == nil {
			return fmt.Errorf("OTP 账号 %q 已存在（覆盖请加 --force）", name)
		} else if !errors.Is(err, ErrOTPNotFound) {
			return err
		}
	}
	m := k.Meta()
	m.Name = name
	uri := []byte(k.URI())
	defer Wipe(uri)
	var cmd bytes.Buffer
	cmd.WriteString("add-generic-password -U -s " + quoteSec(OTPService) + " -a " + quoteSec(name) +
		" -l " + quoteSec("autoflow OTP: "+name) + " -j " + quoteSec(m.encode()) + " -w ")
	cmd.WriteString(quoteSec(string(uri)))
	for _, kc := range s.kc() {
		cmd.WriteString(" " + quoteSec(kc))
	}
	cmd.WriteString("\n")
	defer Wipe(cmd.Bytes())
	// Never echo the secret back, even if security(1) repeats the command in an error.
	scrub := func(msg string) string {
		msg = strings.ReplaceAll(msg, string(uri), "******")
		return strings.ReplaceAll(msg, string(k.Secret), "******")
	}
	out, err := s.Run(ctx, cmd.Bytes(), "security", "-i")
	if err != nil {
		return fmt.Errorf("写入钥匙串: %s", scrub(err.Error()))
	}
	// security -i exits 0 even when a command fails; errors are reported in its output.
	if msg := strings.TrimSpace(string(out)); strings.Contains(msg, "returned -") || strings.Contains(msg, "security:") {
		return fmt.Errorf("写入钥匙串失败: %s", scrub(firstLineStr(msg)))
	}
	if _, err := s.find(ctx, name); err != nil {
		return fmt.Errorf("写入后未在钥匙串中找到 %q: %w", name, err)
	}
	return nil
}

// Get returns the key stored under name. Callers must Wipe the returned Secret.
func (s OTPStore) Get(ctx context.Context, name string) (OTPKey, error) {
	args := append([]string{"find-generic-password", "-s", OTPService, "-a", name, "-w"}, s.kc()...)
	out, err := s.Run(ctx, nil, "security", args...)
	if err != nil {
		if isNotFound(err) {
			return OTPKey{}, fmt.Errorf("%w: %s", ErrOTPNotFound, name)
		}
		return OTPKey{}, fmt.Errorf("读取钥匙串: %w", err)
	}
	defer Wipe(out)
	k, err := ParseOTPURI(string(trimEOL(out)))
	if err != nil {
		return OTPKey{}, fmt.Errorf("OTP 账号 %q 的内容无效: %w", name, err)
	}
	return k, nil
}

// find checks that the account exists without reading its value.
func (s OTPStore) find(ctx context.Context, name string) ([]byte, error) {
	args := append([]string{"find-generic-password", "-s", OTPService, "-a", name}, s.kc()...)
	out, err := s.Run(ctx, nil, "security", args...)
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("%w: %s", ErrOTPNotFound, name)
		}
		return nil, fmt.Errorf("查询钥匙串: %w", err)
	}
	return out, nil
}

// Delete removes the account.
func (s OTPStore) Delete(ctx context.Context, name string) error {
	args := append([]string{"delete-generic-password", "-s", OTPService, "-a", name}, s.kc()...)
	if _, err := s.Run(ctx, nil, "security", args...); err != nil {
		if isNotFound(err) {
			return fmt.Errorf("%w: %s", ErrOTPNotFound, name)
		}
		return fmt.Errorf("删除钥匙串条目: %w", err)
	}
	return nil
}

// List returns the non-secret metadata of every account, sorted by name. It reads item
// attributes with dump-keychain, which never prints secret values.
func (s OTPStore) List(ctx context.Context) ([]OTPMeta, error) {
	out, err := s.Run(ctx, nil, "security", append([]string{"dump-keychain"}, s.kc()...)...)
	if err != nil {
		return nil, fmt.Errorf("列出钥匙串: %w", err)
	}
	var res []OTPMeta
	var svce, acct, icmt string
	flush := func() {
		if svce == OTPService && acct != "" {
			res = append(res, decodeMeta(acct, icmt))
		}
		svce, acct, icmt = "", "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "keychain:"):
			flush()
		case strings.HasPrefix(line, `"svce"<blob>=`):
			svce = blobValue(line)
		case strings.HasPrefix(line, `"acct"<blob>=`):
			acct = blobValue(line)
		case strings.HasPrefix(line, `"icmt"<blob>=`):
			icmt = blobValue(line)
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("解析 dump-keychain 输出: %w", err)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res, nil
}

// Code computes the current code for name and the seconds left in its period.
func (s OTPStore) Code(ctx context.Context, name string, now time.Time) (string, int, error) {
	k, err := s.Get(ctx, name)
	if err != nil {
		return "", 0, err
	}
	defer Wipe(k.Secret)
	code, err := TOTP(k.Secret, now, k.Period, k.Digits, k.Algorithm)
	if err != nil {
		return "", 0, err
	}
	left := k.Period - int(now.Unix()%int64(k.Period))
	return string(code), left, nil
}

// blobValue extracts the value of `"acct"<blob>="name"` lines; <NULL> and hex forms give "".
func blobValue(line string) string {
	_, v, _ := strings.Cut(line, "=")
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return ""
}

// quoteSec quotes a word for the security -i command line: double quotes, with \ and " escaped.
func quoteSec(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func isNotFound(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "could not be found") || strings.Contains(msg, "exit status 44")
}

func firstLineStr(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
