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

// OTPService is the service name for OTP accounts managed by autoflow. Each account is one
// item with service=OTPService and account=<name> whose value is the otpauth:// URI; the
// non-secret parameters are kept next to it (macOS: the item comment, Linux: the "meta"
// attribute) so accounts can be listed without reading secrets.
const OTPService = "autoflow-otp"

// ErrOTPNotFound means no OTP account has the given name.
var ErrOTPNotFound = errors.New("OTP account not found")

var otpNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// ValidOTPName reports whether name can be used for an OTP account.
func ValidOTPName(name string) bool { return otpNameRe.MatchString(name) }

// OTPStore keeps OTP accounts in the platform secret store (see Keyring).
type OTPStore struct {
	Run  Runner
	GOOS string // defaults to runtime.GOOS
	// Keychain optionally names a macOS keychain file; empty means the default keychain.
	Keychain string
	// RunStderr runs a command with stdout discarded and returns its stderr; used for
	// secret-tool search, which prints attributes on stderr and secrets on stdout.
	// Defaults to ExecStderr.
	RunStderr func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (s OTPStore) ring() Keyring { return Keyring{Run: s.Run, GOOS: s.GOOS, Keychain: s.Keychain} }

// Add stores the key under name. An existing account is replaced only with overwrite.
// The URI is passed on stdin (security -i / secret-tool store), never in argv.
func (s OTPStore) Add(ctx context.Context, name string, k OTPKey, overwrite bool) error {
	if !ValidOTPName(name) {
		return fmt.Errorf("invalid name %q: start with a letter; use letters, digits, '.', '_' and '-'", name)
	}
	r := s.ring()
	if err := r.check(); err != nil {
		return err
	}
	exists, err := s.exists(ctx, name)
	if err != nil {
		return err
	}
	if exists && !overwrite {
		return fmt.Errorf("OTP account %q already exists (use --force to replace it)", name)
	}
	m := k.Meta()
	m.Name = name
	uri := []byte(k.URI())
	defer Wipe(uri)
	// Never echo the secret back, even if the tool repeats its input in an error.
	scrub := func(msg string) string {
		msg = strings.ReplaceAll(msg, string(uri), "******")
		return strings.ReplaceAll(msg, string(k.Secret), "******")
	}
	if r.goos() == "linux" {
		// secret-tool store replaces an item only when every attribute matches, so a changed
		// "meta" adds a second item. Store first and then remove the stale items, so a failed
		// store never loses the account that was there.
		meta := m.encode()
		var stale []string
		if exists {
			items, err := s.linuxItems(ctx, name)
			if err != nil {
				return err
			}
			for _, it := range items {
				if old := it["meta"]; old != "" && old != meta {
					stale = append(stale, old)
				}
			}
		}
		_, err := s.Run(ctx, uri, "secret-tool", "store", "--label", "autoflow OTP: "+name,
			"service", OTPService, "account", name, "meta", meta)
		if err != nil {
			return fmt.Errorf("secret-tool store: %s", scrub(err.Error()))
		}
		for _, old := range stale {
			if _, err := s.Run(ctx, nil, "secret-tool", "clear", "service", OTPService, "account", name, "meta", old); err != nil {
				return fmt.Errorf("saved %q, but removing its previous entry failed: %w", name, err)
			}
		}
	} else {
		var cmd bytes.Buffer
		words := []string{"add-generic-password", "-U", "-s", quoteSec(OTPService), "-a", quoteSec(name),
			"-l", quoteSec("autoflow OTP: " + name), "-j", quoteSec(m.encode()), "-w", quoteSec(string(uri))}
		for _, kc := range r.kc() {
			words = append(words, quoteSec(kc))
		}
		for i, w := range words {
			if i > 0 {
				cmd.WriteByte(' ')
			}
			cmd.WriteString(w)
		}
		cmd.WriteByte('\n')
		defer Wipe(cmd.Bytes())
		out, err := s.Run(ctx, cmd.Bytes(), "security", "-i")
		if err != nil {
			return fmt.Errorf("keychain write: %s", scrub(err.Error()))
		}
		// security -i exits 0 even when a command fails; errors are reported in its output.
		if msg := strings.TrimSpace(string(out)); strings.Contains(msg, "returned -") || strings.Contains(msg, "security:") {
			return fmt.Errorf("keychain write failed: %s", scrub(firstLineStr(msg)))
		}
	}
	if ok, err := s.exists(ctx, name); err != nil || !ok {
		return fmt.Errorf("%q not found in the secret store after writing it (%v)", name, err)
	}
	return nil
}

// Get returns the key stored under name. Callers must Wipe the returned Secret.
func (s OTPStore) Get(ctx context.Context, name string) (OTPKey, error) {
	out, err := s.ring().Get(ctx, OTPService, name)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return OTPKey{}, fmt.Errorf("%w: %s", ErrOTPNotFound, name)
		}
		return OTPKey{}, err
	}
	defer Wipe(out)
	k, err := ParseOTPURI(string(out))
	if err != nil {
		return OTPKey{}, fmt.Errorf("OTP account %q holds invalid data: %w", name, err)
	}
	return k, nil
}

// exists checks for the account. On macOS this does not read the value; secret-tool has no
// attribute-only lookup, so on Linux the value is read and wiped immediately.
func (s OTPStore) exists(ctx context.Context, name string) (bool, error) {
	r := s.ring()
	if r.goos() == "linux" {
		v, err := r.Get(ctx, OTPService, name)
		Wipe(v)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	args := append([]string{"find-generic-password", "-s", OTPService, "-a", name}, r.kc()...)
	if _, err := s.Run(ctx, nil, "security", args...); err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("keychain lookup: %w", err)
	}
	return true, nil
}

// Delete removes the account.
func (s OTPStore) Delete(ctx context.Context, name string) error {
	r := s.ring()
	if err := r.check(); err != nil {
		return err
	}
	exists, err := s.exists(ctx, name)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: %s", ErrOTPNotFound, name)
	}
	if r.goos() == "linux" {
		return s.deleteLinux(ctx, name)
	}
	args := append([]string{"delete-generic-password", "-s", OTPService, "-a", name}, r.kc()...)
	if _, err := s.Run(ctx, nil, "security", args...); err != nil {
		return fmt.Errorf("keychain delete: %w", err)
	}
	return nil
}

func (s OTPStore) deleteLinux(ctx context.Context, name string) error {
	if _, err := s.Run(ctx, nil, "secret-tool", "clear", "service", OTPService, "account", name); err != nil {
		return fmt.Errorf("secret-tool clear: %w", err)
	}
	return nil
}

// List returns the non-secret metadata of every account, sorted by name.
func (s OTPStore) List(ctx context.Context) ([]OTPMeta, error) {
	r := s.ring()
	if err := r.check(); err != nil {
		return nil, err
	}
	var res []OTPMeta
	if r.goos() == "linux" {
		// secret-tool search prints labels and secrets on stdout and the attribute lines
		// on stderr. Only stderr is read; stdout goes to /dev/null, so no secret is loaded.
		runStderr := s.RunStderr
		if runStderr == nil {
			runStderr = ExecStderr
		}
		out, err := runStderr(ctx, "secret-tool", "search", "--all", "service", OTPService)
		if err != nil {
			if exitCode(err) == 1 {
				return nil, nil // nothing found (older versions exit 1)
			}
			return nil, fmt.Errorf("secret-tool search: %w", err)
		}
		for _, it := range parseSecretToolAttrs(out) {
			if it["service"] == OTPService && it["account"] != "" {
				res = append(res, decodeMeta(it["account"], it["meta"]))
			}
		}
	} else {
		// dump-keychain prints attributes only, never secret values.
		out, err := s.Run(ctx, nil, "security", append([]string{"dump-keychain"}, r.kc()...)...)
		if err != nil {
			return nil, fmt.Errorf("keychain list: %w", err)
		}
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
			return nil, fmt.Errorf("parse dump-keychain output: %w", err)
		}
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
	return k.CodeAt(now)
}

// CodeAt computes the key's code at now and the seconds it stays valid.
func (k OTPKey) CodeAt(now time.Time) (string, int, error) {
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

func firstLineStr(s string) string {
	if before, _, ok := strings.Cut(s, "\n"); ok {
		return before
	}
	return s
}

// linuxItems returns the attributes of every item stored for the account.
func (s OTPStore) linuxItems(ctx context.Context, name string) ([]map[string]string, error) {
	runStderr := s.RunStderr
	if runStderr == nil {
		runStderr = ExecStderr
	}
	out, err := runStderr(ctx, "secret-tool", "search", "--all", "service", OTPService, "account", name)
	if err != nil {
		if exitCode(err) == 1 {
			return nil, nil
		}
		return nil, fmt.Errorf("secret-tool search: %w", err)
	}
	return parseSecretToolAttrs(out), nil
}

// parseSecretToolAttrs reads the "attribute.KEY = VALUE" lines secret-tool search prints for
// each item (on stderr). The order of attributes within an item is not fixed, so an item ends
// when a key repeats.
func parseSecretToolAttrs(out []byte) []map[string]string {
	var res []map[string]string
	cur := map[string]string{}
	flush := func() {
		if len(cur) > 0 {
			res = append(res, cur)
		}
		cur = map[string]string{}
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok || !strings.HasPrefix(k, "attribute.") {
			continue
		}
		k = strings.TrimPrefix(k, "attribute.")
		if _, dup := cur[k]; dup {
			flush()
		}
		cur[k] = v
	}
	flush()
	return res
}
