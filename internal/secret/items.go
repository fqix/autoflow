package secret

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// items is one kind of entry in the platform secret store (see Keyring): every item of one
// service, one per account. The non-secret part of an entry is kept next to its value
// (macOS: the item comment, Linux: the "meta" attribute), so entries can be listed without
// reading a secret. OTPStore and PassStore are built on it.
type items struct {
	Run       Runner
	GOOS      string
	Keychain  string
	File      string // a store file instead of the platform store (see filestore.go)
	RunStderr func(ctx context.Context, name string, args ...string) ([]byte, error)
	service   string
}

// item is the non-secret part of a stored entry.
type item struct {
	Name string
	Meta string
}

func (s items) ring() Keyring {
	return Keyring{Run: s.Run, GOOS: s.GOOS, Keychain: s.Keychain, File: s.File}
}

func (s items) runStderr() func(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.RunStderr != nil {
		return s.RunStderr
	}
	return ExecStderr
}

// get returns the stored value of account. Callers must Wipe it.
func (s items) get(ctx context.Context, account string) ([]byte, error) {
	return s.ring().Get(ctx, s.service, account)
}

// write stores value as the item of account, with meta next to it. The value is passed on
// stdin (security -i / secret-tool store), never in argv.
func (s items) write(ctx context.Context, account, label, meta string, value []byte, exists bool, scrub func(string) string) error {
	if s.File != "" {
		return s.fileWrite(ctx, account, label, meta, value)
	}
	r := s.ring()
	if r.goos() == "linux" {
		// secret-tool store replaces an item only when every attribute matches, so a changed
		// "meta" adds a second item. Store first and then remove the stale items, so a failed
		// store never loses the entry that was there.
		var stale []string
		if exists {
			its, err := s.linuxItems(ctx, account)
			if err != nil {
				return err
			}
			for _, it := range its {
				if old := it["meta"]; old != "" && old != meta {
					stale = append(stale, old)
				}
			}
		}
		_, err := s.Run(ctx, value, "secret-tool", "store", "--label", label,
			"service", s.service, "account", account, "meta", meta)
		if err != nil {
			return fmt.Errorf("secret-tool store: %s", scrub(err.Error()))
		}
		for _, old := range stale {
			if _, err := s.Run(ctx, nil, "secret-tool", "clear", "service", s.service, "account", account, "meta", old); err != nil {
				return fmt.Errorf("saved %q, but removing its previous entry failed: %w", account, err)
			}
		}
		return nil
	}
	var cmd bytes.Buffer
	words := []string{"add-generic-password", "-U", "-s", quoteSec(s.service), "-a", quoteSec(account),
		"-l", quoteSec(label), "-j", quoteSec(meta), "-w", quoteSec(string(value))}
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
	return nil
}

// exists checks for the account. On macOS this does not read the value; secret-tool has no
// attribute-only lookup, so on Linux the value is read and wiped immediately.
func (s items) exists(ctx context.Context, account string) (bool, error) {
	if s.File != "" {
		_, ok, err := s.fileMeta(account)
		return ok, err
	}
	r := s.ring()
	if r.goos() == "linux" {
		v, err := s.get(ctx, account)
		Wipe(v)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	args := append([]string{"find-generic-password", "-s", s.service, "-a", account}, r.kc()...)
	if _, err := s.Run(ctx, nil, "security", args...); err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("keychain lookup: %w", err)
	}
	return true, nil
}

// meta returns the non-secret part of one entry without reading its value, and whether the
// entry exists.
func (s items) meta(ctx context.Context, account string) (string, bool, error) {
	if s.File != "" {
		return s.fileMeta(account)
	}
	r := s.ring()
	if err := r.check(); err != nil {
		return "", false, err
	}
	if r.goos() == "linux" {
		its, err := s.linuxItems(ctx, account)
		if err != nil || len(its) == 0 {
			return "", false, err
		}
		return its[len(its)-1]["meta"], true, nil
	}
	// Without -w / -g, find-generic-password prints the attributes only.
	args := append([]string{"find-generic-password", "-s", s.service, "-a", account}, r.kc()...)
	out, err := s.Run(ctx, nil, "security", args...)
	if err != nil {
		if isNotFound(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("keychain lookup: %w", err)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, `"icmt"<blob>=`) {
			return blobValue(line), true, nil
		}
	}
	return "", true, nil
}

// remove deletes the item of account.
func (s items) remove(ctx context.Context, account string) error {
	if s.File != "" {
		return s.fileRemove(ctx, account)
	}
	r := s.ring()
	if r.goos() == "linux" {
		if _, err := s.Run(ctx, nil, "secret-tool", "clear", "service", s.service, "account", account); err != nil {
			return fmt.Errorf("secret-tool clear: %w", err)
		}
		return nil
	}
	args := append([]string{"delete-generic-password", "-s", s.service, "-a", account}, r.kc()...)
	if _, err := s.Run(ctx, nil, "security", args...); err != nil {
		return fmt.Errorf("keychain delete: %w", err)
	}
	return nil
}

// list returns the non-secret part of every entry whose account passes valid, sorted by name.
func (s items) list(ctx context.Context, valid func(string) bool) ([]item, error) {
	if s.File != "" {
		return s.fileList(valid)
	}
	r := s.ring()
	if err := r.check(); err != nil {
		return nil, err
	}
	var res []item
	if r.goos() == "linux" {
		// secret-tool search prints labels and secrets on stdout and the attribute lines
		// on stderr. Only stderr is read; stdout goes to /dev/null, so no secret is loaded.
		out, err := s.runStderr()(ctx, "secret-tool", "search", "--all", "service", s.service)
		if err != nil {
			if exitCode(err) == 1 {
				return nil, nil // nothing found (older versions exit 1)
			}
			return nil, fmt.Errorf("secret-tool search: %w", err)
		}
		for _, it := range parseSecretToolAttrs(out) {
			if it["service"] == s.service && valid(it["account"]) {
				res = append(res, item{Name: it["account"], Meta: it["meta"]})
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
			if svce == s.service && valid(acct) {
				res = append(res, item{Name: acct, Meta: icmt})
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

// linuxItems returns the attributes of every item stored for the account.
func (s items) linuxItems(ctx context.Context, account string) ([]map[string]string, error) {
	out, err := s.runStderr()(ctx, "secret-tool", "search", "--all", "service", s.service, "account", account)
	if err != nil {
		if exitCode(err) == 1 {
			return nil, nil
		}
		return nil, fmt.Errorf("secret-tool search: %w", err)
	}
	return parseSecretToolAttrs(out), nil
}
