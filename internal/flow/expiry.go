package flow

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

// expiryLayouts are tried in order when check.expires has no expires_layout.
var expiryLayouts = []string{
	time.RFC3339,
	"2006-01-02 15:04:05 -0700 MST", // tsh status: 2026-12-11 00:25:06 +0800 CST
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05 MST",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05",
	time.UnixDate, // date: Mon Jan  2 15:04:05 MST 2006
	time.ANSIC,
}

// parseExpiry extracts the expiry from check output. ok=false means no expiry parsing is configured;
// an error means it is configured but nothing could be parsed. Times without a zone are local.
func parseExpiry(c *config.Check, out []byte, now time.Time) (time.Time, bool, error) {
	if !c.HasExpiry() {
		return time.Time{}, false, nil
	}
	if c.Expires != "" {
		text, err := capture(c.Expires, out)
		if err != nil {
			return time.Time{}, true, fmt.Errorf("check.expires: %w", err)
		}
		if t, err := parseTime(text, c.ExpiresLayout); err == nil {
			return t, true, nil
		} else if c.ExpiresIn == "" {
			return time.Time{}, true, fmt.Errorf("check.expires: %w", err)
		}
	}
	text, err := capture(c.ExpiresIn, out)
	if err != nil {
		return time.Time{}, true, fmt.Errorf("check.expires_in: %w", err)
	}
	d, err := time.ParseDuration(strings.TrimSpace(text))
	if err != nil {
		return time.Time{}, true, fmt.Errorf("check.expires_in: %q is not a valid duration: %w", text, err)
	}
	return now.Add(d), true, nil
}

func capture(pattern string, out []byte) (string, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", fmt.Errorf("%w: invalid regexp: %w", ErrUsage, err)
	}
	m := re.FindSubmatch(out)
	if len(m) < 2 {
		return "", fmt.Errorf("no match for %q in the output", pattern)
	}
	return strings.TrimSpace(string(m[1])), nil
}

func parseTime(text, layout string) (time.Time, error) {
	if layout != "" {
		return time.ParseInLocation(layout, text, time.Local)
	}
	if n, err := strconv.ParseInt(text, 10, 64); err == nil && n > 1e9 {
		return time.Unix(n, 0), nil
	}
	for _, l := range expiryLayouts {
		if t, err := time.ParseInLocation(l, text, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse time %q (set expires_layout to give the format)", text)
}
