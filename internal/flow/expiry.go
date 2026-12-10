package flow

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

// expiryLayouts 是 check.expires 未指定 expires_layout 时依次尝试的时间格式。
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

// parseExpiry 从 check 输出中解析到期时间。ok=false 表示 check 没有配置到期解析；
// 配置了但没解析出来时返回错误。没有时区的时间按本地时区处理。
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
		return time.Time{}, true, fmt.Errorf("check.expires_in: %q 不是有效时长: %w", text, err)
	}
	return now.Add(d), true, nil
}

func capture(pattern string, out []byte) (string, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", fmt.Errorf("%w: 正则无效: %w", ErrUsage, err)
	}
	m := re.FindSubmatch(out)
	if len(m) < 2 {
		return "", fmt.Errorf("输出中没有匹配 %q", pattern)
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
	return time.Time{}, fmt.Errorf("无法解析时间 %q（可用 expires_layout 指定格式）", text)
}
