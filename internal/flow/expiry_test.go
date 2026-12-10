package flow

import (
	"strings"
	"testing"
	"time"

	"github.com/fqix/autoflow/internal/config"
)

func TestParseExpiry(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tsh := []byte("  Logged in as:       alice\n  Valid until:        2026-12-11 00:25:06 +0800 CST [valid for 11h41m0s]\n")
	cases := []struct {
		name  string
		check config.Check
		out   []byte
		want  time.Time
	}{
		{"tsh 绝对时间", config.Check{Expires: `Valid until:\s+(.+?) \[`}, tsh,
			time.Date(2026, 12, 11, 0, 25, 6, 0, time.FixedZone("CST", 8*3600))},
		{"tsh 剩余时长", config.Check{ExpiresIn: `valid for (\S+?)\]`}, tsh, now.Add(11*time.Hour + 41*time.Minute)},
		{"unix 秒", config.Check{Expires: `exp=(\d+)`}, []byte("exp=1797000000"), time.Unix(1797000000, 0)},
		{"自定义格式", config.Check{Expires: `until (.+)$`, ExpiresLayout: "02/01/2006 15:04"}, []byte("until 11/12/2026 08:30"),
			time.Date(2026, 12, 11, 8, 30, 0, 0, time.Local)},
		{"绝对时间解析失败时回退到剩余时长", config.Check{Expires: `Valid until:\s+(\S+)`, ExpiresIn: `valid for (\S+?)\]`}, tsh,
			now.Add(11*time.Hour + 41*time.Minute)},
	}
	for _, c := range cases {
		got, has, err := parseExpiry(&c.check, c.out, now)
		if err != nil || !has || !got.Equal(c.want) {
			t.Errorf("%s: got %v has=%v err=%v, want %v", c.name, got, has, err, c.want)
		}
	}
	if _, has, err := parseExpiry(&config.Check{}, tsh, now); has || err != nil {
		t.Error("未配置到期解析时 has 应为 false")
	}
	if _, has, err := parseExpiry(&config.Check{Expires: `nope (\S+)`}, tsh, now); !has || err == nil || !strings.Contains(err.Error(), "没有匹配") {
		t.Errorf("匹配不到应报错: has=%v err=%v", has, err)
	}
	if _, _, err := parseExpiry(&config.Check{ExpiresIn: `(\S+)`}, []byte("soon"), now); err == nil {
		t.Error("无效时长应报错")
	}
}
