package guard

import (
	"context"
	"strings"
	"testing"
)

func TestCheckSSHConfig(t *testing.T) {
	direct := "user alice\nhostname jms.example.com\nport 2222\ncontrolmaster auto\n"
	if addr, err := checkSSHConfig("jms", []byte(direct)); err != nil || addr != "jms.example.com:2222" {
		t.Fatalf("直连应通过: %q %v", addr, err)
	}
	if _, err := checkSSHConfig("jms", []byte(direct+"proxycommand none\nproxyjump none\n")); err != nil {
		t.Fatalf("显式 none 应通过: %v", err)
	}
	for _, extra := range []string{"proxyjump bastion\n", "proxycommand nc %h %p\n", "ProxyJump bastion\n"} {
		if _, err := checkSSHConfig("jms", []byte(direct+extra)); err == nil {
			t.Errorf("%q 应被拒绝", strings.TrimSpace(extra))
		}
	}
	if _, err := checkSSHConfig("jms", []byte("port 22\n")); err == nil {
		t.Error("缺少 hostname 应报错")
	}
}

func TestSSHDirectRejectsOptionInjection(t *testing.T) {
	called := false
	run := func(context.Context, []byte, string, ...string) ([]byte, error) {
		called = true
		return []byte("hostname x\nport 22\n"), nil
	}
	for _, bad := range []string{"", "-oProxyCommand=evil", "a b", "x\ny"} {
		if _, err := SSHDirect(context.Background(), run, bad); err == nil {
			t.Errorf("目标 %q 应被拒绝", bad)
		}
	}
	if called {
		t.Error("非法目标不应执行 ssh -G")
	}
	if _, err := SSHDirect(context.Background(), run, "jms"); err != nil || !called {
		t.Fatalf("合法目标: %v", err)
	}
}
