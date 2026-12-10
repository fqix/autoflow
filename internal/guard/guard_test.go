package guard

import (
	"context"
	"strings"
	"testing"
)

func TestCheckSSHConfig(t *testing.T) {
	direct := "user alice\nhostname jms.example.com\nport 2222\ncontrolmaster auto\n"
	if addr, err := checkSSHConfig("jms", []byte(direct)); err != nil || addr != "jms.example.com:2222" {
		t.Fatalf("a direct connection should pass: %q %v", addr, err)
	}
	if _, err := checkSSHConfig("jms", []byte(direct+"proxycommand none\nproxyjump none\n")); err != nil {
		t.Fatalf("an explicit none should pass: %v", err)
	}
	for _, extra := range []string{"proxyjump bastion\n", "proxycommand nc %h %p\n", "ProxyJump bastion\n"} {
		if _, err := checkSSHConfig("jms", []byte(direct+extra)); err == nil {
			t.Errorf("%q should be refused", strings.TrimSpace(extra))
		}
	}
	if _, err := checkSSHConfig("jms", []byte("port 22\n")); err == nil {
		t.Error("a missing hostname should be an error")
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
			t.Errorf("target %q should be refused", bad)
		}
	}
	if called {
		t.Error("an invalid target should not run ssh -G")
	}
	if _, err := SSHDirect(context.Background(), run, "jms"); err != nil || !called {
		t.Fatalf("valid target: %v", err)
	}
}
