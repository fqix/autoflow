// Package guard implements safety checks that run before a flow.
package guard

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"strings"
)

// Runner runs an external command and returns its stdout.
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// SSHDirect requires a direct ssh connection: targets using ProxyJump / ProxyCommand are refused,
// so auto-answers never hand credentials to an unexpected intermediate host. It returns host:port for logging.
func SSHDirect(ctx context.Context, run Runner, target string) (string, error) {
	if target == "" {
		return "", fmt.Errorf("ssh_direct: 目标为空")
	}
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\n") {
		return "", fmt.Errorf("ssh_direct: 目标 %q 不合法", target)
	}
	out, err := run(ctx, nil, "ssh", "-G", target)
	if err != nil {
		return "", fmt.Errorf("ssh_direct: 解析 %s 的 ssh 配置: %w", target, err)
	}
	return checkSSHConfig(target, out)
}

func checkSSHConfig(target string, out []byte) (string, error) {
	var host, port string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "hostname":
			host = v
		case "port":
			port = v
		case "proxyjump", "proxycommand":
			if v != "" && !strings.EqualFold(v, "none") {
				return "", fmt.Errorf("ssh_direct: %s 配置了 %s（%s），拒绝自动应答", target, k, v)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("ssh_direct: 读取 ssh -G 输出: %w", err)
	}
	if host == "" {
		return "", fmt.Errorf("ssh_direct: ssh -G %s 没有给出 hostname", target)
	}
	return host + ":" + port, nil
}
