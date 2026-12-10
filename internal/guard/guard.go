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
		return "", fmt.Errorf("ssh_direct: empty target")
	}
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\n") {
		return "", fmt.Errorf("ssh_direct: invalid target %q", target)
	}
	out, err := run(ctx, nil, "ssh", "-G", target)
	if err != nil {
		return "", fmt.Errorf("ssh_direct: resolve the ssh config of %s: %w", target, err)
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
				return "", fmt.Errorf("ssh_direct: %s sets %s (%s); refusing to answer automatically", target, k, v)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("ssh_direct: read ssh -G output: %w", err)
	}
	if host == "" {
		return "", fmt.Errorf("ssh_direct: ssh -G %s printed no hostname", target)
	}
	return host + ":" + port, nil
}
