package keep

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// UnitName is the systemd user unit for autoflow keep on Linux.
const UnitName = "autoflow-keep.service"

// DefaultUnitPath returns $XDG_CONFIG_HOME/systemd/user/autoflow-keep.service
// (or ~/.config/systemd/user/autoflow-keep.service).
func DefaultUnitPath(home string) string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "systemd", "user", UnitName)
}

// systemdQuote quotes one word for ExecStart / Environment: double quotes with \ and "
// escaped, % doubled (specifiers) and $ doubled (environment variable expansion).
func systemdQuote(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s)
	return `"` + s + `"`
}

// Unit renders a systemd user unit for keep: restarted after abnormal exits (60s apart),
// output goes to the journal (journalctl --user -u autoflow-keep).
func Unit(s LaunchdSpec) (string, error) {
	for name, v := range map[string]string{"Executable": s.Executable, "Config": s.Config, "State": s.State} {
		if !filepath.IsAbs(v) {
			return "", fmt.Errorf("systemd: %s must be an absolute path: %q", name, v)
		}
	}
	args := []string{s.Executable, "keep", "-c", s.Config, "--state", s.State}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = systemdQuote(a)
	}
	return fmt.Sprintf(`[Unit]
Description=autoflow keep: renew login sessions in the background
After=network-online.target

[Service]
Type=simple
ExecStart=%s
Environment=%s
Restart=on-failure
RestartSec=60

[Install]
WantedBy=default.target
`, strings.Join(q, " "), systemdQuote("PATH="+s.PathEnv)), nil
}
