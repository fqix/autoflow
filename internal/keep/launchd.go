package keep

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Label is the launchd job label.
const Label = "io.github.fqix.autoflow.keep"

// LaunchdSpec holds what the plist needs; all paths must be absolute.
type LaunchdSpec struct {
	Executable string // autoflow executable
	Config     string // config file or directory
	State      string // state file
	LogFile    string // stdout / stderr
	PathEnv    string // launchd's default PATH is minimal; include the directories of tsh, ssh, cotp, ...
	Home       string
}

// DefaultPlistPath returns ~/Library/LaunchAgents/<Label>.plist.
func DefaultPlistPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
}

// DefaultLogPath returns ~/Library/Logs/autoflow/keep.log.
func DefaultLogPath(home string) string {
	return filepath.Join(home, "Library", "Logs", "autoflow", "keep.log")
}

// Plist renders a per-user LaunchAgent: started at login and restarted after abnormal exits (at least 60s apart).
func Plist(s LaunchdSpec) (string, error) {
	for name, v := range map[string]string{"Executable": s.Executable, "Config": s.Config, "State": s.State, "LogFile": s.LogFile, "Home": s.Home} {
		if !filepath.IsAbs(v) {
			return "", fmt.Errorf("launchd: %s must be an absolute path: %q", name, v)
		}
	}
	esc := func(v string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(v))
		return b.String()
	}
	args := []string{s.Executable, "keep", "-c", s.Config, "--state", s.State}
	var argXML strings.Builder
	for _, a := range args {
		fmt.Fprintf(&argXML, "\t\t<string>%s</string>\n", esc(a))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>%s</string>
		<key>HOME</key>
		<string>%s</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>60</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, Label, argXML.String(), esc(s.PathEnv), esc(s.Home), esc(s.LogFile), esc(s.LogFile)), nil
}

// InstallFile writes a service definition (an existing, different file needs force).
// It only writes the file and never calls launchctl / systemctl: loading is left to the user.
func InstallFile(path, content string, force bool) (changed bool, err error) {
	if old, err := os.ReadFile(path); err == nil {
		if string(old) == content {
			return false, nil
		}
		if !force {
			return false, fmt.Errorf("%s already exists with different content; use --force to replace it", path)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// InstallPlist is InstallFile, kept for the launchd wording.
func InstallPlist(path, content string, force bool) (bool, error) {
	return InstallFile(path, content, force)
}
