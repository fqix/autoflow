package keep

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Label 是 launchd 任务名。
const Label = "io.github.fqix.autoflow.keep"

// LaunchdSpec 是生成 plist 所需的参数，路径都应是绝对路径。
type LaunchdSpec struct {
	Executable string // autoflow 可执行文件
	Config     string // 配置文件或目录
	State      string // 状态文件
	LogFile    string // stdout / stderr
	PathEnv    string // launchd 默认 PATH 很短，需要带上 tsh、ssh、cotp 等所在目录
	Home       string
}

// DefaultPlistPath 返回 ~/Library/LaunchAgents/<Label>.plist。
func DefaultPlistPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
}

// DefaultLogPath 返回 ~/Library/Logs/autoflow/keep.log。
func DefaultLogPath(home string) string {
	return filepath.Join(home, "Library", "Logs", "autoflow", "keep.log")
}

// Plist 生成用户级 LaunchAgent 配置：登录后启动，异常退出时自动拉起（间隔至少 60 秒）。
func Plist(s LaunchdSpec) (string, error) {
	for name, v := range map[string]string{"Executable": s.Executable, "Config": s.Config, "State": s.State, "LogFile": s.LogFile, "Home": s.Home} {
		if !filepath.IsAbs(v) {
			return "", fmt.Errorf("launchd: %s 必须是绝对路径：%q", name, v)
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

// InstallPlist 写入 plist 文件（已存在且内容不同则要求 force），并创建日志目录。
// 只写文件，不调用 launchctl：加载与卸载由用户确认后执行。
func InstallPlist(path, content string, force bool) (changed bool, err error) {
	if old, err := os.ReadFile(path); err == nil {
		if string(old) == content {
			return false, nil
		}
		if !force {
			return false, fmt.Errorf("%s 已存在且内容不同，确认后加 --force 覆盖", path)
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
