// Package config 定义 autoflow 的 YAML 配置结构，并负责加载与合并。
//
// 配置可以是单个文件，也可以是目录：目录下所有 *.yaml / *.yml 按文件名顺序合并，
// 同名的 var / secret / flow 视为冲突。解析时开启 KnownFields，拼错的字段直接报错。
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config 是合并后的完整配置。
type Config struct {
	Version int               `yaml:"version"`
	Vars    map[string]string `yaml:"vars"`
	Secrets map[string]Secret `yaml:"secrets"`
	Flows   map[string]*Flow  `yaml:"flows"`
	// Inventory 是批量执行的目标分组：组名 → 目标列表（例如 ssh 别名、kube context）。
	Inventory map[string][]string `yaml:"inventory"`
	// Keep 是需要会话保持的条目（autoflow keep 使用）。
	Keep []KeepEntry `yaml:"keep"`

	// origin 记录每个 var / secret / flow 来自哪个文件，用于报错。
	origin map[string]string
}

// Secret 描述一个秘密从哪里取，只能指定一种来源。值本身永远不写进配置。
type Secret struct {
	Keychain *KeychainRef `yaml:"keychain"`
	Cotp     *CotpRef     `yaml:"cotp"`
	TOTP     *TOTPRef     `yaml:"totp"`
	Command  string       `yaml:"command"`
	Env      string       `yaml:"env"`
}

// KeychainRef 指向 macOS 钥匙串里的一条通用密码。
type KeychainRef struct {
	Service string `yaml:"service"`
	Account string `yaml:"account"`
}

// CotpRef 通过 cotp 取当前 OTP。Master 是保存 cotp 主密码的 secret 名，
// 为空时使用钥匙串 service=cotp-master。
type CotpRef struct {
	Issuer string `yaml:"issuer"`
	Label  string `yaml:"label"`
	Master string `yaml:"master"`
}

// TOTPRef 由 autoflow 自己按 RFC 6238 计算 OTP。Seed 是保存 base32 种子的 secret 名。
type TOTPRef struct {
	Seed      string `yaml:"seed"`
	Digits    int    `yaml:"digits"`
	Period    int    `yaml:"period"`
	Algorithm string `yaml:"algorithm"`
}

// Source 返回该 secret 的来源类型，配置了多种或一种都没有时返回空串。
func (s Secret) Source() string {
	var kinds []string
	if s.Keychain != nil {
		kinds = append(kinds, "keychain")
	}
	if s.Cotp != nil {
		kinds = append(kinds, "cotp")
	}
	if s.TOTP != nil {
		kinds = append(kinds, "totp")
	}
	if s.Command != "" {
		kinds = append(kinds, "command")
	}
	if s.Env != "" {
		kinds = append(kinds, "env")
	}
	if len(kinds) != 1 {
		return ""
	}
	return kinds[0]
}

// Flow 是一个可执行的流程。
type Flow struct {
	Name   string           `yaml:"-"`
	Desc   string           `yaml:"desc"`
	Params map[string]Param `yaml:"params"`
	Guards []Guard          `yaml:"guards"`
	Check  *Check           `yaml:"check"`
	Steps  []Step           `yaml:"steps"`
}

// Param 是 flow 的输入参数。Allow 非空时只接受列表里的值。
type Param struct {
	Desc     string   `yaml:"desc"`
	Default  string   `yaml:"default"`
	Required bool     `yaml:"required"`
	Allow    []string `yaml:"allow"`
	// AllowFrom 引用 inventory 分组，组内成员也算允许值，与 Allow 取并集。
	AllowFrom string `yaml:"allow_from"`
}

// Restricted 表示该参数有允许值约束。
func (p Param) Restricted() bool { return len(p.Allow) > 0 || p.AllowFrom != "" }

// Allowed 返回参数的全部允许值（Allow ∪ inventory[AllowFrom]，去重保序）。
func (c *Config) Allowed(p Param) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range append(append([]string{}, p.Allow...), c.Inventory[p.AllowFrom]...) {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// Guard 是执行前的安全检查。
type Guard struct {
	// SSHDirect 要求该 ssh 目标（模板）不经过 ProxyJump / ProxyCommand。
	SSHDirect string `yaml:"ssh_direct"`
}

// Check 判断 flow 的目标状态是否已经满足（例如已登录），满足时跳过整个 flow。
type Check struct {
	Run     Command  `yaml:"run"`
	OK      string   `yaml:"ok"`
	NotOK   string   `yaml:"not_ok"`
	Timeout Duration `yaml:"timeout"`
	// Expires 从 check 输出中解析到期时间：正则的第 1 个捕获组是时间文本，
	// 按 ExpiresLayout（Go 时间格式）解析；未设置时依次尝试常见格式。
	Expires       string `yaml:"expires"`
	ExpiresLayout string `yaml:"expires_layout"`
	// ExpiresIn 解析剩余时长：第 1 个捕获组是 Go 时长文本，如 11h41m0s。
	// 与 Expires 同时配置时优先用 Expires。
	ExpiresIn string `yaml:"expires_in"`
}

// HasExpiry 表示 check 能给出到期时间。
func (c *Check) HasExpiry() bool { return c != nil && (c.Expires != "" || c.ExpiresIn != "") }

// KeepEntry 声明一个需要会话保持的 flow 实例（flow + 参数）。只有列在 keep 里的才会被后台自动续期。
type KeepEntry struct {
	Flow   string            `yaml:"flow"`
	Params map[string]string `yaml:"params"`
	// RenewBefore：check 能解析到期时间时，剩余时间少于它就提前续期，默认 30m。
	RenewBefore Duration `yaml:"renew_before"`
	// Interval：两次检查的最长间隔，默认 5m，最小 30s。
	Interval Duration `yaml:"interval"`
	// MinRenewGap：两次续期之间的最短间隔，防止到期时间解析异常时反复登录，默认 10m。
	MinRenewGap Duration `yaml:"min_renew_gap"`
	// MaxFailures：连续失败多少次后停用该条目（需要人工处理），默认 3。
	MaxFailures int `yaml:"max_failures"`
}

// KeepDefaults 返回填好默认值的副本。
func (k KeepEntry) KeepDefaults() KeepEntry {
	if k.RenewBefore == 0 {
		k.RenewBefore = Duration(30 * time.Minute)
	}
	if k.Interval == 0 {
		k.Interval = Duration(5 * time.Minute)
	}
	if k.MinRenewGap == 0 {
		k.MinRenewGap = Duration(10 * time.Minute)
	}
	if k.MaxFailures <= 0 {
		k.MaxFailures = 3
	}
	return k
}

// ID 是条目的稳定标识：flow 名加排好序的参数。
func (k KeepEntry) ID() string {
	keys := make([]string, 0, len(k.Params))
	for key := range k.Params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	id := k.Flow
	for _, key := range keys {
		id += " " + key + "=" + k.Params[key]
	}
	return id
}

// Step 是 flow 中的一步，run / interact / ensure 三选一。
type Step struct {
	Name        string    `yaml:"name"`
	Run         Command   `yaml:"run"`
	Interact    *Interact `yaml:"interact"`
	Ensure      *Ensure   `yaml:"ensure"`
	Register    string    `yaml:"register"`
	When        string    `yaml:"when"`
	Retry       *Retry    `yaml:"retry"`
	Timeout     Duration  `yaml:"timeout"`
	IgnoreError bool      `yaml:"ignore_error"`
}

// Kind 返回 step 类型，配置了多种或一种都没有时返回空串。
func (s Step) Kind() string {
	var kinds []string
	if !s.Run.IsZero() {
		kinds = append(kinds, "run")
	}
	if s.Interact != nil {
		kinds = append(kinds, "interact")
	}
	if s.Ensure != nil {
		kinds = append(kinds, "ensure")
	}
	if len(kinds) != 1 {
		return ""
	}
	return kinds[0]
}

// Interact 在 pty 中运行命令，按正则匹配提示并自动应答。
type Interact struct {
	Run     Command  `yaml:"run"`
	Answers []Answer `yaml:"answers"`
	Success []string `yaml:"success"`
	Fail    []string `yaml:"fail"`
	// Echo 控制是否把（屏蔽秘密后的）输出转发到 stdout，默认 true。
	Echo *bool `yaml:"echo"`
}

// EchoEnabled 返回是否转发输出。
func (i *Interact) EchoEnabled() bool { return i.Echo == nil || *i.Echo }

// Answer 是一条提示与应答规则。Send（secret 名）与 Text（字面量）二选一。
type Answer struct {
	Expect string `yaml:"expect"`
	Send   string `yaml:"send"`
	Text   string `yaml:"text"`
	// Max 是同一提示最多应答的次数，默认 1；超过即中止，防止反复输错导致锁号。
	Max int `yaml:"max"`
}

// MaxTimes 返回生效的最大应答次数。
func (a Answer) MaxTimes() int {
	if a.Max <= 0 {
		return 1
	}
	return a.Max
}

// Ensure 引用另一个 flow：其 check 已满足就跳过，否则执行它。
type Ensure struct {
	Flow   string            `yaml:"flow"`
	Params map[string]string `yaml:"params"`
}

// UnmarshalYAML 允许简写 `ensure: teleport`。
func (e *Ensure) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		e.Flow = n.Value
		return nil
	}
	type raw Ensure
	return n.Decode((*raw)(e))
}

// Retry 是失败重试策略。Times 是额外重试次数。
type Retry struct {
	Times int      `yaml:"times"`
	Delay Duration `yaml:"delay"`
}

// Command 可以写成字符串（经 /bin/sh -c 执行）或字符串数组（直接 exec，不经过 shell）。
type Command struct {
	Shell string
	Argv  []string
}

// IsZero 表示未配置。
func (c Command) IsZero() bool { return c.Shell == "" && len(c.Argv) == 0 }

// String 用于日志与 dry-run 展示。
func (c Command) String() string {
	if c.Shell != "" {
		return c.Shell
	}
	return strings.Join(c.Argv, " ")
}

// UnmarshalYAML 支持字符串与字符串数组两种写法。
func (c *Command) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		c.Shell = n.Value
		return nil
	case yaml.SequenceNode:
		return n.Decode(&c.Argv)
	default:
		return fmt.Errorf("line %d: 命令必须是字符串或字符串数组", n.Line)
	}
}

// Duration 支持 "30s"、"5m" 这类写法。
type Duration time.Duration

// D 转换为 time.Duration。
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalYAML 解析时长字符串。
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: 无效的时长 %q: %w", n.Line, n.Value, err)
	}
	if v < 0 {
		return fmt.Errorf("line %d: 时长不能为负: %q", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// DefaultPath 返回默认配置路径：$AUTOFLOW_CONFIG，否则 ~/.config/autoflow。
func DefaultPath() string {
	if p := os.Getenv("AUTOFLOW_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "autoflow.yaml"
	}
	return filepath.Join(home, ".config", "autoflow")
}

// Load 读取文件或目录并合并。
func Load(path string) (*Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置 %s: %w", path, err)
	}
	files := []string{path}
	if info.IsDir() {
		files, err = yamlFiles(path)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("配置目录 %s 下没有 *.yaml / *.yml 文件", path)
		}
	}
	merged := &Config{
		Vars:      map[string]string{},
		Secrets:   map[string]Secret{},
		Flows:     map[string]*Flow{},
		Inventory: map[string][]string{},
		origin:    map[string]string{},
	}
	for _, f := range files {
		c, err := parseFile(f)
		if err != nil {
			return nil, err
		}
		if err := merged.merge(c, f); err != nil {
			return nil, err
		}
	}
	for name, f := range merged.Flows {
		f.Name = name
	}
	return merged, nil
}

// Origin 返回某个 flow / secret / var 定义所在的文件。
func (c *Config) Origin(kind, name string) string { return c.origin[kind+"/"+name] }

func yamlFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("读取配置目录 %s: %w", dir, err)
	}
	var out []string
	for _, e := range entries {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		out = append(out, filepath.Join(dir, e.Name()))
	}
	sort.Strings(out)
	return out, nil
}

func parseFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 %s: %w", path, err)
	}
	return Parse(data, path)
}

// Parse 解析单个 YAML 文档，name 只用于报错信息。
func Parse(data []byte, name string) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("解析 %s: %w", name, err)
	}
	if c.Version != 0 && c.Version != 1 {
		return nil, fmt.Errorf("解析 %s: 不支持的 version %d（当前只支持 1）", name, c.Version)
	}
	for n, f := range c.Flows {
		if f != nil {
			f.Name = n
		}
	}
	return &c, nil
}

func (c *Config) merge(o *Config, file string) error {
	for k, v := range o.Vars {
		if prev, ok := c.origin["var/"+k]; ok {
			return fmt.Errorf("var %q 在 %s 和 %s 中重复定义", k, prev, file)
		}
		c.Vars[k] = v
		c.origin["var/"+k] = file
	}
	for k, v := range o.Secrets {
		if prev, ok := c.origin["secret/"+k]; ok {
			return fmt.Errorf("secret %q 在 %s 和 %s 中重复定义", k, prev, file)
		}
		c.Secrets[k] = v
		c.origin["secret/"+k] = file
	}
	c.Keep = append(c.Keep, o.Keep...)
	for k, v := range o.Inventory {
		if prev, ok := c.origin["inventory/"+k]; ok {
			return fmt.Errorf("inventory 分组 %q 在 %s 和 %s 中重复定义", k, prev, file)
		}
		c.Inventory[k] = v
		c.origin["inventory/"+k] = file
	}
	for k, v := range o.Flows {
		if prev, ok := c.origin["flow/"+k]; ok {
			return fmt.Errorf("flow %q 在 %s 和 %s 中重复定义", k, prev, file)
		}
		if v == nil {
			return fmt.Errorf("flow %q（%s）内容为空", k, file)
		}
		c.Flows[k] = v
		c.origin["flow/"+k] = file
	}
	return nil
}

// GroupNames 返回排序后的 inventory 分组名。
func (c *Config) GroupNames() []string {
	names := make([]string, 0, len(c.Inventory))
	for n := range c.Inventory {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// FlowNames 返回排序后的 flow 名。
func (c *Config) FlowNames() []string {
	names := make([]string, 0, len(c.Flows))
	for n := range c.Flows {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
