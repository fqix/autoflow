// autoflow is a config-driven terminal automation tool: auto-answering interactive commands, multi-step flows, batch runs and session keepalive.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/keep"
	"github.com/fqix/autoflow/internal/secret"
)

// version is injected at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes, shared with the flow package.
const (
	exitOK       = flow.ExitOK
	exitFailed   = flow.ExitFailed
	exitUsage    = flow.ExitUsage
	exitRepeated = flow.ExitRepeated
	exitFail     = flow.ExitFail
	exitTimeout  = flow.ExitTimeout
)

const defaultParallel = 4

const usage = `autoflow — 配置驱动的终端自动化

用法:
  autoflow list                         列出 flow、参数和 inventory 分组
  autoflow lint                         校验配置
  autoflow check <flow> [-p k=v ...]    只执行 check：已满足退出 0，未满足退出 1
  autoflow run <flow> [-p k=v ...]      执行 flow（check 已满足时跳过）
        --dry-run                       只展示计划：执行 guard 和 check，不取秘密、不执行 step
        --force                         忽略顶层 check，直接执行
  autoflow secrets check [name ...]     逐个取秘密验证来源可用（只显示长度，不显示值）
  autoflow otp add|list|code|rm|import-cotp            管理 OTP 账号（存入 macOS 钥匙串，替代 cotp）
  autoflow version

会话保持（只处理配置里 keep 列出的条目）:
  autoflow keep [--once] [--reset]      常驻：定期 check，失效或临近到期时自动续期
        --once                          只跑一轮就退出
        --reset                         清除停用状态和失败计数（处理完凭据问题后使用）
  autoflow status [--json]              查看 keep 状态：是否在运行、每个条目的有效期和下次检查时间
  autoflow launchd print|install|uninstall [--force]
                                        生成 / 写入 / 删除 macOS LaunchAgent plist（不会调用 launchctl）
        --state <路径>                  状态文件（默认 ~/.local/state/autoflow/keep.json）

批量（run / check 均可用）:
  --targets <列表>       逗号分隔；每项是 inventory 分组名（展开为成员）或单个目标值
  --target-param <名字>  目标代入哪个参数；flow 只有一个参数时可省略
  --parallel <N>         并发数，默认 4
  --fail-fast            出现失败后不再启动新目标（已在执行的继续）
  --json                 结果以 JSON 输出到 stdout（命令输出只进结果，不再转发）

通用选项:
  -c <路径>    配置文件或目录（默认 $AUTOFLOW_CONFIG，否则 ~/.config/autoflow）

退出码: 0 成功 / 1 失败 / 2 用法或配置错误 / 3 提示重复超限 / 4 命中 fail 规则 / 124 超时
批量时: 0 全部成功或已满足 / 1 有目标失败或未满足 / 2 用法错误（任何目标都不会执行）
`

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

type paramFlag map[string]string

func (p paramFlag) String() string { return "" }
func (p paramFlag) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("参数格式应为 key=value: %q", v)
	}
	if _, dup := p[k]; dup {
		return fmt.Errorf("参数 %s 重复", k)
	}
	p[k] = val
	return nil
}

type opts struct {
	config      string
	params      paramFlag
	dryRun      bool
	force       bool
	targets     string
	targetParam string
	parallel    int
	failFast    bool
	json        bool
	once        bool
	reset       bool
	state       string
	keychain    string
	yes         bool
	qr          string
	issuer      string
	account     string
	algorithm   string
	digits      int
	period      int
	cotpMaster  string
	args        []string
}

// parse parses options, allowing them to appear after positional arguments.
func parse(name string, args []string, stderr io.Writer) (*opts, error) {
	o := &opts{params: paramFlag{}}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&o.config, "c", config.DefaultPath(), "配置文件或目录")
	fs.Var(o.params, "p", "flow 参数 key=value，可重复")
	fs.BoolVar(&o.dryRun, "dry-run", false, "只展示计划")
	fs.BoolVar(&o.force, "force", false, "忽略顶层 check；launchd install 时覆盖已有 plist")
	fs.StringVar(&o.targets, "targets", "", "批量目标：逗号分隔的分组名或目标值")
	fs.StringVar(&o.targetParam, "target-param", "", "目标代入的参数名")
	fs.IntVar(&o.parallel, "parallel", defaultParallel, "批量并发数")
	fs.BoolVar(&o.failFast, "fail-fast", false, "出现失败后不再启动新目标")
	fs.BoolVar(&o.json, "json", false, "以 JSON 输出")
	fs.BoolVar(&o.once, "once", false, "keep 只跑一轮")
	fs.BoolVar(&o.reset, "reset", false, "keep 清除停用状态")
	fs.StringVar(&o.state, "state", keep.DefaultStatePath(), "keep 状态文件")
	fs.StringVar(&o.keychain, "keychain", "", "otp：钥匙串文件（默认登录钥匙串）")
	fs.BoolVar(&o.yes, "yes", false, "otp rm：确认删除")
	fs.StringVar(&o.qr, "qr", "", "otp add：从二维码图片导入")
	fs.StringVar(&o.issuer, "issuer", "", "otp add：裸密钥的 issuer；import-cotp：按 issuer 过滤（通配）")
	fs.StringVar(&o.account, "account", "", "otp add：裸密钥的账号名")
	fs.StringVar(&o.algorithm, "algorithm", "", "otp add：裸密钥的算法 SHA1/SHA256/SHA512")
	fs.IntVar(&o.digits, "digits", 0, "otp add：裸密钥的位数")
	fs.IntVar(&o.period, "period", 0, "otp add：裸密钥的周期（秒）")
	fs.StringVar(&o.cotpMaster, "cotp-master", secret.DefaultCotpMasterService, "otp import-cotp：cotp 主密码的钥匙串 service")
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		o.args = append(o.args, rest[0])
		args = rest[1:]
	}
	return o, nil
}

func realMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	case "version", "--version":
		fmt.Fprintln(stdout, "autoflow", version)
		return exitOK
	}
	o, err := parse(cmd, rest, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	// These subcommands do not need the config, or load it themselves.
	switch cmd {
	case "status":
		return cmdStatus(o, stdout, stderr)
	case "launchd":
		return cmdLaunchd(o, stdout, stderr)
	case "keep":
		return cmdKeep(o, stdout, stderr)
	case "otp":
		return cmdOTP(o, stdout, stderr)
	}
	cfg, err := config.Load(o.config)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	if errs := config.Lint(cfg); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(stderr, "❌", e)
		}
		fmt.Fprintf(stderr, "📊 配置有 %d 个问题（%s）\n", len(errs), o.config)
		return exitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "lint":
		fmt.Fprintf(stdout, "✅ 配置有效：%d 个 flow，%d 个 secret，%d 个 inventory 分组（%s）\n",
			len(cfg.Flows), len(cfg.Secrets), len(cfg.Inventory), o.config)
		return exitOK
	case "list":
		return cmdList(cfg, stdout)
	case "secrets":
		return cmdSecrets(ctx, cfg, o.args, stdout, stderr)
	case "check", "run":
		if len(o.args) != 1 {
			fmt.Fprintf(stderr, "❌ 用法：autoflow %s <flow> [-p k=v ...]\n", cmd)
			return exitUsage
		}
		r := &flow.Runner{
			Cfg:     cfg,
			Secrets: secret.NewResolver(cfg.Secrets),
			Exec:    secret.ExecRunner,
			Stdout:  stdout,
			Stderr:  stderr,
			DryRun:  o.dryRun,
			Force:   o.force,
			Stdin:   os.Stdin,
		}
		if o.targets != "" {
			return cmdBatch(ctx, r, cfg, cmd == "check", o, stdout, stderr)
		}
		if o.json || o.failFast || o.targetParam != "" {
			fmt.Fprintln(stderr, "❌ --json / --fail-fast / --target-param 只能和 --targets 一起用")
			return exitUsage
		}
		if cmd == "check" {
			ok, why, err := r.Check(ctx, o.args[0], o.params)
			if err != nil {
				fmt.Fprintln(stderr, "❌", err)
				return flow.ExitCode(err)
			}
			if ok {
				fmt.Fprintf(stdout, "✅ %s 已满足（%s）\n", o.args[0], why)
				return exitOK
			}
			fmt.Fprintf(stdout, "⏩ %s 未满足（%s）\n", o.args[0], why)
			return exitFailed
		}
		if err := r.Run(ctx, o.args[0], o.params); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return flow.ExitCode(err)
		}
		return exitOK
	default:
		fmt.Fprintf(stderr, "❌ 未知子命令 %q\n\n%s", cmd, usage)
		return exitUsage
	}
}

func cmdBatch(ctx context.Context, r *flow.Runner, cfg *config.Config, checkOnly bool, o *opts, stdout, stderr io.Writer) int {
	name := o.args[0]
	f, ok := cfg.Flows[name]
	if !ok {
		fmt.Fprintf(stderr, "❌ flow %q 不存在（autoflow list 查看）\n", name)
		return exitUsage
	}
	param, err := targetParam(f, o.targetParam)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	targets, err := expandTargets(cfg, o.targets)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	if o.parallel < 1 {
		fmt.Fprintln(stderr, "❌ --parallel 必须 >= 1")
		return exitUsage
	}
	res, err := r.Batch(ctx, flow.BatchOptions{
		Flow: name, Param: param, Targets: targets, Params: o.params,
		Parallel: o.parallel, FailFast: o.failFast, CheckOnly: checkOnly, Capture: o.json,
	})
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return flow.ExitCode(err)
	}
	if o.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(stderr, "❌ 输出 JSON:", err)
			return exitFailed
		}
	} else {
		flow.PrintSummary(stdout, res)
	}
	if res.OK() {
		return exitOK
	}
	return exitFailed
}

// targetParam picks the parameter that receives each target: an explicit name wins; otherwise the
// flow's only parameter, or its only parameter with allow_from.
func targetParam(f *config.Flow, explicit string) (string, error) {
	if explicit != "" {
		if _, ok := f.Params[explicit]; !ok {
			return "", fmt.Errorf("flow %s 没有参数 %q", f.Name, explicit)
		}
		return explicit, nil
	}
	if len(f.Params) == 1 {
		for k := range f.Params {
			return k, nil
		}
	}
	var fromInv []string
	for k, p := range f.Params {
		if p.AllowFrom != "" {
			fromInv = append(fromInv, k)
		}
	}
	if len(fromInv) == 1 {
		return fromInv[0], nil
	}
	if len(f.Params) == 0 {
		return "", fmt.Errorf("flow %s 没有参数，无法批量执行", f.Name)
	}
	return "", fmt.Errorf("flow %s 有多个参数，请用 --target-param 指定目标代入哪一个", f.Name)
}

// expandTargets expands --targets: group names become their members, other items are literal values; duplicates are dropped, order is kept.
func expandTargets(cfg *config.Config, spec string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		members, isGroup := cfg.Inventory[item]
		if !isGroup {
			members = []string{item}
		}
		for _, m := range members {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--targets %q 展开后为空", spec)
	}
	return out, nil
}

func cmdList(cfg *config.Config, w io.Writer) int {
	for _, name := range cfg.FlowNames() {
		f := cfg.Flows[name]
		check := ""
		if f.Check != nil {
			check = "  [有 check]"
		}
		fmt.Fprintf(w, "%-20s %s%s\n", name, f.Desc, check)
		pnames := make([]string, 0, len(f.Params))
		for p := range f.Params {
			pnames = append(pnames, p)
		}
		sort.Strings(pnames)
		for _, pn := range pnames {
			p := f.Params[pn]
			var attrs []string
			if p.Required {
				attrs = append(attrs, "必填")
			}
			if p.Default != "" {
				attrs = append(attrs, "默认 "+p.Default)
			}
			if len(p.Allow) > 0 {
				attrs = append(attrs, "可选 "+strings.Join(p.Allow, " | "))
			}
			if p.AllowFrom != "" {
				attrs = append(attrs, "可选 inventory "+p.AllowFrom)
			}
			fmt.Fprintf(w, "  -p %-16s %s %s\n", pn+"=", p.Desc, strings.Join(attrs, "，"))
		}
	}
	if len(cfg.Inventory) > 0 {
		fmt.Fprintln(w, "\ninventory:")
		for _, g := range cfg.GroupNames() {
			fmt.Fprintf(w, "  %-18s %s\n", g, strings.Join(cfg.Inventory[g], ", "))
		}
	}
	return exitOK
}

func cmdSecrets(ctx context.Context, cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "❌ 用法：autoflow secrets check [name ...]")
		return exitUsage
	}
	names := args[1:]
	if len(names) == 0 {
		for n := range cfg.Secrets {
			names = append(names, n)
		}
		sort.Strings(names)
	}
	res := secret.NewResolver(cfg.Secrets)
	failed := 0
	for _, n := range names {
		s, ok := cfg.Secrets[n]
		if !ok {
			fmt.Fprintf(stdout, "❌ %s  未定义\n", n)
			failed++
			continue
		}
		v, err := res.Resolve(ctx, n)
		if err != nil {
			fmt.Fprintf(stdout, "❌ %s  %v\n", n, err)
			failed++
			continue
		}
		fmt.Fprintf(stdout, "✅ %s  %s，长度 %d\n", n, s.Source(), len(v))
		secret.Wipe(v)
	}
	if failed > 0 {
		return exitFailed
	}
	return exitOK
}

// loadLinted loads and lints the config, returning one combined error on problems.
func loadLinted(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if errs := config.Lint(cfg); len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Error()
		}
		return nil, fmt.Errorf("配置有 %d 个问题：%s", len(errs), strings.Join(msgs, "；"))
	}
	return cfg, nil
}

func cmdKeep(o *opts, stdout, stderr io.Writer) int {
	if len(o.args) > 0 {
		fmt.Fprintln(stderr, "❌ 用法：autoflow keep [--once] [--reset]")
		return exitUsage
	}
	unlock, err := keep.Lock(o.state)
	if err != nil {
		if keep.Running(o.state) {
			if o.reset {
				// A running keep holds the lock: leave a marker so it resets itself on its next pass.
				if err := keep.RequestReset(o.state); err != nil {
					fmt.Fprintln(stderr, "❌", err)
					return exitFailed
				}
				fmt.Fprintln(stdout, "✅ 已通知运行中的 autoflow keep：下一轮（1 分钟内）清除停用状态和失败计数")
				return exitOK
			}
			if !o.once {
				// Another instance is already running (e.g. under launchd): exit cleanly so KeepAlive does not keep relaunching us.
				fmt.Fprintln(stderr, "⏩", err, "，本进程退出")
				return exitOK
			}
		}
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	defer unlock()
	res := secret.NewResolver(nil) // shared across passes: OTP replay protection must survive config reloads
	k := &keep.Keeper{
		ConfigPath: o.config,
		StatePath:  o.state,
		Load:       func() (*config.Config, error) { return loadLinted(o.config) },
		NewRunner: func(cfg *config.Config, w io.Writer) *flow.Runner {
			res.Secrets = cfg.Secrets
			return &flow.Runner{Cfg: cfg, Secrets: res, Exec: secret.ExecRunner, Stdout: w, Stderr: w}
		},
		Log: stderr,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		err := k.Init(o.reset)
		if err == nil {
			break
		}
		if o.once {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
		// In daemon mode a bad config is not fatal (launchd would relaunch us in a loop): retry every minute and recover once it is fixed.
		fmt.Fprintf(stderr, "%s 🟡 %v；1 分钟后重试\n", time.Now().Format("2006-01-02 15:04:05"), err)
		select {
		case <-ctx.Done():
			return exitOK
		case <-time.After(time.Minute):
		}
	}
	if o.once {
		k.Pass(ctx, true) // --once: ignore the schedule and check every entry now
		unlock()          // release the lock first, or status below would report this process as a running daemon
		return cmdStatus(o, stdout, stderr)
	}
	if err := k.Loop(ctx); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	return exitOK
}

func cmdStatus(o *opts, stdout, stderr io.Writer) int {
	st, err := keep.ReadState(o.state)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "⏩ 没有 keep 状态（%s 不存在）：还没运行过 autoflow keep\n", o.state)
		return exitFailed
	}
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	running := keep.Running(o.state)
	if o.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(struct {
			Running bool `json:"running"`
			*keep.File
		}{running, st})
		return exitOK
	}
	now := time.Now()
	if running {
		fmt.Fprintf(stdout, "✅ autoflow keep 运行中（pid %d），状态更新于 %s 前\n", st.PID, ago(now.Sub(st.Updated)))
	} else {
		fmt.Fprintf(stdout, "💤 autoflow keep 未运行；以下是 %s 前的最后状态\n", ago(now.Sub(st.Updated)))
	}
	icons := map[string]string{keep.StatusOK: "✅", keep.StatusRenewed: "✅", keep.StatusWaiting: "⏳",
		keep.StatusFailed: "🔁", keep.StatusDisabled: "🛑", keep.StatusUnknown: "❓"}
	fmt.Fprintf(stdout, "\n| 条目 | 状态 | 到期 | 剩余 | 上次续期 | 下次检查 | 说明 |\n|---|---|---|---|---|---|---|\n")
	for _, e := range st.Entries {
		exp, left := "-", "-"
		if !e.Expires.IsZero() {
			exp = e.Expires.Local().Format("01-02 15:04")
			left = ago(e.Expires.Sub(now))
		}
		renew, next := "-", "-"
		if !e.LastRenew.IsZero() {
			renew = e.LastRenew.Local().Format("01-02 15:04")
		}
		if !e.NextCheck.IsZero() {
			next = e.NextCheck.Local().Format("15:04:05")
		}
		note := e.Reason
		if e.LastError != "" && e.Status != keep.StatusDisabled && e.LastError != e.Reason {
			note += "；上次错误：" + e.LastError
		}
		fmt.Fprintf(stdout, "| %s | %s %s | %s | %s | %s | %s | %s |\n", e.ID, icons[e.Status], e.Status, exp, left, renew, next,
			strings.ReplaceAll(note, "|", `\|`))
	}
	for _, e := range st.Entries {
		if e.Status == keep.StatusDisabled {
			fmt.Fprintln(stdout, "\n🛑 有条目已停用：处理完原因后运行 autoflow keep --reset（常驻运行时会通知它在下一轮重置）")
			break
		}
	}
	return exitOK
}

func ago(d time.Duration) string {
	if d < 0 {
		return "已过期 " + (-d).Round(time.Minute).String()
	}
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	return d.Round(time.Minute).String()
}

func cmdLaunchd(o *opts, stdout, stderr io.Writer) int {
	if len(o.args) != 1 {
		fmt.Fprintln(stderr, "❌ 用法：autoflow launchd print|install|uninstall [--force]")
		return exitUsage
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	plistPath := keep.DefaultPlistPath(home)
	uid := os.Getuid()
	switch o.args[0] {
	case "print", "install":
		exe, err := os.Executable()
		if err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err != nil {
			fmt.Fprintln(stderr, "❌ 无法确定 autoflow 可执行文件路径:", err)
			return exitFailed
		}
		cfgPath, _ := filepath.Abs(o.config)
		statePath, _ := filepath.Abs(o.state)
		if _, err := loadLinted(cfgPath); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
		content, err := keep.Plist(keep.LaunchdSpec{Executable: exe, Config: cfgPath, State: statePath,
			LogFile: keep.DefaultLogPath(home), PathEnv: os.Getenv("PATH"), Home: home})
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		if o.args[0] == "print" {
			fmt.Fprint(stdout, content)
			return exitOK
		}
		if err := os.MkdirAll(filepath.Dir(keep.DefaultLogPath(home)), 0o755); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		changed, err := keep.InstallPlist(plistPath, content, o.force)
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		if changed {
			fmt.Fprintf(stdout, "✅ 已写入 %s\n", plistPath)
		} else {
			fmt.Fprintf(stdout, "⏩ %s 已是最新\n", plistPath)
		}
		fmt.Fprintf(stdout, "👉 加载（登录后自动启动）：launchctl bootstrap gui/%d %s\n", uid, plistPath)
		fmt.Fprintf(stdout, "   已加载过需要重新加载时，先执行：launchctl bootout gui/%d/%s\n", uid, keep.Label)
		fmt.Fprintf(stdout, "📄 日志：%s\n", keep.DefaultLogPath(home))
		return exitOK
	case "uninstall":
		fmt.Fprintf(stdout, "👉 先停止并卸载：launchctl bootout gui/%d/%s\n", uid, keep.Label)
		if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		fmt.Fprintf(stdout, "✅ 已删除 %s（如果存在）\n", plistPath)
		return exitOK
	default:
		fmt.Fprintf(stderr, "❌ 未知操作 %q：只支持 print / install / uninstall\n", o.args[0])
		return exitUsage
	}
}
