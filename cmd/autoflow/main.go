// autoflow 是配置驱动的终端自动化工具：交互式命令自动应答、多步编排。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

// version 由构建时 -ldflags "-X main.version=..." 注入。
var version = "dev"

// 退出码。
const (
	exitOK       = 0
	exitFailed   = 1
	exitUsage    = 2
	exitRepeated = 3
	exitFail     = 4
	exitTimeout  = 124
)

const usage = `autoflow — 配置驱动的终端自动化

用法:
  autoflow list                         列出所有 flow
  autoflow lint                         校验配置
  autoflow check <flow> [-p k=v ...]    只执行 check：已满足退出 0，未满足退出 1
  autoflow run <flow> [-p k=v ...]      执行 flow（check 已满足时跳过）
        --dry-run                       只展示计划：执行 guard 和 check，不取秘密、不执行 step
        --force                         忽略顶层 check，直接执行
  autoflow secrets check [name ...]     逐个取秘密验证来源可用（只显示长度，不显示值）
  autoflow version

通用选项:
  -c <路径>    配置文件或目录（默认 $AUTOFLOW_CONFIG，否则 ~/.config/autoflow）

退出码: 0 成功 / 1 失败 / 2 用法或配置错误 / 3 提示重复超限 / 4 命中 fail 规则 / 124 超时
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
	config string
	params paramFlag
	dryRun bool
	force  bool
	args   []string
}

// parse 解析选项，允许选项出现在位置参数之后。
func parse(name string, args []string, stderr io.Writer) (*opts, error) {
	o := &opts{params: paramFlag{}}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&o.config, "c", config.DefaultPath(), "配置文件或目录")
	fs.Var(o.params, "p", "flow 参数 key=value，可重复")
	fs.BoolVar(&o.dryRun, "dry-run", false, "只展示计划")
	fs.BoolVar(&o.force, "force", false, "忽略顶层 check")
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
		fmt.Fprintf(stdout, "✅ 配置有效：%d 个 flow，%d 个 secret（%s）\n", len(cfg.Flows), len(cfg.Secrets), o.config)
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
		}
		if cmd == "check" {
			ok, why, err := r.Check(ctx, o.args[0], o.params)
			if err != nil {
				fmt.Fprintln(stderr, "❌", err)
				return exitCode(err)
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
			return exitCode(err)
		}
		return exitOK
	default:
		fmt.Fprintf(stderr, "❌ 未知子命令 %q\n\n%s", cmd, usage)
		return exitUsage
	}
}

func exitCode(err error) int {
	switch {
	case errors.Is(err, flow.ErrUsage):
		return exitUsage
	case errors.Is(err, term.ErrRepeated):
		return exitRepeated
	case errors.Is(err, term.ErrFail):
		return exitFail
	case errors.Is(err, term.ErrTimeout):
		return exitTimeout
	default:
		return exitFailed
	}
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
			fmt.Fprintf(w, "  -p %-16s %s %s\n", pn+"=", p.Desc, strings.Join(attrs, "，"))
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
