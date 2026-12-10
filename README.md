# autoflow

配置驱动的终端自动化：用 YAML 声明「跑什么命令、遇到什么提示、回答什么」，autoflow 在伪终端（pty）里执行并自动应答。MFA 登录（Teleport、JumpServer）只是其中一类用法：以后接入新系统只改配置，不写 expect 脚本。

- **交互式自动应答**：pty 中按正则匹配提示，从钥匙串、cotp、内置 TOTP、命令或环境变量取值后发送
- **多步编排**：`run` / `interact` / `ensure` 三种 step，支持 `when`、`retry`、`timeout`、`register`、`ignore_error`
- **幂等**：flow 可声明 `check`，已满足就跳过；执行完再检查一次，确认真的达成
- **安全默认值**：秘密不进 argv / 环境变量 / 模板 / 日志；同一提示默认只答 1 次，防止反复输错锁号；`ssh_direct` guard 拒绝经过跳板的目标

## 安装

```bash
go install github.com/fqix/autoflow/cmd/autoflow@latest
```

或者 clone 后在仓库目录执行 `go install ./cmd/autoflow`。需要 Go 1.27+。用到钥匙串来源时只支持 macOS（调用 `security`）；其他来源和 pty 引擎在 Linux 上同样可用。

## 快速开始

```bash
mkdir -p ~/.config/autoflow
cp examples/autoflow.example.yaml ~/.config/autoflow/10-mfa.yaml   # 按本机环境修改
autoflow lint                       # 校验配置
autoflow secrets check              # 逐个验证秘密来源可用（只显示长度）
autoflow run teleport --dry-run     # 看执行计划：会跑 guard 和 check，不取秘密、不执行 step
autoflow run teleport               # 执行；已登录时直接跳过
```

配置路径默认是 `$AUTOFLOW_CONFIG`，否则 `~/.config/autoflow`。路径可以是单个文件，也可以是目录：目录下所有 `*.yaml` / `*.yml` 按文件名顺序合并，同名的 var / secret / flow 会报错。

## 配置参考

```yaml
version: 1
vars:                         # 模板里用 {{.vars.名字}}
  proxy: tp.example.com:443

secrets:                      # 每个 secret 只能有一种来源
  pw:   {keychain: {service: teleport, account: alice}}   # account 可省略
  otp:  {cotp: {issuer: Teleport, label: alice}}         # 主密码默认取钥匙串 cotp-master，可用 master: <secret> 覆盖
  seed: {env: VPN_SEED}
  vpn:  {totp: {seed: seed, digits: 6, period: 30, algorithm: sha1}}  # 内置 RFC 6238
  tok:  {command: "gopass show -o x"}                    # 取 stdout，去掉末尾换行

flows:
  name:
    desc: 说明
    params:                   # -p key=value 传入，模板里用 {{.params.key}}
      host: {desc: 目标, allow: [a, b], default: a}       # 也可 required: true
    guards:
      - ssh_direct: "{{.params.host}}"                    # ssh -G 检查，拒绝 ProxyJump / ProxyCommand
    check: {run: "cmd", ok: '正则', not_ok: '正则', timeout: 30s}
    steps:
      - name: 可选的显示名
        run: "shell 命令"          # 字符串经 /bin/sh -c；数组直接 exec（推荐，免转义）
        register: out              # 之后可用 {{.reg.out.out}} / {{.reg.out.rc}}
        when: '{{contains .reg.x.out "y"}}'   # 渲染结果为空、false、0、no 时跳过
        retry: {times: 2, delay: 5s}
        timeout: 30s
        ignore_error: false
      - interact:
          run: [prog, arg]
          answers:
            - {expect: '正则', send: secret名, max: 1}    # send 与 text 二选一
            - {expect: 'Continue\?', text: "y"}
          success: ['正则']        # 配置了就必须出现，否则失败
          fail: ['正则']           # 出现即中止，且不重试
          echo: true               # 是否转发输出（已屏蔽秘密、去掉终端控制序列）
      - ensure: other-flow         # 或 {flow: other, params: {k: v}}；目标必须有 check
```

模板是 Go `text/template`，引用不存在的 key 会报错。可用函数：`env`、`contains`、`hasPrefix`、`hasSuffix`、`trim`、`lower`、`upper`，以及 `quote`（生成 shell 单引号字面量，在字符串形式的命令里拼接参数时使用）。

## 命令与退出码

| 命令 | 说明 |
|---|---|
| `autoflow list` | 列出 flow 和参数 |
| `autoflow lint` | 校验引用、正则、模板、参数约束、ensure 循环 |
| `autoflow check <flow> [-p k=v]` | 只执行 check：满足退出 0，不满足退出 1 |
| `autoflow run <flow> [-p k=v] [--dry-run] [--force]` | 执行；`--force` 忽略顶层 check |
| `autoflow secrets check [name...]` | 验证秘密来源，只显示来源和长度 |

退出码：`0` 成功，`1` 失败，`2` 用法或配置错误，`3` 同一提示超过 `max`，`4` 命中 `fail`，`124` 超时。

## 安全模型

- 秘密只在应答的那一刻才去取，通过 pty 写给子进程；不出现在命令行参数、环境变量、模板数据里。
- 发送过的值会从转发输出、错误信息里的输出尾部中替换为 `******`（包括终端回显，以及被拆在两次读取之间的情况）。
- `max` 默认 1；命中 `fail` 或超过 `max` 时立即中止，而且**不重试**：重试只会多消耗 OTP，增加锁号风险。
- `params.allow` 限定参数取值，`ssh_direct` 防止凭据被交给配置之外的跳板。
- 秘密和 TOTP 种子仍然保存在这台机器上（钥匙串 / cotp），第二因素的强度取决于这台机器本身的安全。

## 路线图

- M2 批量：`inventory`、`--targets`、`--parallel`、汇总表、`--json`
- M3 会话保持：`keep`（按 check 解析到期时间，自动续期）、`status`、launchd
- M4 编排补全：`on_fail` 回滚、`handoff`（应答完交还终端）、`register` 敏感标记

## License

MIT
