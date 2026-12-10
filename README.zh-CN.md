# autoflow

[English](README.md) | 简体中文

配置驱动的终端自动化：用 YAML 声明「跑什么命令、遇到什么提示、回答什么」，autoflow 在伪终端（pty）里执行并自动应答，也能对一组目标批量并发执行，或者常驻后台保持登录会话。MFA 登录（Teleport、JumpServer）只是其中一类用法：以后接入新系统只改配置，不写 expect 脚本。

- **交互式自动应答**：pty 中按正则匹配提示，从钥匙串、cotp、内置 TOTP、命令或环境变量取值后发送；登录后可以把终端交还给你（`handoff`）
- **多步编排**：`run` / `interact` / `ensure` 三种 step，支持 `when`、`retry`、`timeout`、`register`、`ignore_error`；失败时执行 `on_fail` 清理
- **幂等**：flow 可声明 `check`，已满足就跳过；执行完再检查一次，确认真的达成
- **批量**：`--targets` 按 inventory 分组或列表并发执行同一个 flow，输出带目标前缀，最后给汇总表或 `--json`；多个目标同时 `ensure` 同一个登录 flow 时只会登录一次
- **会话保持**：`autoflow keep` 定期执行 check，会话失效或临近到期时自动续期；凭据类失败立即停用、不重试，可用 launchd 开机常驻
- **安全默认值**：秘密不进 argv / 环境变量 / 模板 / 日志；同一提示默认只答 1 次，防止反复输错锁号；`ssh_direct` guard 拒绝经过跳板的目标

## 安装

```bash
go install github.com/fqix/autoflow/cmd/autoflow@latest
```

或者 clone 后在仓库目录执行 `go install ./cmd/autoflow`。需要 Go 1.27+，支持 macOS 和 Linux。钥匙串来源只支持 macOS（调用 `security`），launchd 也只用于 macOS。

## 快速开始

```bash
mkdir -p ~/.config/autoflow
cp examples/autoflow.example.yaml ~/.config/autoflow/10-mfa.yaml   # 按本机环境修改
autoflow lint                       # 校验配置
autoflow secrets check              # 逐个验证秘密来源可用（只显示长度）
autoflow run teleport --dry-run     # 看执行计划：会跑 guard 和 check，不取秘密、不执行 step
autoflow run teleport               # 执行；已登录时直接跳过
```

更多示例（VPN、数据库 shell、网络设备、Kubernetes 批量、带回滚的部署、一次性凭据、安装程序）见 [examples/](examples/README.md)。

配置路径默认是 `$AUTOFLOW_CONFIG`，否则 `~/.config/autoflow`。路径可以是单个文件，也可以是目录：目录下所有 `*.yaml` / `*.yml` 按文件名顺序合并，同名的 var / secret / flow / inventory 分组会报错。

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
  tp:   {otp: {name: teleport}}                          # 由 autoflow otp 管理的账号（存在钥匙串）

inventory:                    # 批量目标分组（ssh 别名、kube context 等）
  dev: [host-a, host-b]

flows:
  name:
    desc: 说明
    params:                   # -p key=value 传入，模板里用 {{.params.key}}
      host: {desc: 目标, allow: [a, b], allow_from: dev, default: a}   # allow ∪ inventory[allow_from]；也可 required: true
    guards:
      - ssh_direct: "{{.params.host}}"                    # ssh -G 检查，拒绝 ProxyJump / ProxyCommand
    check: {run: "cmd", ok: '正则', not_ok: '正则', timeout: 30s,
            expires: 'Valid until:\s+(.+?) \[',   # 可选：第 1 组是到期时间，供 keep 提前续期
            expires_in: 'valid for (\S+?)\]'}      # 可选：第 1 组是剩余时长（Go 时长格式）
    steps:
      - name: 可选的显示名
        run: "shell 命令"          # 字符串经 /bin/sh -c；数组直接 exec（推荐，免转义）
        register: out              # 之后可用 {{.reg.out.out}} / {{.reg.out.rc}}
        when: '{{contains .reg.x.out "y"}}'   # 渲染结果为空、false、0、no 时跳过
        retry: {times: 2, delay: 5s}
        timeout: 30s
        ignore_error: false
      - run: [vault, read, -field=token, secret/x]
        register: tok
        sensitive: true            # 输出不转发、不进日志、模板里不能引用，只能用 send_reg 发送
      - interact:
          run: [prog, arg]
          answers:                 # send（secret 名）/ text（字面量）/ send_reg（register 名）三选一
            - {expect: '正则', send: secret名, max: 1}
            - {expect: 'Token:', send_reg: tok}
            - {expect: 'Continue\?', text: "y"}
          success: ['正则']        # 配置了就必须出现，否则失败
          fail: ['正则']           # 出现即中止，且不重试
          echo: true               # 是否转发输出（已屏蔽秘密、去掉终端控制序列）
          handoff: false           # true：登录完成后把终端交还给你
      - ensure: other-flow         # 或 {flow: other, params: {k: v}}；目标必须有 check
    on_fail:                       # 任一 step 失败（或执行后 check 仍不满足）时执行
      - run: 'echo {{quote .fail.step}} 失败：{{quote .fail.error}} >> ~/autoflow-failures.log'   # 用 quote 防止 shell 注入

keep:                         # 会话保持条目，只有列在这里的才会被 autoflow keep 自动续期
  - flow: name
    params: {host: host-a}
    renew_before: 30m         # check 能解析到期时间时，剩余少于它就提前续期（默认 30m）
    interval: 5m              # 最长检查间隔（默认 5m，最小 30s）
    min_renew_gap: 10m        # 两次续期最短间隔（默认 10m）
    max_failures: 3           # 连续失败几次后停用（默认 3）
```

模板是 Go `text/template`，引用不存在的 key 会报错。可用函数：`env`、`contains`、`hasPrefix`、`hasSuffix`、`trim`、`lower`、`upper`，以及 `quote`（生成 shell 单引号字面量，在字符串形式的命令里拼接参数时使用）。

## 命令与退出码

| 命令 | 说明 |
|---|---|
| `autoflow list` | 列出 flow、参数和 inventory 分组 |
| `autoflow lint` | 校验引用、正则、模板、参数约束、ensure 循环 |
| `autoflow check <flow> [-p k=v]` | 只执行 check：满足退出 0，不满足退出 1 |
| `autoflow run <flow> [-p k=v] [--dry-run] [--force]` | 执行；`--force` 忽略顶层 check |
| `autoflow secrets check [name...]` | 验证秘密来源，只显示来源和长度 |
| `autoflow keep` / `status` / `launchd` | 会话保持，见下文 |

退出码：`0` 成功，`1` 失败，`2` 用法或配置错误，`3` 同一提示超过 `max`，`4` 命中 `fail`，`124` 超时。

## OTP 账号管理

autoflow 可以自己管理 TOTP 账号，cotp 不再是必需的。每个账号是 macOS 钥匙串里的一条通用密码：service 为 `autoflow-otp`，account 为账号名，值是 `otpauth://` 链接；issuer、位数等不敏感的参数放在条目的注释里，列出账号时不需要读取密钥。

```bash
autoflow otp add teleport                 # 提示输入 otpauth:// 链接或 Base32 密钥（不回显）
pbpaste | autoflow otp add vpn --issuer VPN --digits 8     # 从管道传入；裸密钥时这些参数生效
autoflow otp add github --qr ~/Desktop/qr.png              # 从二维码图片导入（需要 zbarimg）
autoflow otp list                         # 只显示名字和参数，不显示密钥
autoflow otp code teleport                # 当前验证码输出到 stdout，剩余秒数输出到 stderr
autoflow otp rm vpn --yes                 # 删除（不可恢复）
autoflow otp import-cotp --dry-run        # 预览把 cotp 里的账号全部迁移过来
autoflow otp import-cotp --issuer 'teleport*'              # 只导入匹配的账号
```

- `add` 不接受把密钥写在参数里：只从不回显的终端或管道读取，再通过 stdin 交给 `security -i` 写入钥匙串，密钥不会出现在命令行参数和 `ps` 里。保存后会显示当前验证码，方便和手机核对。
- `import-cotp` 用钥匙串里的主密码（`--cotp-master`，默认 `cotp-master`）执行 `cotp export --otp-uri --path /dev/stdout`，导出的明文只在内存里，不写文件。同名账号已存在时跳过，加 `--force` 才覆盖。
- 在 flow 里引用：`secrets: {x: {otp: {name: teleport}}}`，同样受下文的 OTP 防重放保护。
- `--keychain <路径>` 可以指定钥匙串文件，不用默认钥匙串（测试就是用临时钥匙串这样做的）。

## 编排进阶

### 失败清理（on_fail）

- 任一 step 失败（重试用尽之后），或者执行完 check 仍不满足时，按顺序执行 `on_fail`。
- 模板里可用 `{{.fail.step}}`（失败的步骤）和 `{{.fail.error}}`（错误首行），也能引用之前登记的 `.reg`。
- 每个清理步骤独立执行：失败只记一行 🟡，继续下一步；flow 最终返回的仍是原来的错误。
- Ctrl-C 之后清理照样执行（单独 2 分钟超时）。dry-run 只展示 on_fail 计划。

### 敏感输出（sensitive + send_reg）

- 带 `register` 的 `run` 加上 `sensitive: true`：stdout 只保存在内存里，stderr 丢弃，都不转发、不进日志和批量结果。
- 模板里引用 `{{.reg.名字.out}}` 会被 lint 拒绝；它只能通过 interact 的 `send_reg` 发送给提示，发送后在输出里同样显示为 `******`。flow 结束时清零。
- 适合「先用命令取一次性 token，再交给交互式登录」这类场景。

### 交还终端（handoff）

- interact 加上 `handoff: true`：命中 `success` 规则后（没配 `success` 时，每条应答都用过一次后），把终端交还给你，例如自动过完 OTP 后直接进入远程 shell。
- 交还后：终端切到 raw 模式，按键原样透传；窗口大小跟随你的终端（0×0 这种无效尺寸会被忽略）；不再自动应答、不再检查 `fail`、不再有超时；输出仍屏蔽已发送的秘密，但不再过滤控制序列，全屏程序可以正常显示。
- 只能在交互式终端里用：stdin 不是终端时直接报错。含 handoff 的 flow（包括经 ensure 间接包含的）不能批量执行，也不能放进 keep；一次运行最多只能有一个 handoff。
- 没配 `success` 时，要等每条应答都用过才交还。如果提示可能根本不出现（例如 ssh 复用已有的 ControlMaster 连接、不再问 OTP），要么强制新建连接（`-o ControlMaster=no -o ControlPath=none`），要么加一条 `success` 规则（例如匹配 shell 提示符），否则会一直等到超时。
- 交还之后，程序的退出码不再算作失败：这段会话由你操作（例如 ssh 会返回远程最后一条命令的退出码）。

## 批量执行

```bash
autoflow run node-gpus --targets dev                 # 展开 inventory 分组 dev
autoflow run node-gpus --targets dev,host-c --parallel 8 --fail-fast
autoflow check jms --targets dev --json              # 批量 check，结果 JSON 输出到 stdout
```

| 选项 | 说明 |
|---|---|
| `--targets` | 逗号分隔；每项是 inventory 分组名（展开为成员）或单个目标值，去重保序 |
| `--target-param` | 目标代入哪个参数；flow 只有一个参数、或只有一个参数声明了 `allow_from` 时可省略 |
| `--parallel` | 并发数，默认 4 |
| `--fail-fast` | 出现失败后不再启动新目标（已在执行的继续），未启动的标记为 `not_run` |
| `--json` | 汇总以 JSON 输出；命令输出只进 `results[].output`（末尾 64 KB），不再转发 |

- 所有目标的参数在启动前统一校验，有一个不合法就退出 2，任何目标都不会执行。
- 过程日志和命令输出按整行加 `[目标] ` 前缀，多个目标交错时也能分辨。
- 目标状态：`ok`、`skipped`（check 已满足）、`planned`（dry-run）、`failed`、`not_run`；批量 check 为 `satisfied` / `unsatisfied`。
- 批量退出码：全部成功（或已满足、已计划）为 0，否则为 1；每个目标自己的退出码在汇总表和 JSON 的 `exit_code` 里。
- 多个目标 `ensure` 同一个 flow（参数也相同）时串行执行：第一个真正执行，其余等它完成后 check 通过即跳过，不会并发登录、重复消耗 OTP。

## 会话保持

```bash
autoflow keep --once            # 立即检查一轮（忽略计划时间），打印状态后退出
autoflow keep                   # 常驻：按计划检查，最长睡眠 1 分钟（笔记本唤醒后会尽快重新检查）
autoflow status [--json]        # 是否在运行、每个条目的到期时间 / 上次续期 / 下次检查
autoflow keep --reset           # 处理完停用原因后清除停用状态和失败计数；keep 常驻运行时改为通知它在下一轮重置
```

- 每轮重新加载配置：改了配置不用重启；新配置 lint 不过时继续用旧配置，并在日志里提示。
- 何时续期：会话无效时正常执行 flow；仍有效但剩余时间少于 `renew_before` 时强制执行（因为 check 会通过）。
- 下次检查时间取 `interval` 和「到期时间 - renew_before」中较早的一个，最短 30 秒。
- 防锁号：
  - 提示重复（退出码 3）、命中 `fail`（4）、配置错误（2）**立即停用**，不再重试。
  - 其他失败按 1m、2m、4m…… 退避（上限为 `interval`），连续 `max_failures` 次后停用；会话恢复正常后计数清零。
  - 两次续期间隔至少 `min_renew_gap`。
  - 续期「成功」但到期时间没有延长，按失败处理，避免每隔 `min_renew_gap` 就登录一次。
- ❗ 有些系统在会话仍有效时不会真正重新登录。例如 Teleport：profile 还有效时 `tsh login` 不再认证，直接打印当前状态，到期时间不变。这类系统不要依赖 `renew_before` 提前续期，只配 `interval`（例如 5m），让 keep 在会话过期、check 失败后重新登录，最长中断时间约等于 `interval`。
- 退出信号（Ctrl-C、`launchctl bootout`、注销）打断的检查或续期不计入失败。
- 常驻模式下配置有问题（lint 不过、没有 keep 条目）时不退出，每分钟重试，改好配置后自动恢复；已有实例在运行时正常退出，避免被 launchd 反复拉起。
- 单实例：状态文件旁的 `.lock` 用 flock 保证只有一个 keep 在运行；状态文件以 0600 原子写入，默认在 `~/.local/state/autoflow/keep.json`。
- 只有 `keep` 里显式列出的条目才会被后台自动处理。这意味着第二因素由这台机器自动完成，请确认可以接受。

### launchd（macOS 登录后自动启动）

```bash
autoflow launchd print          # 只打印 plist
autoflow launchd install        # 写入 ~/Library/LaunchAgents/io.github.fqix.autoflow.keep.plist，并打印加载命令
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.github.fqix.autoflow.keep.plist
autoflow launchd uninstall      # 打印 launchctl bootout 命令并删除 plist
```

`install` 只写文件，不调用 `launchctl`。plist 里写入了当前的 `PATH`（launchd 默认 PATH 里没有 tsh、cotp 等），以及配置和状态文件的绝对路径。异常退出时 60 秒后自动拉起。日志在 `~/Library/Logs/autoflow/keep.log`。

## 安全模型

- 秘密只在应答的那一刻才去取，通过 pty 写给子进程；不出现在命令行参数、环境变量、模板数据里。
- 发送过的值会从转发输出、错误信息里的输出尾部中替换为 `******`（包括终端回显，以及被拆在两次读取之间的情况）。
- `max` 默认 1；命中 `fail` 或超过 `max` 时立即中止，而且**不重试**；已经发送过秘密的交互步骤失败后也不重试：重试只会多消耗 OTP，增加锁号风险。
- OTP 防重放：同一个 cotp / totp secret 串行取值，并且不会发出与上一次相同的验证码（会等到下一个周期，最多 40 秒）。只在单个 autoflow 进程内有效，多个进程同时登录同一账号时仍可能冲突。
- `params.allow` / `allow_from` 限定参数取值，`ssh_direct` 防止凭据被交给配置之外的跳板；批量目标不能以 `-` 开头、不能包含空白，防止被当成命令行选项。
- 秘密和 TOTP 种子仍然保存在这台机器上（钥匙串 / cotp），第二因素的强度取决于这台机器本身的安全。

## License

MIT
