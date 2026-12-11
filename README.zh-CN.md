# autoflow

[![CI](https://github.com/fqix/autoflow/actions/workflows/ci.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/ci.yml)

[English](README.md) | 简体中文

配置驱动的终端自动化：用 YAML 声明「跑什么命令、遇到什么提示、回答什么」，autoflow 在伪终端（pty）里执行并自动应答，也能对一组目标批量并发执行，或者常驻后台保持登录会话。MFA 登录（Teleport、JumpServer）只是其中一类用法：以后接入新系统只改配置，不写 expect 脚本。

- **交互式自动应答**：pty 中按正则匹配提示，从钥匙串、cotp、内置 TOTP、命令或环境变量取值后发送；登录后可以把终端交还给你（`handoff`），也可以作为 ssh 的 `ProxyCommand`，让 ssh / scp / rsync / VS Code Remote-SSH 自动通过 MFA 堡垒机（`autoflow proxy`）
- **多步编排**：`run` / `interact` / `ensure` / `browser` 四种 step，支持 `when`、`retry`、`timeout`、`register`、`ignore_error`，以及每步单独的 `env` / `cwd`，可按顺序执行，也可按依赖图执行（`needs`，互不依赖的步骤并行）；步骤之间用命名输出传值（`$AUTOFLOW_OUTPUT`，同 GitHub Actions）；失败时执行 `on_fail` 清理
- **幂等**：flow 可声明 `check`，已满足就跳过；执行完再检查一次，确认真的达成
- **批量**：`--targets` 按 inventory 分组或列表并发执行同一个 flow，输出带目标前缀，最后给汇总表或 `--json`；多个目标同时 `ensure` 同一个登录 flow 时只会登录一次
- **会话保持**：`autoflow keep` 定期执行 check，会话失效或临近到期时自动续期；凭据类失败立即停用、不重试，并可通过 `notify` 命令通知你，可用 launchd（macOS）或 systemd 用户服务（Linux）在后台常驻
- **安全默认值**：秘密不进 argv / 环境变量 / 模板 / 日志；同一提示默认只答 1 次，防止反复输错锁号；`ssh_direct` guard 拒绝经过跳板的目标

## 安装

支持 macOS 和 Linux，amd64 和 arm64（不支持 Windows，可以在 WSL2 里使用）：

```bash
curl -fsSL https://raw.githubusercontent.com/fqix/autoflow/main/install.sh | sh
```

二进制来自 GitHub Releases；第一个 release 发布前，请加 `--from-source`（需要 Go 1.27+）。脚本会下载最新 release，用 release 里的 `checksums.txt` 校验 sha256，然后把 `autoflow` 装到 `~/.local/bin`，不需要 sudo。选项写在 `sh -s --` 后面：

| 选项 | 含义 |
|---|---|
| `--version v0.1.0` | 指定版本（默认最新；也可用 `AUTOFLOW_VERSION`） |
| `--dir /usr/local/bin` | 安装目录（默认 `~/.local/bin`；也可用 `AUTOFLOW_INSTALL_DIR`） |
| `--from-source` | 不下载二进制，改用 `go install` 编译（需要 Go 1.27+） |
| `--uninstall` | 删除二进制；配置、状态和 OTP 账号都保留 |

装了 Go 1.27+ 也可以直接 `go install github.com/fqix/autoflow/cmd/autoflow@latest`，或者在 clone 的仓库里执行 `go install ./cmd/autoflow`。发布新版本时推送 `v*` tag，[.github/workflows/release.yml](.github/workflows/release.yml) 会用 [scripts/release.sh](scripts/release.sh) 打包。

| 功能 | macOS | Linux |
|---|---|---|
| pty 引擎、编排、批量、keep | 内置 | 内置 |
| `keychain` 来源和 `autoflow otp` 的存储 | 登录钥匙串，通过 `security` | Secret Service，通过 `secret-tool`（libsecret-tools；GNOME Keyring、KWallet、KeePassXC 均可） |
| `otp add --qr <图片>` | CoreImage，无需安装 | `zbarimg`（zbar-tools） |
| `otp add --qr clipboard` | 内置 | `wl-paste`（Wayland）或 `xclip`（X11），加 `zbarimg` |
| `otp add --qr screen` | `screencapture` | `grim` + `slurp`、`gnome-screenshot`、`spectacle` 或 ImageMagick `import`，加 `zbarimg` |
| 后台 keep（`autoflow service`） | launchd LaunchAgent | systemd 用户服务 |
| `browser` step（网页登录） | `autoflow browser install`（Playwright 驱动 + Chromium） | 同左，另可加 `--with-deps` 安装 Chromium 依赖的系统库 |

Linux 上 `secret-tool` 需要有运行中的 Secret Service 和已解锁的密钥集合，桌面会话会自动提供。无桌面的服务器需要自己启动，例如在 `dbus-run-session` 里执行 `gnome-keyring-daemon --unlock`。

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
  pw:   {keychain: {service: teleport, account: alice}}   # macOS 钥匙串 / Linux Secret Service；account 可省略
  otp:  {cotp: {issuer: Teleport, label: alice}}         # 主密码默认取密钥库里的 cotp-master，可用 master: <secret> 覆盖
  seed: {env: VPN_SEED}
  vpn:  {totp: {seed: seed, digits: 6, period: 30, algorithm: sha1}}  # 内置 RFC 6238
  tok:  {command: "gopass show -o x"}                    # 取 stdout，去掉末尾换行
  tp:   {otp: {name: teleport}}                          # 由 autoflow otp 管理的账号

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
        ignore_error: false              # true：失败后继续；register 仍会记录失败的 rc / out
        env: {KUBECONFIG: "{{.vars.kubeconfig}}"}   # run / interact：给程序追加的环境变量
        cwd: ~/src/app                   # run / interact：程序的工作目录
      - id: build                  # 有 id 时可用 {{.steps.build.outcome}} / .rc / .outputs.<键>
        run: 'echo "tag=v1" >> "$AUTOFLOW_OUTPUT"'
        outputs: [tag]             # 之后可用 {{.steps.build.outputs.tag}}
        sensitive_outputs: []      # 只能用 send_reg: build.<键> 发送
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

notify:                       # 可选，最多一个：某个条目需要处理时由 autoflow keep 执行
  run: [osascript, -e, 'display notification (system attribute "AUTOFLOW_MESSAGE") with title "autoflow"']
  on: [disabled]              # disabled（默认）/ failed / recovered / renewed
  timeout: 30s                # 默认 30s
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
| `autoflow proxy <flow> [-p k=v] [-v]` | 作为 ssh ProxyCommand 运行，见下文 |
| `autoflow browser install \| status` | 下载 / 检查 `browser` step 使用的 Chromium |
| `autoflow keep` / `status` / `service` | 会话保持，见下文 |
| `autoflow completion bash \| zsh \| fish` | 输出 shell 补全脚本，见下文 |

退出码：`0` 成功，`1` 失败，`2` 用法或配置错误，`3` 同一提示超过 `max`，`4` 命中 `fail`，`124` 超时。

### Shell 补全

```bash
eval "$(autoflow completion bash)"                                    # bash：写进 ~/.bashrc
source <(autoflow completion zsh)                                     # zsh：写进 ~/.zshrc，放在 compinit 之后
autoflow completion fish > ~/.config/fish/completions/autoflow.fish   # fish：执行一次
```

按 Tab 可以补全：子命令及其选项、flow 名（`run` 只列可直接执行的 flow，`check` 只列有 check 的，`proxy` 只列带 proxy step 的）、`-p` 的参数名和允许的取值、`--target-param`、`--targets`（inventory 分组和成员，逗号后面也能继续补全），以及 `secrets check` 的 secret 名。名字取自当前使用的配置，命令行前面写了 `-c <路径>` 就按它读取；配置读不出来时不补全任何内容。同一行开头的 `AUTOFLOW_CONFIG=...` 前缀只有 fish 能读到（bash 和 zsh 不会把它传给补全函数，这两种 shell 里请先 export 变量或改用 `-c`）；macOS 自带的 bash 3.2 在命令前有 `VAR=x` 前缀时完全不补全。zsh 也可以把脚本保存为 `$fpath` 某个目录下的 `_autoflow`，只需保存一次。

## OTP 账号管理

autoflow 可以自己管理 TOTP 账号，cotp 不再是必需的。每个账号是系统密钥库里的一个条目：service 为 `autoflow-otp`，account 为账号名，值是 `otpauth://` 链接；issuer、位数等不敏感的参数和它放在一起（macOS 放在钥匙串条目的注释里，Linux 放在 `meta` 属性里），列出账号时不需要读取密钥。

```bash
autoflow otp add teleport                 # 提示输入 otpauth:// 链接或 Base32 密钥（不回显）
pbpaste | autoflow otp add vpn --issuer VPN --digits 8     # 从管道传入；裸密钥时这些参数生效
autoflow otp add github --qr ~/Desktop/qr.png              # 从二维码图片文件导入
autoflow otp add github --qr clipboard                     # 识别剪贴板里的图片（例如 macOS 上 ⌃⇧⌘4 截到剪贴板）
autoflow otp add github --qr screen                        # 在屏幕上拖选二维码区域
autoflow otp list                         # 只显示名字和参数，不显示密钥
autoflow otp list --codes                 # 同上，另外显示每个账号的当前验证码和剩余有效秒数
autoflow otp code teleport                # 当前验证码输出到 stdout，剩余秒数输出到 stderr
autoflow otp rm vpn --yes                 # 删除（不可恢复）
autoflow otp import --qr screen --dry-run                  # 预览 Google Authenticator 导出二维码里的全部账号
autoflow otp import --qr ~/Desktop/export.png              # 全部导入，按签发方命名
autoflow otp import-cotp --dry-run        # 预览把 cotp 里的账号全部迁移过来
autoflow otp import-cotp --issuer 'teleport*'              # 只导入匹配的账号
```

- `add` 不接受把密钥写在参数里：只从不回显的终端或管道读取，再通过 stdin 写入密钥库（macOS 用 `security -i`，Linux 用 `secret-tool store`），密钥不会出现在命令行参数和 `ps` 里。保存后会显示当前验证码，方便和手机核对。
- 二维码在 macOS 上用自带的 CoreImage 识别（通过 `osascript` 调用），不用安装任何工具；Linux 上用 `zbarimg` 识别，缺少工具时报错信息会写明要装什么。PNG、JPEG、小尺寸截图都能识别。`clipboard` 和 `screen` 的图片只放在私有临时目录里，识别完立即删除。macOS 上 `screen` 提示没有图片时，给终端开启「屏幕录制」权限。文件名恰好是 `clipboard` 或 `screen` 时写成 `./clipboard`。`add --qr` 要求二维码里恰好一个账号：普通的 `otpauth://` 二维码，或只含一个账号的 Google Authenticator 导出二维码（`otpauth-migration://`）。
- `import --qr` 把图片里的账号全部存下来：Google Authenticator 的导出二维码（应用里：转移账号 → 导出账号）和普通的 `otpauth://` 二维码都可以，一张图里放得下几个就识别几个。账号多时应用会把导出拆成多个二维码，autoflow 会提示读到的是第几个（"export code 1 of 3"），逐个导入即可。账号按签发方命名（`github`）；同一批里签发方重复或名字已被占用时，用「签发方-账号」（`github-alice`）。已经存过的账号（签发方和账号都相同）沿用原来的名字：提示已存在并保持不动，加 `--force` 才覆盖，所以重复导入不会产生重复账号，也不会覆盖别的账号。`--issuer <glob>` 筛选账号，`--dry-run` 预览命名。HOTP 账号和 MD5 算法会跳过并提示。导入后用 `autoflow otp list --codes` 和手机核对。
- `list` 只读取和密钥放在一起的参数。`list --codes` 还会读取每个账号的密钥来计算验证码（加 `--json` 时多出 `code` 和 `left` 两个字段，`left` 是剩余有效秒数），并把验证码输出到 stdout，只在自己的终端里用；某个账号算不出验证码时显示 `-`，命令以 1 退出。
- `import-cotp` 用密钥库里的主密码（`--cotp-master`，默认 `cotp-master`）执行 `cotp export --otp-uri --path /dev/stdout`，导出的明文只在内存里，不写文件。命名规则和已有账号的处理与 `import --qr` 相同。
- 在 flow 里引用：`secrets: {x: {otp: {name: teleport}}}`，同样受下文的 OTP 防重放保护。
- `--keychain <路径>`（仅 macOS）可以指定钥匙串文件，不用默认钥匙串（测试就是用临时钥匙串这样做的）。

## 编排进阶

### 失败清理（on_fail）

- 任一 step 失败（重试用尽之后），或者执行完 check 仍不满足时，按顺序执行 `on_fail`。
- 模板里可用 `{{.fail.step}}`（失败的步骤）和 `{{.fail.error}}`（错误首行），也能引用之前登记的 `.reg`。
- 每个清理步骤独立执行：失败只记一行 🟡，继续下一步；flow 最终返回的仍是原来的错误。
- Ctrl-C 之后清理照样执行（单独 2 分钟超时）。dry-run 只展示 on_fail 计划。

### 环境变量与工作目录（env / cwd）

```yaml
steps:
  - run: [kubectl, get, nodes]
    env: {KUBECONFIG: "{{.vars.kubeconfig}}", HTTPS_PROXY: ""}
  - run: [make, "image-{{.params.arch}}"]
    cwd: "~/src/{{.params.repo}}"
```

- `env` 和 `cwd` 用于 `run` 和 `interact` 步骤，`steps` 和 `on_fail` 里都能用。程序拿到的是 autoflow 自己的环境再加上 `env`（同名变量以这里为准；值为空就是设成空）。它们只影响这一步，后面的步骤和经 `ensure` 执行的 flow 都不会继承。
- 值是模板，可以引用 vars、params 和前面步骤的结果；也正因为是模板，拿不到秘密：敏感 register 和敏感输出在这里同样会被 lint 拒绝。不要把凭据放进 `env`，同一用户的其他进程能读到程序的环境变量。
- `cwd` 可以用 `~/` 开头；相对路径相对于启动 autoflow 时所在的目录。目录不存在时，这一步在启动程序之前就失败。`AUTOFLOW_OUTPUT` 是保留名字，不能设置。
- `--dry-run` 会在命令下面显示这两项；用模板函数 `env` 读取的值不显示，只显示为 `‹from environment›`。

### 敏感输出（sensitive + send_reg）

- 带 `register` 的 `run` 加上 `sensitive: true`：stdout 只保存在内存里，stderr 丢弃，都不转发、不进日志和批量结果。
- 模板里引用 `{{.reg.名字.out}}` 会被 lint 拒绝；它只能通过 interact 的 `send_reg` 发送给提示，发送后在输出里同样显示为 `******`。flow 结束时清零。
- 适合「先用命令取一次性 token，再交给交互式登录」这类场景。

### 步骤间传值（outputs）

`register` 保存的是步骤的整段输出；命名输出只传你挑出来的值，做法同 GitHub Actions 的 `$GITHUB_OUTPUT`。带 `id` 的 `run` 或 `interact` 步骤把行追加到 `$AUTOFLOW_OUTPUT`，并声明这些键：

```yaml
steps:
  - id: resolve
    run: |
      echo "digest=$(crane digest ghcr.io/example/web:1.4)" >> "$AUTOFLOW_OUTPUT"
      printf 'notes<<EOF\nline 1\nline 2\nEOF\n' >> "$AUTOFLOW_OUTPUT"
    outputs: [digest, notes]
  - run: [kubectl, set, image, deploy/web, "web=ghcr.io/example/web@{{.steps.resolve.outputs.digest}}"]
```

- 格式：每行 `key=value`；多行值用 `key<<分隔符` ... `分隔符`。同一个键以最后一行为准。键以字母或 `_` 开头。
- `{{.steps.<id>.outcome}}` 是 `success`、`failure`、`cancelled`（因其他步骤失败或 Ctrl-C 被中止）或 `skipped`（步骤没执行时为空），`.rc` 是退出码，`when` 和 `on_fail` 可以据此对任意前面的步骤做分支。失败前已经写出的输出会保留。
- 声明了却没写出的输出会让该步骤失败；没声明的输出被忽略，记一行 🟡。
- `sensitive_outputs: [键]` 的值不进模板、日志和批量结果，只能用 `send_reg: <id>.<键>` 发送给提示。`$AUTOFLOW_OUTPUT` 是管道（`/dev/fd/3`）而不是文件，值不会落盘，flow 结束时清零。
- lint 会检查每个 `{{.steps...}}` 引用：id 存在、该步骤在前面执行（依赖图里要直接或间接 needs 它）、键已声明。每步最多 1 MiB；`--dry-run` 用 `‹resolve.digest›` 这样的占位值显示。示例见 [examples/outputs.yaml](examples/outputs.yaml)。

### 依赖图（needs）

给 step 加 `id`，用 `needs` 列出它依赖哪些步骤；flow 里只要有一步用了 `needs`，整个 flow 就按依赖图执行。一个步骤等它依赖的步骤都完成后才开始，互不依赖的步骤并行执行（上限 `max_parallel`，默认 4），再在后面汇合。没用 `needs` 的 flow 仍按顺序执行。

```yaml
flows:
  release-preflight:
    max_parallel: 3
    steps:
      - {id: cluster-a, run: [kubectl, --context, kind-a, get, nodes], register: nodes_a}
      - {id: cluster-b, run: [kubectl, --context, kind-b, get, nodes], register: nodes_b}
      - {id: summary, needs: [cluster-a, cluster-b], run: [sh, -c, 'echo "$1 / $2"', sh, "{{.reg.nodes_a.rc}}", "{{.reg.nodes_b.rc}}"]}
```

- 出现第一个失败时，立即取消其他正在运行的步骤（杀掉进程组），不再启动新步骤，然后按顺序执行 `on_fail`。设了 `ignore_error` 的失败、被 `when` 跳过的步骤都算完成，下游照常执行。
- 一个步骤只能读取它（直接或间接）依赖的步骤的 register 和输出（`{{.reg.x...}}`、`{{.steps.x...}}`、`send_reg`），否则并行时可能读到还没产生的值，lint 会拒绝。lint 还会拒绝不存在或成环的 `needs`、重复的 id、`on_fail` 里的 `needs`，以及 handoff / proxy 步骤（它们独占终端）。
- 执行前先打印依赖图，每步一行：所在层级、依赖哪些步骤，以及 `when` / `ignore_error` 标记：

  ```
  📊 graph: 3 steps in 2 levels, up to 3 at a time
    L1  cluster-a
    L1  cluster-b
    L2  summary    <- cluster-a, cluster-b
  ```

- 每行输出带步骤 id 前缀，并行输出不会混在同一行。`--dry-run` 还会逐层打印哪些步骤一起执行，register 用 `‹nodes_a output›` 这样的占位值显示。
- 秘密的处理不变：OTP 来源仍然逐个取值，不会重复发送同一个验证码。示例见 [examples/dag.yaml](examples/dag.yaml)。

### 交还终端（handoff）

- interact 加上 `handoff: true`：命中 `success` 规则后（没配 `success` 时，每条应答都用过一次后），把终端交还给你，例如自动过完 OTP 后直接进入远程 shell。
- 交还后：终端切到 raw 模式，按键原样透传；窗口大小跟随你的终端（0×0 这种无效尺寸会被忽略）；不再自动应答、不再检查 `fail`、不再有超时；输出仍屏蔽已发送的秘密，但不再过滤控制序列，全屏程序可以正常显示。
- 只能在交互式终端里用：stdin 不是终端时直接报错。含 handoff 的 flow（包括经 ensure 间接包含的）不能批量执行，也不能放进 keep；一次运行最多只能有一个 handoff。
- 没配 `success` 时，要等每条应答都用过才交还。如果提示可能根本不出现（例如 ssh 复用已有的 ControlMaster 连接、不再问 OTP），要么强制新建连接（`-o ControlMaster=no -o ControlPath=none`），要么加一条 `success` 规则（例如匹配 shell 提示符），否则会一直等到超时。
- 交还之后，程序的退出码不再算作失败：这段会话由你操作（例如 ssh 会返回远程最后一条命令的退出码）。

### 浏览器登录（browser step）

对于你自己运维的 Web 系统（内部 Grafana、JumpServer Web 控制台、带 TOTP 的 SSO 页面），`browser` step 通过 [Playwright](https://playwright.dev) 驱动无界面的 Chromium，用的秘密和 `interact` 一样；`check.browser` 会复用保存下来的会话，只有会话失效时才重新登录。浏览器只需安装一次：`autoflow browser install`（Playwright 驱动 + Chromium 及其无界面版本，约 800 MB，放在用户缓存目录；Linux 上加 `--with-deps` 会顺带安装 Chromium 需要的系统库）；`autoflow browser status` 检查能否启动。

```yaml
flows:
  grafana-web:
    check:
      browser: {state: grafana, goto: "https://grafana.example.com/", expect_url: '^https://grafana\.example\.com/(?:$|d/)'}
    steps:
      - browser:
          state: grafana
          actions:
            - goto: https://grafana.example.com/login
            - fill: {selector: 'input[name=user]', text: alice}
            - fill: {selector: 'input[name=password]', send: grafana_pw}
            - click: 'button[type=submit]'
            - fill: {selector: 'input[autocomplete=one-time-code]', send: grafana_otp}
            - press: {selector: 'input[autocomplete=one-time-code]', key: Enter}
            - wait_url: '^https://grafana\.example\.com/(?:$|d/)'
          fail: ['Invalid username or password', '(?i)captcha']
```

- 动作：`goto`、`fill`（`text` / `send` / `send_reg`，和 interact 的应答一样）、`click`、`press`、`wait_for`（等某个选择器可见）、`wait_url`（等 URL 匹配正则）。选择器是 Playwright 选择器（CSS、`text=...`、`role=...`）。
- 每个动作之后以及等待期间，都会用 `fail` 匹配页面文字：密码错误或出现人机验证时立即中止（退出码 4），已经输入过秘密就不再重试。
- 所有动作成功后才把会话保存到 `~/.local/state/autoflow/browser/<state>.json`（权限 0600；里面有 cookie，要当密码对待）。`check.browser` 带着它打开 `goto`，页面稳定停在 `expect_url` 上和 / 或显示出 `expect_selector` 时通过（会等网络空闲、结果保持一秒，所以加载后才跳去登录页的单页应用也能识别）。`state` 可以用模板，例如 `web-{{.params.host}}`，每个目标保留一份会话。
- `headed: true` 会打开可见窗口，用于调试或手动完成某一步。秘密不会出现在日志和报错里。
- Google、GitHub 这类公共登录会主动拦截自动化浏览器，autoflow 也不会伪装自己；这些场景请用 token（见 [examples/github.yaml](examples/github.yaml)、[examples/google-cloud.yaml](examples/google-cloud.yaml)）。完整示例见 [examples/web-login.yaml](examples/web-login.yaml)；OAuth 设备授权批准和客户端凭据见 [examples/oauth.yaml](examples/oauth.yaml)。不写 `state` 时每次都用全新的浏览器，也不保存会话。

### ssh ProxyCommand（autoflow proxy）

`autoflow proxy` 让普通的 ssh、scp、rsync、git 和 VS Code Remote-SSH 直接经过 MFA 堡垒机访问内网主机，不用手动输入：autoflow 充当 ssh 的 `ProxyCommand`，自动应答堡垒机的提示，然后把加密流原样透传。

```
# ~/.ssh/config
Host *.corp.example.com
  ProxyCommand autoflow proxy bastion-jump -p target=%h:%p
```

```yaml
flows:
  bastion-jump:
    params: {target: {required: true}}
    steps:
      - interact:
          run: [ssh, bastion, -W, "{{.params.target}}"]
          answers:
            - {expect: '(?i)password:\s*$', send: jump_pw}
            - {expect: '(?i)verification code:\s*$', send: jump_otp}
          echo: false
          proxy: true
```

- proxy step 启动的程序以 ssh 的数据流作为 stdin / stdout，stderr 和控制终端则是 pty，所以 ssh 从 `/dev/tty` 读取的提示照样会被自动应答。stdout 上出现第一个字节（目标主机的 SSH banner）即视为登录完成：此后不再匹配应答和 `fail`，超时也不再生效，长连接不会被切断。
- 其他输出（日志、前面步骤如 `ensure` 登录的输出、程序的 stderr）都写到 stderr。不加 `-v` 时 autoflow 不输出任何内容，只有登录失败时才打印暂存的日志。
- 并发连接（VS Code、rsync、ansible）按 flow 逐个登录；跨进程的 OTP 账本（keep 状态文件旁的 `otp-ledger.json`，只存哈希）保证两个进程不会发送同一个验证码（服务端会拒绝重复的验证码）。`run` 和 `keep` 也使用同一个账本。
- 加上 `guards: [{ssh_direct: bastion}]`，确保密码只发给直连的堡垒机；它也能发现 `Host` 通配同时匹配了堡垒机自己的情况，避免 ssh 递归调用 autoflow。
- 给堡垒机的 ssh 配置加上 `ControlMaster auto` / `ControlPersist`，后续连接复用已有登录，完全不需要 OTP。完整示例见 [examples/ssh-proxycommand.yaml](examples/ssh-proxycommand.yaml)。
- proxy step 必须是 flow 的最后一步，不能配 `retry`；flow 不能有顶层 `check`（需要的登录放在 `ensure` 里），不能用 handoff，不能批量执行、不能放进 keep，也不能用 `autoflow run` 执行。可以用 `--dry-run` 查看计划。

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
- 退出信号（Ctrl-C、`launchctl bootout`、`systemctl --user stop`、注销）打断的检查或续期不计入失败。
- 常驻模式下配置有问题（lint 不过、没有 keep 条目）时不退出，每分钟重试，改好配置后自动恢复；已有实例在运行时正常退出，避免被 launchd / systemd 反复拉起。
- 单实例：状态文件旁的 `.lock` 用 flock 保证只有一个 keep 在运行；状态文件以 0600 原子写入，默认在 `~/.local/state/autoflow/keep.json`。
- 只有 `keep` 里显式列出的条目才会被后台自动处理。这意味着第二因素由这台机器自动完成，请确认可以接受。

### 通知（notify）

keep 在后台运行，条目被停用后，往往要等到某个操作失败才会发现。配置顶层的 `notify` 后，keep 会在这类事件发生时执行一条命令：

```yaml
notify:
  run: [osascript, -e, 'display notification (system attribute "AUTOFLOW_MESSAGE") with title "autoflow"']   # macOS
  # run: 'notify-send autoflow "$AUTOFLOW_MESSAGE"'                                                          # Linux 桌面
  # run: 'curl -fsS --max-time 10 --data-urlencode "text=$AUTOFLOW_MESSAGE" https://chat.example.com/hook'   # webhook
  on: [disabled, recovered]
```

| 事件 | 何时发送 |
|---|---|
| `disabled` | 条目被停用，需要你处理（凭据或配置问题，或者达到 `max_failures`）；不写 `on` 时只发这一种 |
| `failed` | 一次续期失败，退避之后还会重试 |
| `recovered` | 发过 `disabled` 或 `failed` 通知之后，条目恢复正常 |
| `renewed` | 会话续期成功（同时算作 `recovered` 时只发 `recovered`） |

- 事件内容通过环境变量传给命令：`AUTOFLOW_EVENT`、`AUTOFLOW_MESSAGE`（一行文字，可以直接显示）、`AUTOFLOW_ENTRY`（flow 加参数，和 `autoflow status` 里显示的一样）、`AUTOFLOW_FLOW`、`AUTOFLOW_STATUS`、`AUTOFLOW_REASON`、`AUTOFLOW_ERROR`（最近一次错误的首行）、`AUTOFLOW_FAILURES`、`AUTOFLOW_EXPIRES`（RFC 3339，未知时为空）。这些值特意不提供模板写法：错误文本来自其他程序，作为变量它只是数据，不会被当成 shell 代码执行。字符串形式的命令里要带引号写成 `"$AUTOFLOW_MESSAGE"`；`run` 本身可以用 `{{.vars.名字}}`。
- `autoflow keep --test-notify` 用 `AUTOFLOW_EVENT=test` 执行一次这条命令，不用弄坏一个会话就能确认通知能收到。
- 每个事件只在发生时发送一次：已停用的条目在后续轮次不会重复通知。命令要在 `timeout`（默认 30s）内结束；失败或超时只记日志，不影响条目状态（告警没发出去的话，之后也不会发 `recovered`）。命令的输出写进 keep 的日志。
- 一份配置只能定义一个 `notify`（配置目录里只能有一个文件写它）。`autoflow keep --once` 同样会发通知。

### 后台服务（launchd / systemd）

```bash
autoflow service print          # 只打印服务定义
autoflow service install        # 写入服务定义，并打印加载命令
autoflow service uninstall      # 打印卸载命令并删除文件
```

`install` 只写文件，不调用 `launchctl` 或 `systemctl`。服务定义里写入了当前的 `PATH`（服务管理器默认的 PATH 很精简，没有 tsh、cotp 等），以及配置和状态文件的绝对路径。异常退出时 60 秒后自动拉起。旧命令 `autoflow launchd ...` 仍可用，作为别名。

| | macOS | Linux |
|---|---|---|
| 文件 | `~/Library/LaunchAgents/io.github.fqix.autoflow.keep.plist` | `~/.config/systemd/user/autoflow-keep.service`（遵循 `$XDG_CONFIG_HOME`） |
| 加载 | `launchctl bootstrap gui/$(id -u) <plist>` | `systemctl --user daemon-reload && systemctl --user enable --now autoflow-keep.service` |
| 卸载 | `launchctl bootout gui/$(id -u)/io.github.fqix.autoflow.keep` | `systemctl --user disable --now autoflow-keep.service` |
| 日志 | `~/Library/Logs/autoflow/keep.log` | `journalctl --user -u autoflow-keep` |

Linux 上执行 `loginctl enable-linger $USER` 后，注销登录服务也会继续运行。

## 安全模型

- 秘密只在应答的那一刻才去取，通过 pty 写给子进程；不出现在命令行参数、环境变量、模板数据里。
- 发送过的值会从转发输出、错误信息里的输出尾部中替换为 `******`（包括终端回显，以及被拆在两次读取之间的情况）。
- `max` 默认 1；命中 `fail` 或超过 `max` 时立即中止，而且**不重试**；已经发送过秘密的交互步骤失败后也不重试：重试只会多消耗 OTP，增加锁号风险。
- OTP 防重放：同一个 cotp / totp secret 串行取值，并且不会发出与上一次相同的验证码（会等到下一个周期，最多 40 秒）。只在单个 autoflow 进程内有效，多个进程同时登录同一账号时仍可能冲突。
- `params.allow` / `allow_from` 限定参数取值，`ssh_direct` 防止凭据被交给配置之外的跳板；批量目标不能以 `-` 开头、不能包含空白，防止被当成命令行选项。
- 秘密和 TOTP 种子仍然保存在这台机器上（钥匙串 / Secret Service / cotp），第二因素的强度取决于这台机器本身的安全。

## License

MIT
