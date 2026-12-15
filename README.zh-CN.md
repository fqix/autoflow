# autoflow

**用 YAML 写下会出现的提示，autoflow 在 pty 里运行命令并替你回答。**

[![CI](https://github.com/fqix/autoflow/actions/workflows/ci.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/ci.yml)
[![Image](https://github.com/fqix/autoflow/actions/workflows/image.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/image.yml)
[![Release](https://img.shields.io/github/v/release/fqix/autoflow)](https://github.com/fqix/autoflow/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/fqix/autoflow)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[English](README.md) | 简体中文

配置驱动的终端自动化：用 YAML 声明「跑什么命令、遇到什么提示、回答什么」，autoflow 在伪终端（pty）里执行并自动应答。MFA 登录（Teleport、JumpServer）只是其中一类用法：接入新系统只改配置，不写 expect 脚本。

一个 flow 只需要一个文件。下面这个可以原样运行：

```yaml
# hello.yaml
secrets:
  token: {env: DEMO_TOKEN}          # 只写值从哪里来，不写值本身

flows:
  hello:
    steps:
      - interact:
          run: [sh, -c, 'printf "Token: "; read -r t; echo "token accepted"']
          answers:
            - {expect: 'Token: $', send: token}
          success: ['token accepted']
```

```console
$ DEMO_TOKEN=s3cret-demo autoflow run hello -c hello.yaml
▷ flow hello
⏳ 1/1 › interact sh -c ...
Token:
  ↳ answered secret token (1/1)
******
token accepted
✅ 1/1 › interact sh -c  0s
```

token 只在提示出现时才从来源读取，写进 pty，并在输出里打码。实际使用时它来自钥匙串、TOTP 账号或密码库，flow 还会带一个 `check`，会话仍然有效时就不再重新登录：见 [examples/](examples/README.md)。

## 目录

- [特性](#特性)
- [安装](#安装) · [快速开始](#快速开始)
- [配置参考](#配置参考) · [命令与退出码](#命令与退出码)
- 秘密：[OTP 账号管理](#otp-账号管理) · [密码](#密码) · [KeePass](#keepass)
- [编排进阶](#编排进阶) · [批量执行](#批量执行)
- [安全模型](#安全模型)
- [项目状态](#项目状态) · [参与贡献](#参与贡献) · [致谢](#致谢) · [License](#license)

## 特性

- **自动应答**：在 pty 里按正则匹配提示，从钥匙串、TOTP 账号、命令或环境变量取值作答。登录后可以把终端交还给你（`handoff`），也可以作为 ssh 的 `ProxyCommand`，让 ssh / scp / rsync / VS Code Remote-SSH 自动通过 MFA 堡垒机。
- **多步编排**：`run` / `interact` / `ensure` / `browser` 四种 step，支持 `when`、`retry`、`timeout`、`register`，按顺序或按依赖图（`needs`）执行；步骤之间用命名输出传值；失败时执行 `on_fail` 清理。
- **幂等**：flow 声明了 `check`，已满足就跳过。
- **批量**：`--targets` 对一组目标并发执行同一个 flow，给汇总表或 `--json`。
- **安全默认值**：秘密不进 argv、环境变量、模板和日志；同一提示默认只答 1 次，输错也不会锁号。

## 安装

支持 macOS 和 Linux，amd64 和 arm64（不支持 Windows，可以在 WSL2 里使用）：

```bash
curl -fsSL https://raw.githubusercontent.com/fqix/autoflow/main/install.sh | sh
```

脚本会下载最新 release、校验 sha256，然后把 `autoflow` 装到 `~/.local/bin`，不需要 sudo。选项写在 `sh -s --` 后面：

| 选项 | 含义 |
|---|---|
| `--version v0.1.0` | 指定版本（默认最新；也可用 `AUTOFLOW_VERSION`） |
| `--dir /usr/local/bin` | 安装目录（默认 `~/.local/bin`；也可用 `AUTOFLOW_INSTALL_DIR`） |
| `--from-source` | 不下载二进制，改用 `go install` 编译（需要 Go 1.27+） |
| `--uninstall` | 删除二进制；配置、状态和 OTP 账号都保留 |

装了 Go 1.27+ 也可以：`go install github.com/fqix/autoflow/cmd/autoflow@latest`。

### 容器

amd64 和 arm64 的镜像发布在 `ghcr.io/fqix/autoflow`：每次发版有 `:vX.Y.Z` 和 `:latest`，main 分支对应 `:main`。镜像里是 autoflow 二进制加 shell、`ssh` 和密钥库（gnome-keyring），以 uid 10001 运行，配置从 `/config` 读取。

```bash
docker run --rm -v "$PWD/flows":/config:ro -e VPN_SEED ghcr.io/fqix/autoflow run <flow>
# 使用密钥库：给一个密钥库密码，再挂一个卷保存密钥库
docker run --rm -it -v autoflow-keyring:/home/autoflow/.local/share/keyrings -e AUTOFLOW_KEYRING_PASSWORD ghcr.io/fqix/autoflow otp add vpn
docker build -t autoflow --build-arg VERSION=$(git describe --tags --always) .   # 或者自己构建；访问不了 proxy.golang.org 时加 --build-arg GOPROXY=direct
```

- 给了密钥库密码，密钥库才会启动：密码放在 `AUTOFLOW_KEYRING_PASSWORD` 里，或放在 `AUTOFLOW_KEYRING_PASSWORD_FILE` 指向的文件里。之后 `keychain`、`otp` 两种来源和 `autoflow otp` 的用法和 Linux 桌面上一样。这个密码用来解锁密钥库，第一次则用它创建；密码不对时以退出码 2 退出。不挂卷的话，密钥库随容器一起消失。
- 卷里的内容只靠这个密码保护：能带着它启动容器的人，都能读出里面存的东西。[主密钥](#主密钥)仍然可以在此之上加密 OTP 账号。
- 不给密钥库密码就没有密钥库：秘密用 `env` 或 `command` 来源，验证码用 `totp` 来源。OTP 账号和密码也可以放在卷上的一个[存储文件](#存储文件)里，它需要主密钥，但不需要密钥库：`-e AUTOFLOW_STORE_FILE=/store/autoflow.json -e AUTOFLOW_OTP_KEY -v autoflow-store:/store`。
- `keepass` 来源需要把数据库放在卷上（`-e AUTOFLOW_KEEPASS_FILE=/store/secrets.kdbx -v autoflow-store:/store`），口令通过 `keepass.key` 提供，例如 `env` 来源；`autoflow keepass init` 可以直接在那里建库。
- 没有 Chromium，也没有二维码识别工具，所以不能用 browser step 和 `--qr`。含 `handoff` 的 flow 要用 `docker run -it`。
- 挂载进去的文件要让 uid 10001 读得到。

### 平台支持

| 功能 | macOS | Linux |
|---|---|---|
| pty 引擎、编排、批量 | 内置 | 内置 |
| `keychain` 来源、`autoflow otp` 和 `autoflow pass` 的存储 | 登录钥匙串，通过 `security` | Secret Service，通过 `secret-tool`（libsecret-tools；GNOME Keyring、KWallet、KeePassXC 均可） |
| `otp add --qr <图片>` | CoreImage，无需安装 | `zbarimg`（zbar-tools） |
| `otp add --qr clipboard` | 内置 | `wl-paste`（Wayland）或 `xclip`（X11），加 `zbarimg` |
| `otp add --qr screen` | `screencapture` | `grim` + `slurp`、`gnome-screenshot`、`spectacle` 或 ImageMagick `import`，加 `zbarimg` |
| `browser` step（网页登录） | `autoflow browser install`（Playwright 驱动 + Chromium） | 同左，另可加 `--with-deps` 安装 Chromium 依赖的系统库 |
| `keepass` 来源、`autoflow keepass` | 内置，不需要 KeePass 程序 | 内置，不需要 KeePass 程序 |

无桌面的 Linux 服务器需要自己启动 Secret Service，例如在 `dbus-run-session` 里执行 `gnome-keyring-daemon --unlock`。

## 快速开始

```bash
mkdir -p ~/.config/autoflow
cp examples/vpn-openconnect.yaml ~/.config/autoflow/10-vpn.yaml   # 按本机环境修改
autoflow lint                       # 校验配置
autoflow secrets check              # 逐个验证秘密来源可用（只显示长度）
autoflow run vpn --dry-run          # 看执行计划：会跑 guard 和 check，不取秘密、不执行 step
autoflow run vpn                    # 执行；已连接时直接跳过
```

更多示例见 [examples/](examples/README.md)。配置路径是 `$AUTOFLOW_CONFIG`，否则 `~/.config/autoflow`：可以是单个文件，也可以是目录，目录下的 `*.yaml` / `*.yml` 会合并（重名报错）。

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
  tpw:  {pass: {name: teleport}}                         # 由 autoflow pass 管理的密码（见「密码」）
  kp:   {keepass: {entry: work/vpn, field: UserName}}    # KeePass 数据库里的条目：Password、某个字段，或加 otp: true 取验证码（见「KeePass」）

otp_key: tok                  # 可选：提供 OTP 主密钥的 secret（见「主密钥」）；不写就什么都不读
keepass: {file: ~/secrets.kdbx, key: pw}   # 可选：keepass 来源使用的 KeePass 数据库，以及保存其口令的 secret（见「KeePass」）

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
            expires: 'Valid until:\s+(.+?) \[',   # 可选：第 1 组是到期时间，autoflow check 会显示
            expires_in: 'valid for (\S+?)\]'}      # 可选：第 1 组是剩余时长（Go 时长格式）
    steps:
      - name: 可选的显示名
        run: "shell 命令"          # 字符串经 /bin/sh -c；数组直接 exec（推荐，免转义）
        register: out              # 之后可用 {{.reg.out.out}} / {{.reg.out.rc}}
        when: 'reg.x.out contains "y"'      # 表达式，为真才执行（见「条件」）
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
          answers:                 # send（secret 名）/ text（字面量）/ send_reg（register 名）三选一；配了 success 时可以不写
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
```

模板是 Go `text/template`，引用不存在的 key 会报错。可用数据：`.vars`、`.params`、`.reg`、`.steps`、`.fail`（仅 `on_fail`）和 `.pass`（已保存登录的用户名和网址，见[密码](#密码)）。可用函数：`env`、`contains`、`hasPrefix`、`hasSuffix`、`trim`、`lower`、`upper`，以及 `quote`（生成 shell 单引号字面量，在字符串形式的命令里拼接参数时使用）。

字符串形式的命令（`run`、`interact.run`、`check.run`、`on_fail` 里的同类字段，以及 `command` 秘密来源）运行时仍用 `/bin/sh -c`，但 `autoflow lint` 会先按 bash 语法解析，报错带行号和列号。解析前每个 `{{...}}` 会换成等长的占位词，所以靠模板生成 shell 语法本身（不成对的引号、`fi` 等）也会报错，这类命令请改用数组形式。

## 命令与退出码

| 命令 | 说明 |
|---|---|
| `autoflow list` | 列出 flow、参数和 inventory 分组 |
| `autoflow lint` | 校验引用、正则、模板、`when` 表达式、shell 语法、参数约束和循环依赖 |
| `autoflow check <flow> [-p k=v]` | 只执行 check：满足退出 0，不满足退出 1；check 配了 `expires` / `expires_in` 时显示会话到期时间 |
| `autoflow run <flow> [-p k=v] [--dry-run] [--force]` | 执行；`--force` 忽略顶层 check |
| `autoflow secrets check [name...]` | 验证秘密来源，只显示来源和长度 |
| `autoflow proxy <flow> [-p k=v] [-v]` | 作为 ssh ProxyCommand 运行，见下文 |
| `autoflow browser install \| status` | 下载 / 检查 `browser` step 使用的 Chromium |
| `autoflow otp ...` | 管理 TOTP 账号及其主密钥，见下文 |
| `autoflow pass ...` | 管理密码；导出 / 导入密码和 TOTP 账号，见下文 |
| `autoflow keepass ...` | 建 KeePass 数据库、写条目、把 autoflow 的条目或配置里的 secret 复制进去，以及把条目导出给 `autoflow pass import`，见 [KeePass](#keepass) |
| `autoflow completion bash \| zsh \| fish \| powershell` | 输出 shell 补全脚本 |

退出码：`0` 成功，`1` 失败，`2` 用法或配置错误，`3` 同一提示超过 `max`，`4` 命中 `fail`，`124` 超时。

每个命令和子命令都支持 `--help`，列出它接受的选项；给了命令不用的选项会报错。选项写在子命令之后（`autoflow otp list --json`），可以放在位置参数后面。长选项用两个横线（`--dry-run`）；`-c`、`-p`、`-v` 分别是 `--config`、`--param`、`--verbose` 的短写。

### Shell 补全

```bash
eval "$(autoflow completion bash)"                                    # bash：写进 ~/.bashrc
source <(autoflow completion zsh)                                     # zsh：写进 ~/.zshrc，放在 compinit 之后
autoflow completion fish > ~/.config/fish/completions/autoflow.fish   # fish：执行一次
```

按 Tab 可以补全子命令、选项、flow 名、`-p` 的参数名和取值、`--targets` 以及 secret 名，名字取自当前使用的配置（命令行前面的 `-c <路径>` 会生效）。同一行里的 `AUTOFLOW_CONFIG=...` 前缀不会被看到：请先 export，或改用 `-c`。补全脚本由 cobra 生成（各 shell 的细节见 `autoflow completion <shell> --help`）；升级后，保存成文件的脚本需要重新生成。

### Alfred（macOS）

`contrib/alfred` 是一个 [Alfred](https://www.alfredapp.com/) workflow（需要 Powerpack）。在仓库克隆里构建，打开生成的文件即可导入：

```bash
contrib/alfred/build.sh            # 生成 dist/autoflow.alfredworkflow
open dist/autoflow.alfredworkflow
```

| 关键字 | 列出 | 回车 |
|---|---|---|
| `af` | flow 及其 `desc` | 执行 `autoflow run <flow>`；带 `check` 的 flow 上，⌘ 回车只跑 check（`autoflow check`），⌥ 回车忽略 check（`autoflow run --force`） |
| `otp` | 名字、issuer 或账号包含所输入词的 OTP 账号 | 复制 `autoflow otp code <name>` 的结果；⌃ 回车删除账号（`otp rm`），先弹框确认 |
| `otp add <name>` | 添加账号的几种方式 | `autoflow otp add <name>`：从屏幕上的二维码（`--qr screen`）、剪贴板里的二维码图片（`--qr clipboard`），或在对话框里输入 otpauth:// 链接或 Base32 seed |
| `pw` | 存有密码的登录项 | 复制 `autoflow pass show <name>` 的结果；⌃ 回车删除密码（`pass rm`），先弹框确认 |
| `pw add <name> [user] [URL]` | 添加密码的几种方式 | `autoflow pass add`，密码在对话框里输两遍；或 `autoflow pass gen`，生成的密码会被复制 |

workflow 用通知告诉你每个操作的结果（`af` 开始时也会弹一条）：结果和最后一行输出（失败时取最后一行 `❌`），完整输出追加到 `~/Library/Logs/autoflow-alfred.log`。验证码和密码经管道从 autoflow 直接写进剪贴板，并标记为 concealed 和 transient（nspasteboard.org），剪贴板历史（包括 Alfred 自己的）会跳过它；30 秒后清空，期间复制过别的内容则不清。在对话框里输入的密码或 seed 经 stdin 交给 autoflow，不作为命令行参数。图标的源文件是 `contrib/alfred/icons/*.svg`，`build.sh` 用 AppKit 渲染成 PNG。Alfred 启动 workflow 时没有终端，也不读 shell 配置：

- `autoflow` 以及 flow 里调用的命令，在 `~/.local/bin`、`~/go/bin`、`/opt/homebrew/bin`、`/usr/local/bin` 和系统目录里查找；
- shell 里 export 的变量（`AUTOFLOW_CONFIG`、`AUTOFLOW_OTP_KEY_FILE`、`AUTOFLOW_STORE_FILE` 等）看不到：在 Alfred 里把它们设为这个 workflow 的环境变量；
- 通知由 osascript 发出（Alfred 自己的通知在有些 macOS 上到不了通知中心），所以 macOS 把它们算在"脚本编辑器"名下：请在系统设置里允许它的通知；
- 无法在终端上提问，所以主密钥要通过 `otp_key`、KeePass 口令要通过 `keepass.key` 提供；带 `handoff` 的 flow，以及参数没有默认值的 flow，请在终端里运行。

## OTP 账号管理

autoflow 把 TOTP 账号存在系统密钥库里（service `autoflow-otp`），cotp 不再是必需的。在 flow 里这样引用：`secrets: {x: {otp: {name: teleport}}}`。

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

- `add` 从不回显的终端、管道或二维码读取密钥，不接受写在参数里；保存后会显示当前验证码，方便和手机核对。`--qr` 只接受一个账号：普通的 `otpauth://` 二维码，或只含一个账号的 Google Authenticator 导出二维码。macOS 上 `--qr screen` 需要给终端开启「屏幕录制」权限。
- `import --qr` 把图片里的账号全部导入：Google Authenticator 的导出二维码（转移账号 → 导出账号）和普通二维码都可以。账号多时导出会拆成多个二维码，逐个导入即可。账号按签发方命名（`github`），名字被占用时用「签发方-账号」（`github-alice`）。已经存过的账号沿用原名并保持不动，加 `--force` 才覆盖，所以重复导入是安全的。`--issuer <glob>` 筛选，`--dry-run` 预览；HOTP 和 MD5 会跳过。
- `import-cotp` 以同样的规则迁移 cotp 里的账号（主密码取自密钥库，`--cotp-master`，默认 `cotp-master`）。
- `list` 不读取密钥。`list --codes` 和 `code` 会把验证码输出到 stdout，只在自己的终端里用。
- `--keychain <路径>`（macOS）指定默认钥匙串以外的钥匙串文件。

### 主密钥

默认情况下，账号以明文 `otpauth://` 链接存放，任何以你身份运行的进程都能不经询问地从密钥库里读出来。启用主密钥后密钥库里只有密文（AES-256-GCM，每个账号一把派生密钥），所有 `otp` 命令和用到账号的 flow 都需要主密钥。

```bash
autoflow otp key new | pass insert -m autoflow/otp-key                            # 生成新密钥，只显示一次；存进密码管理器
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate --dry-run # 预览哪些账号会被加密
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate           # 加密全部账号，并记录密钥标识
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow run teleport              # 此后：按次为这一条命令提供密钥
autoflow otp key status                                                           # 是否已保护、手头的密钥是否正确
AUTOFLOW_OTP_KEY=$(pass show old) AUTOFLOW_OTP_KEY_NEW=$(pass show new) autoflow otp key rotate
```

- **密钥的来源**，按顺序：`AUTOFLOW_OTP_KEY`；`AUTOFLOW_OTP_KEY_FILE` 指向的文件（不能被同组或其他用户读取）；配置里 `otp_key` 指定的 secret（写了才读）；终端提示（不回显，1 分钟没输入就报错；即将成为密钥库密钥的那一把要输入两次）。autoflow 自己从不保存密钥。
- 取密钥发生在 flow 开始之前，不会卡在登录中途。既没有密钥也没有终端时（CI、后台服务），命令以退出码 2 退出，什么都不执行。不发送 OTP 的 flow、`--dry-run` 和 `otp key status` 不需要密钥。
- 像上面那样按次提供密钥，不要在 shell 配置里 `export`。autoflow 会把 `AUTOFLOW_OTP_KEY` 从它启动的所有程序的环境里去掉，但同一用户的其他进程仍能看到 autoflow 自己启动时的环境（`ps eww`）；用文件方式可以避开。
- 密钥不对时会明确报错；把一个账号的密文拷到另一个账号下也解不开。签发方和账号名仍以明文放在条目旁边。
- `rotate` 用 `AUTOFLOW_OTP_KEY_NEW`（或 `_NEW_FILE`）里的新密钥重新加密，中断后可以重新执行。没有恢复成明文的办法，也无法找回：密钥一丢，所有账号都要重新绑定。
- 从未迁移过的密钥库不需要密钥，照常工作。

不想每次输入密钥，可以用顶层的 `otp_key` 指定一个保存它的 secret（`keychain`、`keepass`、`command`、`env` 来源都可以）。不写就什么都不读；`otp` 系列命令会为这一个设置读取配置（`-c`）：

```yaml
secrets:
  otp-master: {keychain: {service: autoflow, account: AUTOFLOW_OTP_KEY}}   # 或 {command: "pass show autoflow/otp-key"}
otp_key: otp-master
```

```bash
security add-generic-password -s autoflow -a AUTOFLOW_OTP_KEY -w                                # macOS：会提示输入值
secret-tool store --label 'autoflow OTP master key' service autoflow account AUTOFLOW_OTP_KEY   # Linux：会提示输入值
```

`otp_key` 是为了方便，不是一道防线：这样添加的钥匙串条目不经询问就能读到，任何以你身份运行的进程又都能拿到验证码了，剩下的好处只是种子不再以明文存放。每次都要你确认的来源才能保住保护效果：macOS 上创建条目时加 `-T ""`（之后每次读取都会要求输入钥匙串密码，选「允许」，不要选「始终允许」），Linux 上用 `command` 来源接一个会询问的密码管理器。

### 存储文件

在没有钥匙串、也没有 Secret Service 的机器上（容器、没有桌面会话的服务器），用 `AUTOFLOW_STORE_FILE` 指定一个文件：OTP 账号和密码就存在这个文件里。

```bash
export AUTOFLOW_STORE_FILE=~/.local/share/autoflow/store.json
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp add teleport      # 第一次写入时记录主密钥
autoflow otp key status                                                        # 显示正在使用哪个文件
autoflow pass export --out backup.json                                         # 在有钥匙串的机器上：导出密文……
AUTOFLOW_STORE_FILE=store.json AUTOFLOW_OTP_KEY=... autoflow pass import backup.json   # ……导入到用同一把主密钥的存储文件
```

- 文件里只放密文。没有[主密钥](#主密钥)时什么都不会写入；第一次写入会记录这个文件属于哪一把密钥（在终端里运行而没有给密钥时，这条命令会询问，要输入两遍），之后的每条命令都需要它，和受保护的密钥库一样。
- 文件以 0600 权限写入，一步替换，并且加锁，所以两个 autoflow 进程不会互相覆盖对方的条目。名字、签发方、用户名和 URL 在文件里是明文，和它们在密钥库条目旁边时一样。
- 只有 `otp`、`pass` 两种来源以及 `autoflow otp` / `autoflow pass` 命令使用它。`keychain` 来源仍然读系统密钥库；它也不能和 `--keychain` 同时使用；配置里给 `otp` 或 `pass` 条目写的 `keychain:` 不会被用到，autoflow 会提示这一点。

## 密码

`autoflow pass` 把密码和 OTP 账号放在同一个密钥库里，用同一把[主密钥](#主密钥)保护。同名的密码和 OTP 账号视为同一个登录。和 OTP 账号不同，密码从不以明文存放：没有启用主密钥的密钥库不接受密码（先 `autoflow otp key new`，再 `autoflow otp key migrate`）。

```bash
autoflow pass add teleport --user alice --url https://tp.example.com   # 不回显地输入两次；或：pbpaste | autoflow pass add teleport
autoflow pass gen vpn --length 32 --no-symbols     # 生成随机密码并保存，只显示一次（默认 24 个字符）
autoflow pass list                                 # 名字、用户名、网址，以及是否存了密码 / OTP 账号
autoflow pass show teleport                        # 把密码输出到 stdout
autoflow pass edit teleport --user bob             # 改用户名或网址，密码不变
autoflow pass rm teleport --yes                    # 删除密码；OTP 账号保留（用 autoflow otp rm 删）
autoflow pass export --out backup.json             # 把密码和 OTP 账号导出成 JSON，仍是密文（文件权限 0600）
autoflow pass export teleport --plain              # 导出明文，用于迁到别的工具
autoflow pass import backup.json --dry-run         # 预览；去掉 --dry-run 才写入，已有的条目保持不动，加 --force 才覆盖
```

```yaml
secrets:
  tp_pw:  {pass: {name: teleport}}
  tp_otp: {otp:  {name: teleport}}
flows:
  teleport:
    steps:
      - interact:
          run: [tsh, login, "--user={{.pass.teleport.user}}"]
          answers:
            - {expect: 'Enter password', send: tp_pw}
            - {expect: 'Enter an OTP code', send: tp_otp}
```

- 模板用 `{{.pass.<名字>.user}}` 和 `{{.pass.<名字>.url}}` 读取条目的用户名和网址（名字里有 `.` 或 `-` 时写 `{{(index .pass "my-login").user}}`）。名字必须直接写出来，不能是算出来的，这样 flow 用到的条目在第一个 step 之前就会查好；条目不存在，或条目没有填模板要读的字段，都是用法错误（退出码 2），这个 flow 的 step 一个都不会执行。字段只有 `user` 和 `url`，写别的 lint 会报错。允许为空的字段用 `{{index .pass.<名字> "url"}}` 读取，没填时得到空字符串。密码不是字段：它只能通过 `send` 离开密钥库。
- 用户名和网址以明文放在条目旁边，读取不需要主密钥，所以 `--dry-run` 能显示它们。主密钥只保护密码。
- 密文导出里是密钥库中原样的值：只有同一把主密钥能解开，而且只能用原来的名字。`--plain` 会解密，这个文件要当作密码本身来保管。导入时一律按目标密钥库自己的主密钥重新保存。
- `autoflow otp key rotate` 会把密码和账号一起重新加密，`otp key status` 会统计密码数量。

## KeePass

`keepass` 来源读取 KeePass 数据库（`.kdbx` 文件）里的条目，这是 KeePassXC、KeePass 以及手机上各种 KeePass 应用使用的格式。autoflow 在进程内读写它（[gokeepasslib](https://github.com/tobischo/gokeepasslib)），不需要别的程序：`autoflow keepass` 新建数据库、写条目，KeePassXC 打开的是同一个文件。

```bash
autoflow keepass init                                   # 新建 KDBX 4 数据库，口令输入两次
autoflow keepass set work/vpn                           # 写密码，输入两次
autoflow keepass set work/vpn --field UserName --force  # 写别的字段；值从终端输入或管道读，不走命令行参数
pbpaste | autoflow keepass set work/vpn --field otp --force   # 写 otp: true 要读的 otpauth:// 链接，即 KeePassXC 的 otp 字段
autoflow keepass import --all --prefix autoflow/        # 复制 autoflow pass / otp 的全部条目（先加 --dry-run 看看）
autoflow keepass import --secret vpn_pw=work/vpn --secret vpn_seed=work/vpn#otp  # 复制配置里 keychain、command 或 env 来源的 secret
autoflow keepass export --all --prefix autoflow/ --out ~/kp.json   # 把条目导出成 `autoflow pass import` 能读的文件
autoflow keepass ls                                     # 列出条目路径
```

```yaml
keepass:
  file: ~/Sync/secrets.kdbx                  # 可选：不写时取 $AUTOFLOW_KEEPASS_FILE，再不行用 ~/.local/share/autoflow/secrets.kdbx
  key: keepass-pw                            # 保存口令的 secret（keychain、command 或 env 来源）
  key_file: ~/.config/autoflow/keepass.key   # 可选：KeePass 密钥文件，和口令一起用
secrets:
  keepass-pw: {keychain: {service: autoflow, account: keepass}}
  vpn_pw:     {keepass: {entry: work/vpn}}                   # 条目的 Password
  vpn_user:   {keepass: {entry: work/vpn, field: UserName}}  # 别的字段，用 KeePass 的字段名
  vpn_otp:    {keepass: {entry: work/vpn, otp: true}}        # 用条目 otp 字段里的种子算出的 TOTP 验证码
  otp-master: {keepass: {entry: autoflow/otp-key}}           # OTP 主密钥也可以放在 KeePass 里
otp_key: otp-master
```

- 条目用它在根分组下的路径来指定：分组和标题之间用 `/` 分隔，和 `autoflow keepass ls`、`keepassxc-cli` 显示的一致。字段用 KeePass 的字段名（`Title`、`UserName`、`Password`、`URL`、`Notes`），也可以是自定义字段；字段不存在会报错，两个条目路径相同也会报错。
- 口令取自 `keepass.key` 指定的 secret（`keychain`、`command` 或 `env` 来源）；没配置时在 flow 开始前于终端询问（不回显，等 1 分钟）。数据库会立即解密，所以口令或密钥文件不对时以退出码 2 停止，什么都不会发送；既没有 `keepass.key` 也没有终端时直接报错。一次运行只解密一次文件（`autoflow keepass init` 建的库，密钥派生约需半秒），并且只保留配置里 `keepass` 来源用到的条目。
- 加了 `otp: true` 时，种子取自 `otp` 字段（KeePassXC 存放的位置），或者指定的 `field`：可以是 `otpauth://totp/` 链接，也可以是裸 base32 种子。验证码由 autoflow 计算，和其他验证码来源一样，同一个码不会发送两次。
- `autoflow keepass init` 新建 KDBX 4 数据库（Argon2d、64 MiB，按本机约半秒调整轮数；加密算法 ChaCha20），用口令加密；配置里写了 `keepass.key_file` 时同时用这个密钥文件（文件必须已经存在）。已有的文件不会被改动。
- autoflow 能打开密钥派生为 Argon2d 或 AES-KDF 的 KDBX 3.1 和 KDBX 4 数据库，打不开使用 Argon2id 的（KeePassXC 提供这个选项）：请在 KeePassXC 的数据库安全设置里改成 Argon2d。它只写 KDBX 4 数据库；KDBX 3.1 的库只能读，用 KeePassXC 另存为 KDBX 4 后才能写。端到端测试会用 KeePassXC 2.7（`keepassxc-cli`）双向检查兼容性。
- `set` 和 `import` 只有加 `--force` 才会修改已有条目：修改前的状态放进它的历史记录（和在 KeePassXC 里编辑一样），其他字段保持不变。除 `Title`、`UserName`、`URL`、`Notes` 以外的字段都以受保护方式存储。文件在旁边的锁文件保护下原子替换；如果期间被其他程序改过（比如 KeePassXC 保存了它），就什么都不写：请先在那边关掉数据库再重试。`import` 要么写入全部条目，要么一条都不写。
- `autoflow keepass export` 是反方向：按 `autoflow pass export` 的格式写出条目（除非加 `--plain`，否则用 OTP 主密钥加密），`autoflow pass import` 可以从文件或管道读取（`autoflow keepass export teleport | autoflow pass import -`）。条目的 Password、UserName、URL 成为一个密码条目，`otp` 字段成为同名的 OTP 账号；Notes、其他字段、附件和历史记录在导出格式里没有位置，会在 stderr 列出被略过的字段名。`--prefix` 去掉分组路径前缀，和 `import --prefix` 相反；autoflow 存储放不下的条目名（带 `/` 的路径）会让整个导出在写出任何东西之前停止。要备份数据库本身，直接复制 `.kdbx` 文件即可，它本身就是加密的。
- `--dry-run` 什么都不读；`autoflow keepass import --dry-run` 会解锁数据库以判断哪些条目已存在，但不读取要复制的 secret。`autoflow secrets check <名字>` 会解密，但只显示长度。gokeepasslib 把口令和值保存为 Go 字符串，无法清零；autoflow 会清零自己的那份副本。
- 从 gopass 迁移：`gopass` 来源、`gopass_key` 和 `autoflow gopass` 在 v0.10.0 之后已移除。有 `gopass` 命令的话，用 `command` 来源读出每个条目（密码用 `{command: "gopass show -o teleport"}`，otpauth:// 链接用 `{command: "gopass show teleport otpauth"}`），用 `autoflow keepass import --secret <secret>=<条目> --secret <secret>=<条目>#otp` 复制过去，用 `autoflow secrets check` 核对，再把各个 secret 改成 `keepass` 来源。

## 编排进阶

### 条件（when）

```yaml
  - run: [kubectl, cordon, "{{.params.node}}"]
    when: 'params.node != "" && reg.nodes.out contains "NotReady"'
  - run: [./rollback.sh]
    when: 'steps.deploy.outcome == "failure" || reg.probe.rc != 0'
```

- `when` 是 [expr](https://expr-lang.org) 表达式，不是模板。结果为 `true` 才执行该步骤；结果不是布尔值的表达式过不了 lint，所以要写成显式比较：`params.host != ""`，而不是 `params.host`。
- 可读取 `vars.<名>`、`params.<名>`、`reg.<名>.rc` / `.out`、`steps.<id>.outcome` / `.rc` / `.outputs.<键>`，在 `on_fail` 里还有 `fail.step` / `fail.error`。id 带 `-` 时写成 `steps["my-id"]`。名字必须直接写出、不能计算得出，这样 lint 才知道步骤依赖哪些步骤和 register：不存在的名字会报错；在依赖图里，`when` 读到的步骤必须在 `needs` 里。
- 读不到任何秘密：sensitive register 的输出、敏感输出、密码条目都读不到。
- 读取一个没有执行的步骤的 register 会报错，而不是当成 `rc == 0`。
- `--dry-run` 会计算只读 `vars` 和 `params` 的 `when`；读了 `reg` 或 `steps` 的显示 ❓。
- 运算符包括 `== != < <= > >=`、`&& || !`（或 `and or not`）、`contains`、`startsWith`、`endsWith`、`matches`（正则）和 `in`。

### 失败清理（on_fail）

- 任一 step 失败（重试用尽之后）或执行完 check 仍不满足时，按顺序执行 `on_fail`；Ctrl-C 之后也会执行。
- 模板里可用 `{{.fail.step}}`、`{{.fail.error}}` 和之前登记的 `.reg`；`when` 里写成 `fail.step`、`fail.error`。
- 清理步骤失败只记一行 🟡，继续下一步；flow 返回的仍是原来的错误。

### 环境变量与工作目录（env / cwd）

```yaml
steps:
  - run: [kubectl, get, nodes]
    env: {KUBECONFIG: "{{.vars.kubeconfig}}", HTTPS_PROXY: ""}
  - run: [make, "image-{{.params.arch}}"]
    cwd: "~/src/{{.params.repo}}"
```

- `env` 和 `cwd` 只作用于所在的这一个 `run` 或 `interact` 步骤。程序拿到的是 autoflow 的环境再加上 `env`；值为空就是把变量设成空。
- 值是模板，拿不到秘密；不要把凭据放进 `env`。
- `cwd` 可以用 `~/` 开头；目录不存在时这一步失败。`AUTOFLOW_OUTPUT` 是保留名字。

### 敏感输出（sensitive + send_reg）

- 带 `register` 的 `run` 加上 `sensitive: true`，输出只保存在内存里：不转发、不进日志，模板里也不能引用。
- 它只能用 `send_reg` 发送给提示，适合「先用命令取一次性 token，再交给交互式登录」。

### 步骤间传值（outputs）

`register` 保存步骤的整段输出；命名输出只传你挑出来的值，做法同 GitHub Actions 的 `$GITHUB_OUTPUT`。带 `id` 的 `run` 或 `interact` 步骤把行追加到 `$AUTOFLOW_OUTPUT`，并声明这些键：

```yaml
steps:
  - id: resolve
    run: |
      echo "digest=$(crane digest ghcr.io/example/web:1.4)" >> "$AUTOFLOW_OUTPUT"
      printf 'notes<<EOF\nline 1\nline 2\nEOF\n' >> "$AUTOFLOW_OUTPUT"
    outputs: [digest, notes]
  - run: [kubectl, set, image, deploy/web, "web=ghcr.io/example/web@{{.steps.resolve.outputs.digest}}"]
```

- 格式：每行 `key=value`；多行值用 `key<<分隔符` ... `分隔符`。
- `{{.steps.<id>.outcome}}`（`when` 里写 `steps.<id>.outcome`）是 `success`、`failure`、`cancelled` 或 `skipped`，`.rc` 是退出码，`when` 和 `on_fail` 可以据此对前面任意步骤做分支。
- 声明了却没写出的输出会让该步骤失败。`sensitive_outputs: [键]` 的值不进模板和日志，用 `send_reg: <id>.<键>` 发送。
- lint 会检查每个 `{{.steps...}}` 引用，以及 `when` 里读取的每个 `steps...`。示例见 [examples/outputs.yaml](examples/outputs.yaml)。

### 依赖图（needs）

给 step 加 `id`，用 `needs` 列出它依赖哪些步骤：flow 就按依赖图执行，互不依赖的步骤并行（上限 `max_parallel`，默认 4）。

```yaml
flows:
  release-preflight:
    max_parallel: 3
    steps:
      - {id: cluster-a, run: [kubectl, --context, kind-a, get, nodes], register: nodes_a}
      - {id: cluster-b, run: [kubectl, --context, kind-b, get, nodes], register: nodes_b}
      - {id: summary, needs: [cluster-a, cluster-b], run: [sh, -c, 'echo "$1 / $2"', sh, "{{.reg.nodes_a.rc}}", "{{.reg.nodes_b.rc}}"]}
```

- 出现第一个失败时取消其他正在运行的步骤，不再启动新步骤，然后执行 `on_fail`。设了 `ignore_error` 的失败、被 `when` 跳过的步骤，下游照常执行。
- 一个步骤只能读取它依赖的步骤的 register 和输出；lint 会拒绝其余引用，也会拒绝成环、重复 id，以及依赖图里的 handoff / proxy 步骤。
- 执行前会打印依赖图，输出的每一行带步骤 id 前缀。示例见 [examples/dag.yaml](examples/dag.yaml)。

### 交还终端（handoff）

- interact 加上 `handoff: true`：命中 `success` 规则后（没配时，每条应答都用过一次后），把终端交还给你，例如自动过完 OTP 后直接进入远程 shell。
- 配了 `success` 规则的 interact 可以完全不写 `answers`：它启动程序，规则一出现就继续往下，或者把终端交还给你。适合需要终端、也需要人参与的程序，比如最后要粘贴验证码的登录。
- 交还后按键原样透传，不再自动应答、不再检查 `fail`、不再有超时；程序的退出码也不再算作失败。
- 只能在交互式终端里用，不能批量执行，一次运行最多一个 handoff。
- 如果提示可能根本不出现（ssh 复用了 ControlMaster 连接），加一条 `success` 规则（例如匹配 shell 提示符），否则会一直等到超时。

### 浏览器登录（browser step）

对于你自己运维的 Web 系统（内部 Grafana、带 TOTP 的 SSO 页面），`browser` step 通过 [Playwright](https://playwright.dev) 驱动无界面的 Chromium，用的秘密和 `interact` 一样。浏览器只需安装一次：`autoflow browser install`（约 800 MB；Linux 上加 `--with-deps` 安装系统库）。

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

- 动作：`goto`、`fill`（`text` / `send` / `send_reg` / `from`）、`click`、`press`、`select`（选下拉框的选项，按 `value` 或按 `label`）、`read`、`wait_for`（选择器）、`wait_url`（正则）、`frame`、`window`。选择器是 Playwright 选择器。
- `read: {selector: ..., as: 名字}` 读出元素的文字（表单字段则是它的值），起个名字存下来；加上 `match: 正则` 时只保留第一个分组。同一步骤里后面的 `fill` 用 `from: 名字` 把它填进去；步骤带 `id` 并在 `outputs` 或 `sensitive_outputs` 里列出这个名字时，后面的步骤也能用。读到的值不进日志，填过它的步骤不会重试。
- `frame: <选择器>` 让之后的动作在这个 iframe 里执行，再写一个 `frame` 就在它里面继续往里找；`frame: ''` 回到页面本身。`window: new` 等待一个动作还没进去过的窗口并切过去（有好几个时取最先打开的那个）；页面同时打开好几个窗口时用 `window: {url: 正则}` 按地址选；`window: main` 切回最初的窗口。
- 动作旁边写 `if: {read: 名字, match: 正则}`，只有读到的那个值匹配时这个动作才执行：页面从几个问题里随机问一个时，可以给出对应的答案。
- 每个动作之后都会用 `fail` 匹配页面文字：密码错误或出现人机验证时立即中止（退出码 4），不重试。
- 配了 `state` 时，会话保存到 `~/.local/state/autoflow/browser/<state>.json`（权限 0600，要当密码对待），`check.browser` 会复用它（打开 `goto`，停在 `expect_url` 上和 / 或出现 `expect_selector` 即通过），只有会话失效才重新登录。`state` 可以用模板，例如 `web-{{.params.host}}`。
- `headed: true` 打开可见窗口，用于调试。
- Google、GitHub 这类公共登录会拦截自动化浏览器，这些场景请用 token。示例：[authentication-test.yaml](examples/authentication-test.yaml) 对着一个公开练习站可以直接运行；[github.yaml](examples/github.yaml) 用 token 登录。

### ssh ProxyCommand（autoflow proxy）

`autoflow proxy` 充当 ssh 的 `ProxyCommand`：自动应答堡垒机的提示，然后透传数据流，让 ssh、scp、rsync、git 和 VS Code Remote-SSH 不用手动输入就能经过 MFA 堡垒机。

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

- 收到目标主机的 SSH banner 即视为登录完成：此后不再匹配应答和 `fail`，超时也不再生效，长连接不会被切断。
- 登录成功时 autoflow 不输出任何内容；加 `-v` 可以在 stderr 看日志。
- 并发连接逐个登录；状态目录（`~/.local/state/autoflow`，或 `--state-dir`）里的 OTP 账本保证两个进程不会发送同一个验证码。
- 加上 `guards: [{ssh_direct: bastion}]`，确保密码只发给直连的堡垒机；给堡垒机配 `ControlMaster auto` / `ControlPersist`，后续连接就不需要 OTP。
- proxy step 必须是 flow 的最后一步；flow 不能有顶层 `check`，不能用 handoff，不能批量执行，也不能用 `autoflow run` 执行。示例见 [examples/ssh-proxycommand.yaml](examples/ssh-proxycommand.yaml)。

## 批量执行

```bash
autoflow run kube-nodes --targets dev                 # 展开 inventory 分组 dev
autoflow run kube-nodes --targets dev,prod-cluster --parallel 8 --fail-fast
autoflow check kube-api --targets dev --json          # 批量 check，结果 JSON 输出到 stdout
```

| 选项 | 说明 |
|---|---|
| `--targets` | 逗号分隔的 inventory 分组名（展开为成员）或单个目标 |
| `--target-param` | 目标代入哪个参数；flow 只有一个参数时可省略 |
| `--parallel` | 并发数，默认 4 |
| `--fail-fast` | 出现失败后不再启动新目标 |
| `--json` | 汇总以 JSON 输出；命令输出在 `results[].output` 里 |

- 所有目标先统一校验，有一个不合法就退出 2，任何目标都不会执行。
- 输出带 `[目标] ` 前缀。状态：`ok`、`skipped`（check 已满足）、`planned`（dry-run）、`failed`、`not_run`。
- 全部成功退出 0，否则退出 1；每个目标自己的退出码在汇总里。
- 多个目标 `ensure` 同一个登录 flow 时只登录一次：第一个执行，其余等待后跳过。

## 安全模型

- 秘密只在应答的那一刻才去取，写进 pty；不出现在命令行参数、环境变量和模板里，输出里显示为 `******`。
- 命中 `fail`、同一提示超过 `max`（默认 1）次、或已经发送过秘密的步骤失败，都**不重试**：重试只会多消耗 OTP，增加锁号风险。
- 同一个验证码不会发送两次，单次运行内和跨进程都是如此。
- `params.allow` / `allow_from` 限定参数取值，`ssh_direct` 防止凭据被交给配置之外的跳板。
- [KeePass](#keepass) 条目的安全取决于数据库的口令（和密钥文件）：把口令放在每次都会问你的地方（用 `-T ""` 创建的钥匙串条目），由 `keepass.key` 读取，而不要放在环境变量里；数据库文件也要只有你自己能读。
- 秘密和 TOTP 种子保存在这台机器上，第二因素的强度取决于这台机器本身的安全。[主密钥](#主密钥)让种子在密钥库里保持加密，保存的[密码](#密码)则始终加密。

发现了绕过上面某一条的办法？请私下报告，见 [SECURITY.md](SECURITY.md)。

## 项目状态

autoflow 还没到 1.0：配置格式和命令行在次版本之间仍可能变化。会影响已有配置或命令的改动，提交信息里带有 `!` 或 `BREAKING CHANGE:` 说明；每个[版本](https://github.com/fqix/autoflow/releases)都链接到相对上一个版本的完整改动列表。已经移除的命令和配置段仍会被识别，这样 autoflow 能告诉你它们被什么取代了，而不是报一个不认识的名字。

## 参与贡献

欢迎在 [issue](https://github.com/fqix/autoflow/issues) 里报告问题或提交 pull request。报告 bug 时，附上出错命令的输出、同一个 flow 加 `--dry-run` 的输出（只打印计划，不读取秘密），以及把主机名和名字替换掉之后的配置，通常就够复现了。不要贴密码、TOTP 种子或主密钥。

安全问题不要提公开的 issue：请按 [SECURITY.md](SECURITY.md) 的说明私下报告。

```bash
git clone https://github.com/fqix/autoflow && cd autoflow
go build -o bin/autoflow ./cmd/autoflow
go vet ./... && go test -race -count=1 ./...     # CI 跑的就是这些
golangci-lint run
go run ./cmd/autoflow lint -c examples           # 仓库里的示例必须始终有效
```

- 需要 Go 1.27+，macOS 或 Linux。代码不使用 cgo：发布时用 `CGO_ENABLED=0` 交叉编译。
- 机器上缺少条件时，部分测试会自动跳过：钥匙串测试只在 macOS 上跑，二维码测试需要 `qrencode`（Linux 上还要 `zbarimg`），浏览器测试需要先 `autoflow browser install`。
- Linux 端到端测试（真实的 Secret Service，以及放在 `ProxyCommand autoflow proxy` 后面、需要密码加 TOTP 的 OpenSSH 堡垒机）在一次性容器里运行：
  ```bash
  docker run --rm -v "$PWD":/src -w /src golang:1.27-trixie bash scripts/e2e/run.sh
  ```
- 行为有变化时，同时更新两份 README、对应命令的 `--help`，必要时再加一个 [examples/](examples/README.md) 里的示例。
- 提交信息遵循 [Conventional Commits](https://www.conventionalcommits.org/)。
- PR 用评论合并，和 Prow 一样：维护者 review 后评论 `/lgtm`（github-actions 随即批准这个 PR），同意合并时评论 `/approve`。两个标签都在且检查通过后，PR 以 merge commit 方式合并；有新的推送时 `lgtm` 会被去掉。

## 致谢

autoflow 建立在这些项目之上：[creack/pty](https://github.com/creack/pty)（伪终端）、[cobra](https://github.com/spf13/cobra)（命令行）、[expr](https://github.com/expr-lang/expr)（`when` 条件）、[mvdan/sh](https://github.com/mvdan/sh)（lint 里的 shell 语法检查）、[heimdalr/dag](https://github.com/heimdalr/dag)（依赖图）、[playwright-go](https://github.com/mxschmitt/playwright-go)（browser step）、[gokeepasslib](https://github.com/tobischo/gokeepasslib)（KeePass 数据库），以及 [yaml.v3](https://github.com/go-yaml/yaml)。

## License

[MIT](LICENSE)
