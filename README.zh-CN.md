# autoflow

**用 YAML 写下会出现的提示，autoflow 在 pty 里运行命令并替你回答。**

[![CI](https://github.com/fqix/autoflow/actions/workflows/ci.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/ci.yml)
[![Image](https://github.com/fqix/autoflow/actions/workflows/image.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/image.yml)
[![Release](https://img.shields.io/github/v/release/fqix/autoflow)](https://github.com/fqix/autoflow/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/fqix/autoflow)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[English](README.md) | 简体中文

配置驱动的终端自动化：用 YAML 声明「跑什么命令、遇到什么提示、回答什么」，autoflow 在伪终端（pty）里执行并自动应答。MFA 登录（Teleport、JumpServer）只是其中一类用法：接入新系统只改配置，不写 expect 脚本。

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

token 只在提示出现时才去取，写进 pty，输出里被屏蔽。实际的 flow 从钥匙串、TOTP 账号或 KeePass 取值，并加上 `check`，会话仍有效时就不再登录：见 [examples/](examples/README.md)。

## 目录

- [特性](#特性) · [安装](#安装) · [快速开始](#快速开始)
- [配置参考](#配置参考) · [命令与退出码](#命令与退出码)
- 秘密：[OTP 账号管理](#otp-账号管理) · [密码](#密码) · [KeePass](#keepass)
- [编排进阶](#编排进阶) · [批量执行](#批量执行) · [安全模型](#安全模型)
- [项目状态](#项目状态) · [参与贡献](#参与贡献) · [致谢](#致谢) · [License](#license)

## 特性

- **自动应答**：在 pty 里用钥匙串、TOTP 账号、KeePass、命令或环境变量回答提示；之后可以把终端交还给你（`handoff`），也可以作为 ssh `ProxyCommand` 穿过 MFA 堡垒机。
- **多步编排**：`run` / `interact` / `ensure` / `browser` 步骤，支持 `when`、`retry`、`timeout`、`register`，可顺序执行，也可按依赖图执行；步骤间传命名输出；`on_fail` 清理。
- **幂等**：`check` 已满足的 flow 直接跳过；`autoflow exec <flow> -- <命令>` 只在命令需要时才登录。
- **批量**：`--targets` 对一组目标并行执行同一个 flow。
- **默认安全**：秘密不进命令行参数、环境变量、模板和日志；每个提示只应答一次，输错的凭据不会把账号锁死。

## 安装

macOS 或 Linux，amd64 或 arm64（WSL2 可用，不支持 Windows）：

```bash
curl -fsSL https://raw.githubusercontent.com/fqix/autoflow/main/install.sh | sh
```

脚本校验 sha256 后把最新版本装到 `~/.local/bin`。选项写在 `sh -s --` 之后：`--version vX.Y.Z`、`--dir <路径>`、`--from-source`（需要 Go 1.27+）、`--uninstall`（保留配置和账号）。有 Go 的话：`go install github.com/fqix/autoflow/cmd/autoflow@latest`。

### 容器

`ghcr.io/fqix/autoflow`（amd64、arm64；`:vX.Y.Z`、`:latest`、`:main`）里有二进制、shell、`ssh` 和 gnome-keyring，以 uid 10001 运行，从 `/config` 读配置：

```bash
docker run --rm -v "$PWD/flows":/config:ro -e VPN_SEED ghcr.io/fqix/autoflow run <flow>
```

| 容器里的秘密 | 做法 |
|---|---|
| 不用存储 | `env` / `command` 来源，验证码用 `totp` 来源 |
| 密钥库（`keychain`、`otp`、`pass`） | `-e AUTOFLOW_KEYRING_PASSWORD`（或 `_FILE`）加 `-v autoflow-keyring:/home/autoflow/.local/share/keyrings`；这个密码就是卷的全部保护 |
| [存储文件](#存储文件)或 [KeePass](#keepass) 数据库 | 卷挂在 `/store`：`-e AUTOFLOW_STORE_FILE=/store/autoflow.json -e AUTOFLOW_OTP_KEY`，或 `-e AUTOFLOW_KEEPASS_FILE=/store/secrets.kdbx` 配合 `keepass.key` |

镜像里没有 Chromium；`handoff` 需要 `docker run -it`；挂载的文件要让 uid 10001 可读。`docker build .` 可以自己构建（访问不了 proxy.golang.org 时加 `--build-arg GOPROXY=direct`）。

### 平台支持

| 功能 | macOS | Linux |
|---|---|---|
| flow、批量、`keepass` | 内置 | 内置 |
| `keychain` / `otp` / `pass` 存储 | 登录钥匙串（`security`） | Secret Service（`secret-tool`；GNOME Keyring、KWallet、KeePassXC） |
| `otp add --qr`（文件、剪贴板、屏幕） | 内置 | PNG、JPEG、GIF 文件内置支持；剪贴板需要 `wl-paste`/`xclip`，屏幕需要截图工具 |
| `browser` 步骤 | `autoflow browser install` | 同左，另加 `--with-deps` |

无桌面的 Linux 服务器上，需要自己启动 Secret Service（在 `dbus-run-session` 里运行 `gnome-keyring-daemon --unlock`）。

## 快速开始

```bash
mkdir -p ~/.config/autoflow
cp examples/vpn-openconnect.yaml ~/.config/autoflow/10-vpn.yaml   # 按本机环境修改
autoflow lint                       # 校验配置
autoflow secrets check              # 逐个验证秘密来源可用（只显示长度）
autoflow run vpn --dry-run          # 看执行计划：会跑 guard 和 check，不取秘密、不执行 step
autoflow run vpn                    # 执行；已连接时直接跳过
```

配置路径是 `$AUTOFLOW_CONFIG`，否则 `~/.config/autoflow`：可以是单个文件，也可以是目录，目录下的 `*.yaml` / `*.yml` 会合并（重名报错）。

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
  tok:  {command: "op read op://vault/item/token"}      # 取 stdout，去掉末尾换行
  tp:   {otp: {name: teleport}}                          # 由 autoflow otp 管理的账号
  tpw:  {pass: {name: teleport}}                         # 由 autoflow pass 管理的密码
  kp:   {keepass: {entry: work/vpn, field: UserName}}    # KeePass 条目：Password、某个字段，或加 otp: true 取验证码

otp_key: tok                  # 可选：提供 OTP 主密钥的 secret；不写就什么都不读
keepass: {file: ~/secrets.kdbx, key: pw}   # 可选：KeePass 数据库，以及保存其口令的 secret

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
        when: 'reg.x.out contains "y"'      # 表达式，为真才执行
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

- 模板是 Go `text/template`，引用不存在的 key 会报错。数据：`.vars`、`.params`、`.reg`、`.steps`、`.fail`（仅 `on_fail`）、`.pass`（见[密码](#密码)）。函数：`env`、`contains`、`hasPrefix`、`hasSuffix`、`trim`、`lower`、`upper`、`quote`（生成 shell 单引号字面量）。
- `autoflow lint` 会按 bash 语法解析字符串形式的命令（包括其中的模板），报错带行号和列号：靠模板生成 shell 语法的命令请改用数组形式。

## 命令与退出码

| 命令 | 说明 |
|---|---|
| `autoflow list` | 列出 flow、参数和 inventory 分组 |
| `autoflow lint` | 校验引用、正则、模板、`when` 表达式、shell 语法、参数约束和环 |
| `autoflow check <flow> [-p k=v]` | 只跑 check：满足返回 0，否则返回 1；check 配了 `expires` / `expires_in` 时显示到期时间 |
| `autoflow check --all [--json]` | 跑所有 flow 的 check，列出哪些登录有效、何时到期；flow 只有一个限定取值的参数时，逐个取值检查 |
| `autoflow run <flow> [-p k=v] [--dry-run] [--force]` | 执行 flow；`--force` 忽略顶层 check |
| `autoflow exec <flow> [-p k=v] -- <命令>` | 先确保 flow 的登录有效，再执行命令，见[下文](#登录后执行命令autoflow-exec) |
| `autoflow doctor [flow]` | 检查 flow 需要的东西：程序、秘密、时钟、浏览器、登录是否有效；不会登录 |
| `autoflow secrets check [名字...]` | 验证秘密来源，只显示来源和长度 |
| `autoflow proxy <flow> [-p k=v] [-v]` | 作为 ssh ProxyCommand 运行，见[编排进阶](#编排进阶) |
| `autoflow browser install \| status` | 下载 / 检查 `browser` 步骤用的 Chromium |
| `autoflow otp ...` | 管理 TOTP 账号和主密钥 |
| `autoflow pass ...` | 管理密码；导出 / 导入密码和 TOTP 账号 |
| `autoflow keepass ...` | 建 KeePass 数据库，写入、导入和导出条目 |
| `autoflow completion bash \| zsh \| fish \| powershell` | 输出 shell 补全脚本 |

退出码：`0` 成功，`1` 失败，`2` 用法或配置错误，`3` 提示次数超过 `max`，`4` 命中 `fail`，`124` 超时。

每个命令都支持 `--help`；选项写在子命令之后，命令用不到的选项会报错。补全（`eval "$(autoflow completion bash)"`、`source <(autoflow completion zsh)`、`autoflow completion fish > ~/.config/fish/completions/autoflow.fish`）还能补全当前配置里的 flow 名、`-p` 的参数名和取值、`--targets` 以及 secret 名。

### Alfred（macOS）

`contrib/alfred` 是一个 [Alfred](https://www.alfredapp.com/) workflow（需要 Powerpack）。从 v0.13.0 起每个 release 都带着它：下载 [`autoflow.alfredworkflow`](https://github.com/fqix/autoflow/releases/latest/download/autoflow.alfredworkflow) 后打开即可导入（再次导入就是更新）。也可以在 macOS 上的仓库克隆里运行 `contrib/alfred/build.sh` 自己构建，再打开 `dist/autoflow.alfredworkflow`。

| 关键字 | 回车 | 其他 |
|---|---|---|
| `af <flow>` | `autoflow run` | 带 `check` 的 flow：⌘ 只跑 check，⌥ 加 `--force` |
| `otp <name>` | 复制验证码（当前的快过期时取下一个） | ⌃ 删除账号；`otp add <name>` 从屏幕或剪贴板上的二维码、或输入的链接 / seed 添加 |
| `pw <name>` | 复制密码 | ⇧ 复制用户名，⌘ 打开 URL，⌥ 换成新生成的密码，⌃ 删除密码；`pw add <name> [user] [URL]` 保存输入的、剪贴板上的（随后清空剪贴板）或生成的密码 |

每个动作在 Alfred 的 workflow 编辑器里都是单独的对象，修饰键标在通往它的连线上，可以在那里改。结果以通知显示，由 osascript 发出（Alfred 自己的通知在有些 macOS 上到不了通知中心），所以 macOS 把它们算在"脚本编辑器"名下，需要在系统设置里允许它的通知；flow 的输出写进 `~/Library/Logs/autoflow-alfred.log`。复制的验证码和密码标记为 concealed 和 transient，剪贴板历史会跳过，30 秒后清空；对话框里输入的和从剪贴板取的秘密经 stdin 交给 autoflow。Alfred 运行 workflow 时没有终端、不读 shell 配置：`autoflow` 在 `~/.local/bin`、`~/go/bin` 和 Homebrew 目录里查找，`AUTOFLOW_CONFIG` 等 export 的变量要设成这个 workflow 的环境变量，主密钥和 KeePass 口令要通过 `otp_key`、`keepass.key` 提供，带 `handoff` 的 flow 和参数没有默认值的 flow 请在终端里运行。

## OTP 账号管理

autoflow 把 TOTP 账号存在系统密钥库里（service `autoflow-otp`）；在 flow 里这样引用：`secrets: {x: {otp: {name: teleport}}}`。

```bash
autoflow otp add teleport                 # otpauth:// 链接或 Base32 种子，从终端（每个字符显示 *）或管道读
autoflow otp add github --qr screen       # 或 --qr <图片文件> / --qr clipboard（macOS 上终端需要屏幕录制权限）
autoflow otp import --qr ~/export.png     # Google Authenticator 导出码里的所有账号（先加 --dry-run 看看）
autoflow otp import-cotp --dry-run        # 迁移 cotp 的账号
autoflow otp list [--codes]               # 名字和参数；--codes 同时显示当前验证码
autoflow otp code teleport                # 当前验证码输出到 stdout
autoflow otp rm vpn --yes                 # 删除（不可恢复）
```

`add` 从不从命令行参数读种子，写入后会打印当前验证码，方便和手机核对；细节见 `otp <命令> --help`。`--keychain <路径>`（macOS）使用别的钥匙串文件。

### 主密钥

启用主密钥后，密钥库里只有密文（AES-256-GCM，每个账号一把派生密钥），所有用到账号的命令和 flow 都需要主密钥。不启用时，账号是明文 `otpauth://` 链接，任何以你身份运行的进程都能读出来。

```bash
autoflow otp key new | pass insert -m autoflow/otp-key                            # 生成新密钥，只显示一次
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate           # 加密已有账号（先加 --dry-run）
autoflow otp key status                                                           # 是否已保护，手上的密钥对不对
AUTOFLOW_OTP_KEY=$(pass show old) AUTOFLOW_OTP_KEY_NEW=$(pass show new) autoflow otp key rotate
```

- 密钥依次取自：`AUTOFLOW_OTP_KEY`、`AUTOFLOW_OTP_KEY_FILE` 指向的文件、配置里 `otp_key` 指定的 secret（`keychain`、`keepass`、`command` 或 `env` 来源）、终端输入。它在 flow 开始前取得；拿不到又没有终端时以退出码 2 结束，什么都不执行。不发送 OTP 的 flow、`--dry-run` 和 `otp key status` 不需要密钥。
- 按命令单独提供，不要 `export`；autoflow 会把它从所启动程序的环境里去掉。
- 没有回到明文存储的办法，也无法找回：密钥丢了，所有账号都要重新绑定。
- `otp_key` 只是方便，不是屏障：不经询问就交出值的钥匙串条目，会让你的任何进程都能再拿到验证码。创建条目时加 `-T ""`（macOS），每次读取都会询问：
  ```bash
  security add-generic-password -s autoflow -a AUTOFLOW_OTP_KEY -w                                # macOS；然后 otp-master: {keychain: {service: autoflow, account: AUTOFLOW_OTP_KEY}}
  secret-tool store --label 'autoflow OTP master key' service autoflow account AUTOFLOW_OTP_KEY   # Linux
  ```

### 存储文件

没有钥匙串也没有 Secret Service 的机器（容器、服务器）上，`AUTOFLOW_STORE_FILE=<文件>` 让 OTP 账号和密码改存在这个文件里。文件只保存用[主密钥](#主密钥)加密的条目（第一次写入会记下是哪把密钥），权限 0600，在锁的保护下写入。`keychain` 来源仍然读系统密钥库。用 `autoflow pass export` / `import` 在钥匙串和文件之间搬运条目。

## 密码

`autoflow pass` 把密码和 OTP 账号放在一起，用同一把主密钥；同名的密码和 OTP 账号就是一个登录项。密码永远不以明文保存：没有主密钥的存储不接受密码。

```bash
autoflow pass add teleport --user alice --url https://tp.example.com   # 输入两次（每个字符显示 *），或从管道读
autoflow pass gen vpn --length 32 --no-symbols     # 保存一个随机密码，并只显示这一次
autoflow pass list                                 # 名字、用户名、网址，以及是否存了密码 / OTP 账号
autoflow pass show teleport                        # 密码输出到 stdout
autoflow pass export --out backup.json             # 密码和 OTP 账号导出为 JSON，仍是密文（--plain 为明文）
autoflow pass import backup.json --dry-run         # 已有的条目默认保留，加 --force 才覆盖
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

- `{{.pass.<名字>.user}}` 和 `{{.pass.<名字>.url}}` 读取登录项的用户名和网址，它们以明文保存、不需要密钥（可能为空的字段用 `{{index .pass.<名字> "url"}}`）。名字要写死，条目不存在时 flow 在第一步之前就停止。密码只能通过 `send` 离开存储。
- 加密的导出只有同一把主密钥、在同样的名字下才能打开；导入时一律按目标存储自己的密钥保存。

## KeePass

`keepass` 来源读取 KeePass 数据库（`.kdbx`）里的条目，autoflow 自己读写这个文件（[gokeepasslib](https://github.com/tobischo/gokeepasslib)）；KeePassXC 和各种 KeePass 应用能打开同一个文件。

```bash
autoflow keepass init                                   # 新建 KDBX 4 数据库，口令输入两次
autoflow keepass set work/vpn                           # 写密码；--field UserName|URL|Notes|otp|... 写别的字段
pbpaste | autoflow keepass set work/vpn --field otp --force   # 写 otp: true 要读的 otpauth:// 链接
autoflow keepass import --all --prefix autoflow/        # 复制 autoflow 的 pass / otp 条目；配置里的 secret 用 --secret <secret>=<条目>[#字段]
autoflow keepass export --all --prefix autoflow/ --out kp.json   # 反方向：导出成 autoflow pass import 能读的文件
autoflow keepass ls                                     # 列出条目路径
```

```yaml
keepass:
  file: ~/Sync/secrets.kdbx                  # 可选：不写时取 $AUTOFLOW_KEEPASS_FILE，再不行用 ~/.local/share/autoflow/secrets.kdbx
  key: keepass-pw                            # 保存口令的 secret（keychain、command 或 env）
  key_file: ~/.config/autoflow/keepass.key   # 可选
secrets:
  keepass-pw: {keychain: {service: autoflow, account: keepass}}
  vpn_pw:     {keepass: {entry: work/vpn}}                   # Password
  vpn_user:   {keepass: {entry: work/vpn, field: UserName}}  # 别的字段，用 KeePass 的字段名
  vpn_otp:    {keepass: {entry: work/vpn, otp: true}}        # 用 otp 字段算出的 TOTP 验证码
```

- 条目用根分组下的路径指定（`分组/标题`），和 `autoflow keepass ls` 显示的一致。字段不存在、两个条目路径相同都会报错。
- 口令在 flow 开始前取自 `keepass.key`，没配置就在终端询问（两者都没有时报错）；口令不对时以退出码 2 停止，什么都不发送。一次运行只解密一次（约半秒），只保留配置里用到的条目。
- 能打开 Argon2d 或 AES-KDF 的 KDBX 3.1 和 4，打不开 Argon2id（在 KeePassXC 里改成 Argon2d）；只写 KDBX 4。
- `set` 和 `import` 只有加 `--force` 才修改已有条目，修改前的状态进条目历史。写入原子替换文件；期间文件被改过就拒绝写入：先在 KeePassXC 里关掉数据库。
- `export` 按 `autoflow pass export` 的格式写出（除非 `--plain`，否则用主密钥加密）：Password、UserName、URL 成为密码条目，`otp` 字段成为 OTP 账号；其他字段不导出，只列出字段名。带 `/` 的路径不能作为那里的名字：用 `--prefix` 或逐个列出条目。要备份数据库本身，直接复制 `.kdbx` 文件。
- `gopass` 来源已在 v0.11.0 移除：用 `command` 来源（`gopass show -o <条目>`）加 `autoflow keepass import --secret` 把条目复制过来。

## 编排进阶

### 条件（when）

```yaml
  - run: [kubectl, cordon, "{{.params.node}}"]
    when: 'params.node != "" && reg.nodes.out contains "NotReady"'
  - run: [./rollback.sh]
    when: 'steps.deploy.outcome == "failure" || reg.probe.rc != 0'
```

`when` 是 [expr](https://expr-lang.org) 表达式，结果必须是布尔值（写 `params.host != ""`，不要写 `params.host`）。它能读 `vars`、`params`、`reg.<名字>.rc` / `.out`、`steps.<id>.outcome` / `.rc` / `.outputs.<键>` 和 `fail.step` / `fail.error`，读不到任何秘密；lint 会拒绝不存在的名字，读取没执行过的步骤的 register 会报错。运算符包括 `== != < > && || !`、`contains`、`startsWith`、`endsWith`、`matches` 和 `in`。

### 失败清理、环境变量与敏感输出

- `on_fail` 的步骤在某一步失败（重试之后）、执行后 check 仍不满足或按 Ctrl-C 时依次执行，可以读 `{{.fail.step}}` 和 `{{.fail.error}}`；清理步骤失败只记录日志，flow 返回原来的错误。
- `env` 和 `cwd` 只作用于当前这个 `run` 或 `interact` 步骤；值是模板，不能放秘密；`cwd` 可以以 `~/` 开头。
- `sensitive: true` 让 register 的输出只留在内存里，只能通过 `send_reg` 发给提示。

### 步骤间传值（outputs）

带 `id` 的步骤把 `key=value` 行（或 `key<<分隔符` ... `分隔符`）追加到 `$AUTOFLOW_OUTPUT`，并声明这些键，和 GitHub Actions 的 `$GITHUB_OUTPUT` 一样：

```yaml
steps:
  - id: resolve
    run: 'echo "digest=$(crane digest ghcr.io/example/web:1.4)" >> "$AUTOFLOW_OUTPUT"'
    outputs: [digest]
  - run: [kubectl, set, image, deploy/web, "web=ghcr.io/example/web@{{.steps.resolve.outputs.digest}}"]
```

声明了却没写出的输出会让这一步失败；`sensitive_outputs` 让值不进模板和日志（用 `send_reg: <id>.<键>` 发送）。`steps.<id>.outcome` 取值为 `success`、`failure`、`cancelled` 或 `skipped`。示例：[examples/outputs.yaml](examples/outputs.yaml)。

### 依赖图（needs）

```yaml
flows:
  release-preflight:
    max_parallel: 3
    steps:
      - {id: cluster-a, run: [kubectl, --context, kind-a, get, nodes], register: nodes_a}
      - {id: cluster-b, run: [kubectl, --context, kind-b, get, nodes], register: nodes_b}
      - {id: summary, needs: [cluster-a, cluster-b], run: [sh, -c, 'echo "$1 / $2"', sh, "{{.reg.nodes_a.rc}}", "{{.reg.nodes_b.rc}}"]}
```

有 `needs` 的步骤按依赖图执行，互不依赖的并行（最多 `max_parallel` 个，默认 4）。第一个失败会取消其余步骤并执行 `on_fail`；带 `ignore_error` 的失败或被 `when` 跳过的步骤，不会挡住依赖它的步骤。一个步骤只能读它 `needs` 的步骤的结果。示例：[examples/dag.yaml](examples/dag.yaml)。

### 交还终端（handoff）

interact 步骤加 `handoff: true` 后，一旦命中 `success`（或用完所有应答），终端就交给你：输完 OTP 直接进入远端 shell。没有 `answers` 时，`success` 一出现就交出终端。它需要交互式终端，不能批量执行，一次运行最多一个；提示可能根本不出现的场合（复用 ssh ControlMaster），请加上 `success`。

### 登录后执行命令（autoflow exec）

```bash
autoflow exec teleport -- kubectl get pods -o json | jq '.items | length'
```

先跑 flow 的 check：已满足就直接执行命令；否则先登录，flow 的输出写到 stderr，同时启动的几条命令只登录一次。之后命令取代 autoflow 进程：终端和信号都归它，看到的退出码也是它的。登录失败时命令不会启动，退出码是 flow 的。flow 必须有 `check`，不能有 `handoff` 或 `proxy` 步骤。

### 浏览器登录（browser step）

对自己运维的 Web 系统（内部 Grafana、带 TOTP 的 SSO 页面），`browser` 步骤通过 [Playwright](https://playwright.dev) 驱动无界面 Chromium，用的秘密和 `interact` 一样。先运行一次 `autoflow browser install`（约 800 MB）。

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

- 动作：`goto`、`fill`（`text` / `send` / `send_reg` / `from`）、`click`、`press`、`select`、`read`、`wait_for`、`wait_url`、`frame`、`window`，以及按读到的内容判断的 `if`。[examples/authentication-test.yaml](examples/authentication-test.yaml) 对着公开练习站逐一演示。
- 每个动作之后都会用 `fail` 匹配页面文本（退出码 4，不重试）。
- 配了 `state` 时会话保存到 `~/.local/state/autoflow/browser/<state>.json`（权限 0600，按密码对待），`check.browser` 会复用它。`headed: true` 显示窗口。
- Google、GitHub 等公共登录会拦截自动化浏览器，那里请用 token。

### ssh ProxyCommand（autoflow proxy）

`autoflow proxy` 先应答堡垒机的提示，再转发数据流，ssh、scp、rsync、git 和 VS Code Remote-SSH 都能免输入穿过 MFA 堡垒机到达后面的主机。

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

- 目标主机的 SSH banner 一到，应答、`fail` 匹配和超时就都停止，长连接不会被切断。除非登录失败，autoflow 不输出任何东西（`-v` 把日志写到 stderr）。
- 并行的连接依次登录，`~/.local/state/autoflow` 里的 OTP 记录防止两个进程发送同一个验证码。
- 加上 `guards: [{ssh_direct: bastion}]`，并在堡垒机上配 `ControlMaster auto` / `ControlPersist`，之后的连接就不用再输 OTP。proxy 步骤必须是 flow 的最后一步，flow 不能有顶层 `check` 和 handoff，也不能批量执行或用 `autoflow run` 运行。示例：[examples/ssh-proxycommand.yaml](examples/ssh-proxycommand.yaml)。

## 批量执行

```bash
autoflow run kube-nodes --targets dev                 # 展开 inventory 分组 dev
autoflow run kube-nodes --targets dev,prod-cluster --parallel 8 --fail-fast
autoflow check kube-api --targets dev --json          # 批量 check，JSON 输出到 stdout
```

| 选项 | 说明 |
|---|---|
| `--targets` | 逗号分隔的 inventory 分组（会展开）或单个目标 |
| `--target-param` | 接收目标的参数；flow 只有一个参数时可省略 |
| `--parallel` | 并发数，默认 4 |
| `--fail-fast` | 有目标失败后不再启动新的目标 |
| `--json` | 汇总以 JSON 输出；命令输出放在 `results[].output` |

所有目标先校验再执行（有一个不合法就以 2 退出）；输出带 `[目标] ` 前缀；每个目标的状态是 `ok`、`skipped`（check 已满足）、`planned`（dry-run）、`failed` 或 `not_run`，全部成功才返回 0。`ensure` 同一个登录 flow 的多个目标只登录一次。

## 安全模型

- 秘密只在应答的那一刻才去取，写进 pty；不出现在命令行参数、环境变量和模板里，输出里显示为 `******`。
- 命中 `fail`、同一提示超过 `max`（默认 1）次、或已经发送过秘密的步骤失败，都**不重试**：重试只会多消耗 OTP，增加锁号风险。可以用 `autoflow doctor` 查原因，它不会登录。
- 同一个验证码不会发送两次，单次运行内和跨进程都是如此。
- `params.allow` / `allow_from` 限定参数取值，`ssh_direct` 防止凭据被交给配置之外的跳板。
- [KeePass](#keepass) 条目的安全取决于数据库的口令（和密钥文件）：把口令放在每次都会问你的地方（用 `-T ""` 创建的钥匙串条目），由 `keepass.key` 读取，而不要放在环境变量里；数据库文件也要只有你自己能读。
- 秘密和 TOTP 种子保存在这台机器上，第二因素的强度取决于这台机器本身的安全。[主密钥](#主密钥)让种子在密钥库里保持加密，保存的[密码](#密码)则始终加密。

发现了绕过上面某一条的办法？请私下报告，见 [SECURITY.md](SECURITY.md)。

## 项目状态

autoflow 还没到 1.0：配置格式和命令行在次版本之间仍可能变化。破坏兼容的改动在提交信息里带 `!` 或 `BREAKING CHANGE:`，每个 [release](https://github.com/fqix/autoflow/releases) 都列出与上一版之间的全部改动。

## 参与贡献

欢迎在 [issue](https://github.com/fqix/autoflow/issues) 里提问题和 pull request。报告 bug 时，出错命令的输出，加上同一个 flow 用 `--dry-run` 的输出（它不取秘密）通常就够了；不要贴出密码、TOTP 种子或主密钥。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。

```bash
go build -o bin/autoflow ./cmd/autoflow
go vet ./... && go test -race -count=1 ./...     # 和 CI 一致
golangci-lint run
go run ./cmd/autoflow lint -c examples           # 自带示例必须始终有效
docker run --rm -v "$PWD":/src -w /src golang:1.27-trixie bash scripts/e2e/run.sh   # Linux 端到端测试
```

- 需要 macOS 或 Linux 上的 Go 1.27+，代码保持不依赖 cgo。缺少条件时部分测试会自动跳过（macOS 钥匙串、`autoflow browser install`）。
- 行为上的改动要同时更新两份 README、命令的 `--help`，必要时更新 [examples/](examples/README.md)。提交信息遵循 [Conventional Commits](https://www.conventionalcommits.org/)。
- pull request 按 Prow 的方式合并：维护者评论 `/lgtm` 和 `/approve`，检查通过后以 merge commit 合并。

## 致谢

autoflow 建立在这些项目之上：[creack/pty](https://github.com/creack/pty)（伪终端）、[cobra](https://github.com/spf13/cobra)（命令行）、[expr](https://github.com/expr-lang/expr)（`when` 条件）、[mvdan/sh](https://github.com/mvdan/sh)（lint 里的 shell 语法检查）、[heimdalr/dag](https://github.com/heimdalr/dag)（依赖图）、[playwright-go](https://github.com/mxschmitt/playwright-go)（browser step）、[gokeepasslib](https://github.com/tobischo/gokeepasslib)（KeePass 数据库），以及 [yaml.v3](https://github.com/go-yaml/yaml)。

## License

[MIT](LICENSE)
