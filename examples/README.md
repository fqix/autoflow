# Examples / 示例

Each file is self-contained and can be copied into `~/.config/autoflow/` on its own; names never
clash, so the whole directory also works as one config (`AUTOFLOW_CONFIG=examples autoflow lint`).
Hosts, services and keychain entries are placeholders: adapt them before use. The files that
say "runs as it is" need nothing: they talk to public test services, with the test values
those services publish.

每个文件都是独立的，可以单独复制到 `~/.config/autoflow/`；文件之间名字不冲突，整个目录也可以直接当成一份配置使用。主机名、服务名和钥匙串条目都是占位值，使用前按自己的环境修改。标注了「可以直接运行」的文件不需要改：它们对着公开的测试服务，用的是对方公布的测试值。

| File / 文件 | Shows / 演示 |
|---|---|
| [vpn-openconnect.yaml](vpn-openconnect.yaml) | sudo + VPN password + an `autoflow otp` account, telling two password prompts apart with `sudo -p`<br>sudo + VPN 密码 + `autoflow otp` 管理的 OTP 账号，用 `sudo -p` 区分两个密码提示 |
| [kube-clusters.yaml](kube-clusters.yaml) | read-only checks across kube contexts with `--targets` and `check --json`; a per-step `env` (`KUBECONFIG`) for clusters with separate kubeconfig files<br>用 `--targets`、`check --json` 对多个集群做只读检查；每个集群单独一份 kubeconfig 时用 step 的 `env` 设置 `KUBECONFIG` |
| [kube-via-bastion.yaml](kube-via-bastion.yaml) | kubectl / k9s / helm on your laptop for a cluster behind an MFA bastion that refuses ssh port forwarding: a local `socat` listener that runs `nc` on the far host for every connection, started by a flow that `ensure`s the login; with the kubeconfig change (`server`, `tls-server-name`) and the `proxy-url` / `ssh -L` alternatives for bastions that do allow forwarding<br>堡垒机不允许 ssh 端口转发时，在本机用 kubectl / k9s / helm 访问堡垒机后面的集群：本机 `socat` 监听，每个连接在远端主机上执行一次 `nc`，由 flow 先 `ensure` 登录再拉起；附 kubeconfig 的改法（`server`、`tls-server-name`），以及堡垒机允许转发时的 `proxy-url` / `ssh -L` 写法 |
| [installer-prompts.yaml](installer-prompts.yaml) | literal `text` answers for y/N and license questions, `max` > 1; runs as it is, a few lines of shell play the installer<br>用 `text` 字面量回答 y/N 和许可确认，`max` 大于 1；可以直接运行，由几行 shell 扮演安装程序 |
| [ssh-proxycommand.yaml](ssh-proxycommand.yaml) | `ProxyCommand autoflow proxy`: ssh / scp / rsync / VS Code Remote-SSH through an MFA bastion without typing anything, optionally with ControlMaster reuse<br>`ProxyCommand autoflow proxy`：经过 MFA 堡垒机直接 ssh / scp / rsync / VS Code Remote-SSH，无需手动输入，可配合 ControlMaster 复用登录 |
| [github.yaml](github.yaml) | `gh auth login` with a token from the secret store, `git push` over HTTPS answering the username / token prompts, `ssh-add` with the key passphrase; the browser login is left to you (paste `autoflow otp code github`)<br>用密钥库里的 token 执行 `gh auth login`；HTTPS 的 `git push` 自动应答用户名和 token；`ssh-add` 自动输入私钥口令。浏览器登录不自动化，可以粘贴 `autoflow otp code github` |
| [google-cloud.yaml](google-cloud.yaml) | `gcloud auth login --cred-file=/dev/stdin` as a service account, key fed on stdin (never written to a file); why a Google user login stays in the browser<br>以服务账号执行 `gcloud auth login --cred-file=/dev/stdin`，密钥经 stdin 传入、不落盘；并说明 Google 用户登录为什么只能在浏览器里完成 |
| [claude-code.yaml](claude-code.yaml) | Claude Code: `claude auth login` behind a check that other flows can `ensure`: an interact step with no answers that hands the terminal over once the prompt is up (the browser part stays yours), a review step with `cwd`; an API key through `apiKeyHelper` and a `setup-token` token kept by `autoflow pass`<br>Claude Code：给 `claude auth login` 加上 check，其他 flow 可以 `ensure` 它：一个不带应答的 interact，提示出现后把终端交还给你（浏览器里的那一步仍由你完成），以及带 `cwd` 的审查步骤；API key 经 `apiKeyHelper`、`setup-token` 的令牌都交给 `autoflow pass` 保管 |
| [codex.yaml](codex.yaml) | OpenAI Codex CLI: `codex login --with-api-key` with the key from `autoflow pass` fed on stdin, and the device-code sign-in for a machine without a browser<br>OpenAI Codex CLI：`codex login --with-api-key`，API key 取自 `autoflow pass`、经 stdin 传入；以及没有浏览器的机器上用的设备码登录 |
| [skopeo.yaml](skopeo.yaml) | `skopeo login` to two private registries with credentials from `autoflow pass` (the user name read by a template), `skopeo copy` with a digest check through named outputs, and a batch mirror with `--targets`<br>用 `autoflow pass` 的凭据对两个私有仓库 `skopeo login`（模板读取用户名），`skopeo copy` 后用命名输出核对 digest，并用 `--targets` 批量同步 |
| [authentication-test.yaml](authentication-test.yaml) | `browser` steps (headless Chromium via Playwright) that run as they are, against the public practice site Authentication Test: a plain form, a login in two pages, a slow one, field names that change, a drop-down (`select`) and a check box, an XSRF token, a code shown on the page (`read`, then `fill` with `from`), a form in an iframe (`frame`), one in a new window (`window`), and a password with a TOTP code whose session is saved and reused by `check.browser`<br>可以直接运行的 `browser` step（通过 Playwright 驱动无界面 Chromium），对着公开练习站 Authentication Test：普通表单、分两页登录、慢响应、字段名变化、下拉框（`select`）加勾选框、XSRF token、页面上显示的验证码（`read` 读出，再用 `fill` 的 `from` 填回）、iframe 里的表单（`frame`）、新窗口里的表单（`window`），以及密码 + TOTP 登录并由 `check.browser` 复用保存的会话 |
| [dag.yaml](dag.yaml) | steps as a dependency graph (`id` / `needs`): checks in parallel, one of them failing on purpose with `ignore_error`, then a summary that reads their registers; `--dry-run` shows the levels. Runs as it is against httpbin.org<br>按依赖图执行步骤（`id` / `needs`）：检查并行执行，其中一个故意失败并带 `ignore_error`，再由汇总步骤读取它们的 register；`--dry-run` 显示分层。对着 httpbin.org 可以直接运行 |
| [outputs.yaml](outputs.yaml) | named outputs between steps via `$AUTOFLOW_OUTPUT` (GitHub Actions style): an image tag resolved to its digest and platforms (a multi-line value), `.outcome` in on_fail, and a database password as a `sensitive_outputs` value sent to psql with `send_reg`. Both flows run as they are, against a public registry and a public read-only PostgreSQL<br>经 `$AUTOFLOW_OUTPUT` 在步骤之间传命名输出（同 GitHub Actions）：把镜像 tag 解析成 digest 和支持的平台（多行值）、on_fail 里读 `.outcome`，以及把数据库密码作为 `sensitive_outputs` 用 `send_reg` 发给 psql。两个 flow 都可以直接运行，对着公开镜像仓库和公开的只读 PostgreSQL |

```bash
AUTOFLOW_CONFIG=examples/kube-clusters.yaml autoflow list
autoflow run authtest-totp -c examples/authentication-test.yaml             # runs as it is (needs autoflow browser install)
AUTOFLOW_CONFIG=examples/dag.yaml autoflow run release-preflight        # runs as it is
```
