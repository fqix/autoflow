# Examples / 示例

Each file is self-contained and can be copied into `~/.config/autoflow/` on its own; names never
clash, so the whole directory also works as one config (`AUTOFLOW_CONFIG=examples autoflow lint`).
Hosts, services and keychain entries are placeholders: adapt them before use.

每个文件都是独立的，可以单独复制到 `~/.config/autoflow/`；文件之间名字不冲突，整个目录也可以直接当成一份配置使用。主机名、服务名和钥匙串条目都是占位值，使用前按自己的环境修改。

| File / 文件 | Shows / 演示 |
|---|---|
| [autoflow.example.yaml](autoflow.example.yaml) | Teleport and JumpServer MFA logins, a handoff shell, a multi-step flow with ensure / register / when / retry / on_fail<br>Teleport、JumpServer MFA 登录，handoff 交互 shell，含 ensure / register / when / retry / on_fail 的多步 flow |
| [vpn-openconnect.yaml](vpn-openconnect.yaml) | sudo + VPN password + an `autoflow otp` account, telling two password prompts apart with `sudo -p`<br>sudo + VPN 密码 + `autoflow otp` 管理的 OTP 账号，用 `sudo -p` 区分两个密码提示 |
| [db-cli.yaml](db-cli.yaml) | psql / mysql password prompts with handoff, plus a batch query across hosts<br>psql / mysql 密码自动应答后交还终端，以及跨主机批量查询 |
| [network-device.yaml](network-device.yaml) | switch login, enable password, privileged CLI handoff; batch `show version`<br>交换机登录 + enable 密码后交还终端；批量 `show version` |
| [kube-clusters.yaml](kube-clusters.yaml) | read-only checks across kube contexts with `--targets` and `check --json`; a per-step `env` (`KUBECONFIG`) for clusters with separate kubeconfig files<br>用 `--targets`、`check --json` 对多个集群做只读检查；每个集群单独一份 kubeconfig 时用 step 的 `env` 设置 `KUBECONFIG` |
| [kube-via-bastion.yaml](kube-via-bastion.yaml) | kubectl / k9s / helm on your laptop for a cluster behind an MFA bastion that refuses ssh port forwarding: a local `socat` listener that runs `nc` on the far host for every connection, started by a flow that `ensure`s the login; with the kubeconfig change (`server`, `tls-server-name`) and the `proxy-url` / `ssh -L` alternatives for bastions that do allow forwarding<br>堡垒机不允许 ssh 端口转发时，在本机用 kubectl / k9s / helm 访问堡垒机后面的集群：本机 `socat` 监听，每个连接在远端主机上执行一次 `nc`，由 flow 先 `ensure` 登录再拉起；附 kubeconfig 的改法（`server`、`tls-server-name`），以及堡垒机允许转发时的 `proxy-url` / `ssh -L` 写法 |
| [deploy-rollback.yaml](deploy-rollback.yaml) | a change with `on_fail` rollback to the previous revision<br>带 `on_fail` 回滚到上一个版本的变更流程 |
| [one-time-token.yaml](one-time-token.yaml) | `sensitive` + `send_reg`: a password from the 1Password CLI fed to ssh without exposing it<br>`sensitive` + `send_reg`：把 1Password CLI 取到的密码交给 ssh，全程不暴露 |
| [installer-prompts.yaml](installer-prompts.yaml) | literal `text` answers for y/N and license questions, `max` > 1<br>用 `text` 字面量回答 y/N 和许可确认，`max` 大于 1 |
| [ssh-proxycommand.yaml](ssh-proxycommand.yaml) | `ProxyCommand autoflow proxy`: ssh / scp / rsync / VS Code Remote-SSH through an MFA bastion without typing anything, optionally with ControlMaster reuse<br>`ProxyCommand autoflow proxy`：经过 MFA 堡垒机直接 ssh / scp / rsync / VS Code Remote-SSH，无需手动输入，可配合 ControlMaster 复用登录 |
| [github.yaml](github.yaml) | `gh auth login` with a token from the secret store, `git push` over HTTPS answering the username / token prompts, `ssh-add` with the key passphrase; the browser login is left to you (paste `autoflow otp code github`)<br>用密钥库里的 token 执行 `gh auth login`；HTTPS 的 `git push` 自动应答用户名和 token；`ssh-add` 自动输入私钥口令。浏览器登录不自动化，可以粘贴 `autoflow otp code github` |
| [google-cloud.yaml](google-cloud.yaml) | `gcloud auth login --cred-file=/dev/stdin` as a service account, key fed on stdin (never written to a file); why a Google user login stays in the browser<br>以服务账号执行 `gcloud auth login --cred-file=/dev/stdin`，密钥经 stdin 传入、不落盘；并说明 Google 用户登录为什么只能在浏览器里完成 |
| [pass.yaml](pass.yaml) | passwords kept by `autoflow pass` next to the OTP account of the same name; the `pass` source and `{{.pass.<name>.user}}` in templates<br>用 `autoflow pass` 保管密码，和同名 OTP 账号放在一起；`pass` 来源，以及模板里的 `{{.pass.<名字>.user}}` |
| [skopeo.yaml](skopeo.yaml) | `skopeo login` to two private registries with credentials from `autoflow pass` (the user name read by a template), `skopeo copy` with a digest check through named outputs, and a batch mirror with `--targets`<br>用 `autoflow pass` 的凭据对两个私有仓库 `skopeo login`（模板读取用户名），`skopeo copy` 后用命名输出核对 digest，并用 `--targets` 批量同步 |
| [web-login.yaml](web-login.yaml) | a `browser` step (headless Chromium via Playwright): Grafana password + TOTP login, session saved and reused by `check.browser`<br>`browser` step（通过 Playwright 驱动无界面 Chromium）：Grafana 密码 + TOTP 登录，会话保存后由 `check.browser` 复用 |
| [oauth.yaml](oauth.yaml) | OAuth 2.0 against your own IdP (Keycloak): device authorization grant (silent refresh first, otherwise approve in a headless browser with password + TOTP) and client credentials; tokens in `~/.cache/autoflow/oauth/` with `expires_at`<br>对接自己的 IdP（Keycloak）的 OAuth 2.0：设备授权（先静默刷新，失败才用无界面浏览器输入密码 + TOTP 批准）和客户端凭据；token 存在 `~/.cache/autoflow/oauth/`，带 `expires_at` |
| [dag.yaml](dag.yaml) | steps as a dependency graph (`id` / `needs`): read-only checks in parallel, then a summary that reads their registers; `--dry-run` shows the levels<br>按依赖图执行步骤（`id` / `needs`）：只读检查并行执行，再由汇总步骤读取它们的 register；`--dry-run` 显示分层 |
| [outputs.yaml](outputs.yaml) | named outputs between steps via `$AUTOFLOW_OUTPUT` (GitHub Actions style): an image digest passed to `kubectl set image`, multi-line values, `.outcome` in on_fail, and a Vault password as a `sensitive_outputs` value sent to psql with `send_reg`<br>经 `$AUTOFLOW_OUTPUT` 在步骤之间传命名输出（同 GitHub Actions）：镜像 digest 传给 `kubectl set image`、多行值、on_fail 里读 `.outcome`，以及把 Vault 密码作为 `sensitive_outputs` 用 `send_reg` 发给 psql |

```bash
AUTOFLOW_CONFIG=examples/db-cli.yaml autoflow list
AUTOFLOW_CONFIG=examples/deploy-rollback.yaml autoflow run deploy-web -p manifest=web.yaml --dry-run
```
