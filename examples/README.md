# Examples / 示例

Each file is self-contained and can be copied into `~/.config/autoflow/` on its own; names never
clash, so the whole directory also works as one config (`AUTOFLOW_CONFIG=examples autoflow lint`).
Hosts, services and keychain entries are placeholders: adapt them before use.

每个文件都是独立的，可以单独复制到 `~/.config/autoflow/`；文件之间名字不冲突，整个目录也可以直接当成一份配置使用。主机名、服务名和钥匙串条目都是占位值，使用前按自己的环境修改。

| File / 文件 | Shows / 演示 |
|---|---|
| [autoflow.example.yaml](autoflow.example.yaml) | Teleport and JumpServer MFA logins, a handoff shell, a multi-step flow with ensure / register / when / retry / on_fail, commented keep entries<br>Teleport、JumpServer MFA 登录，handoff 交互 shell，含 ensure / register / when / retry / on_fail 的多步 flow，keep 条目示例 |
| [vpn-openconnect.yaml](vpn-openconnect.yaml) | sudo + VPN password + an `autoflow otp` account, telling two password prompts apart with `sudo -p`<br>sudo + VPN 密码 + `autoflow otp` 管理的 OTP 账号，用 `sudo -p` 区分两个密码提示 |
| [db-cli.yaml](db-cli.yaml) | psql / mysql password prompts with handoff, plus a batch query across hosts<br>psql / mysql 密码自动应答后交还终端，以及跨主机批量查询 |
| [network-device.yaml](network-device.yaml) | switch login, enable password, privileged CLI handoff; batch `show version`<br>交换机登录 + enable 密码后交还终端；批量 `show version` |
| [kube-clusters.yaml](kube-clusters.yaml) | read-only checks across kube contexts with `--targets` and `check --json`<br>用 `--targets`、`check --json` 对多个集群做只读检查 |
| [deploy-rollback.yaml](deploy-rollback.yaml) | a change with `on_fail` rollback to the previous revision<br>带 `on_fail` 回滚到上一个版本的变更流程 |
| [one-time-token.yaml](one-time-token.yaml) | `sensitive` + `send_reg`: a password from the 1Password CLI fed to ssh without exposing it<br>`sensitive` + `send_reg`：把 1Password CLI 取到的密码交给 ssh，全程不暴露 |
| [installer-prompts.yaml](installer-prompts.yaml) | literal `text` answers for y/N and license questions, `max` > 1<br>用 `text` 字面量回答 y/N 和许可确认，`max` 大于 1 |
| [ssh-proxycommand.yaml](ssh-proxycommand.yaml) | `ProxyCommand autoflow proxy`: ssh / scp / rsync / VS Code Remote-SSH through an MFA bastion without typing anything, optionally with ControlMaster reuse<br>`ProxyCommand autoflow proxy`：经过 MFA 堡垒机直接 ssh / scp / rsync / VS Code Remote-SSH，无需手动输入，可配合 ControlMaster 复用登录 |

```bash
AUTOFLOW_CONFIG=examples/db-cli.yaml autoflow list
AUTOFLOW_CONFIG=examples/deploy-rollback.yaml autoflow run deploy-web -p manifest=web.yaml --dry-run
```
