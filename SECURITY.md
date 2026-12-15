# Security policy

autoflow types passwords and one-time codes into other programs, and keeps OTP seeds and
passwords in the secret store of your machine. A flaw in it can leak a credential or lock
an account, so reports are taken seriously.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately:

**[Report a vulnerability](https://github.com/fqix/autoflow/security/advisories/new)**
(the repository's *Security* tab → *Report a vulnerability*).

A good report has:

- the autoflow version (`autoflow version`) and the platform (macOS or Linux, amd64 or arm64);
- the smallest config that shows the problem, with hosts, names and accounts replaced;
- what you ran, what happened and what you expected, for example the output of the command
  and of the same flow with `--dry-run`;
- how it could be abused, if you see how.

Never include a real password, OTP seed, master key, passphrase or session file. If
reproducing the problem needs one, use a throwaway value and say so.

Reports are handled on a best-effort basis. You will get an answer in the advisory, a fix is
developed there, and the advisory is published together with the release that contains it.

## Supported versions

autoflow is pre-1.0. Fixes go into the next release; only the
[latest release](https://github.com/fqix/autoflow/releases/latest) is supported.

## What counts

The guarantees autoflow makes are listed under
[Security model](README.md#security-model). Breaking one of them is a vulnerability, for
example:

- a secret reaching a command line, an environment variable, a template, a log line or
  unmasked output;
- a credential sent to a prompt, a host or a page other than the one the config names, or a
  guard (`ssh_direct`, `params.allow`) that can be bypassed;
- an authentication that is retried after a secret was sent, or an OTP code sent twice;
- a stored password or an encrypted OTP seed that can be read without the master key, or an
  encrypted export that opens with another key;
- a file autoflow writes (browser sessions, exports, the store file) that other users can read.

## What does not

These are limits of the design, described in the README, not vulnerabilities:

- OTP accounts in a store without a master key are plain entries: any process running as
  you can read them from the secret store.
- A master key or passphrase that the config hands out without asking (`otp_key`,
  `keepass.key`, `AUTOFLOW_OTP_KEY_FILE`) can be used by any process running as you.
- Secrets and seeds live on the machine that logs in, so the second factor is as strong as
  that machine.
- A config written to send a secret somewhere does so. autoflow runs the commands a config
  names with your privileges: only use configs you trust.

## 中文说明

发现安全问题请不要提公开的 issue，请通过
[私密上报入口](https://github.com/fqix/autoflow/security/advisories/new)（仓库 *Security* 页签 →
*Report a vulnerability*）报告。报告里请写明 autoflow 版本和平台、能复现问题的最小配置（主机名、
名字、账号先替换掉）、执行的命令和实际结果。不要附真实的密码、OTP 种子、主密钥或会话文件。
只支持最新版本；哪些情况算漏洞、哪些属于设计上的已知边界，见上面的 *What counts* 和
*What does not*。
