# autoflow

**Describe the prompts in YAML; autoflow runs the command in a pty and answers them.**

[![CI](https://github.com/fqix/autoflow/actions/workflows/ci.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/ci.yml)
[![Image](https://github.com/fqix/autoflow/actions/workflows/image.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/image.yml)
[![Release](https://img.shields.io/github/v/release/fqix/autoflow)](https://github.com/fqix/autoflow/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/fqix/autoflow)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

English | [简体中文](README.zh-CN.md)

Config-driven terminal automation: you describe in YAML *which command to run, which prompts to expect and what to answer*, and autoflow runs it in a pseudo-terminal (pty) and answers for you. MFA logins (Teleport, JumpServer) are one use case: a new system means more config, not another expect script.

```yaml
# hello.yaml
secrets:
  token: {env: DEMO_TOKEN}          # where the value comes from, never the value itself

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

The token is read only when the prompt appears, typed into the pty and masked in the output. Real flows take it from the keychain, a TOTP account or KeePass, and add a `check` so that a valid session is not logged in again: see [examples/](examples/README.md).

## Contents

- [Features](#features) · [Install](#install) · [Quick start](#quick-start)
- [Configuration reference](#configuration-reference) · [Commands and exit codes](#commands-and-exit-codes)
- Secrets: [OTP accounts](#otp-accounts) · [Passwords](#passwords) · [KeePass](#keepass)
- [Advanced flows](#advanced-flows) · [Batch runs](#batch-runs) · [Security model](#security-model)
- [Project status](#project-status) · [Contributing](#contributing) · [Acknowledgements](#acknowledgements) · [License](#license)

## Features

- **Answers prompts** in a pty from the keychain, a TOTP account, KeePass, a command or an env var; then hands the terminal back (`handoff`) or serves as an ssh `ProxyCommand` through an MFA bastion.
- **Multi-step flows**: `run` / `interact` / `ensure` / `browser` steps with `when`, `retry`, `timeout`, `register`, in order or as a dependency graph; named outputs; `on_fail` cleanup.
- **Idempotent**: a flow whose `check` passes is skipped; `autoflow exec <flow> -- <command>` logs in only when the command needs it.
- **Batch**: `--targets` runs a flow over many targets in parallel.
- **Safe defaults**: secrets never reach argv, env vars, templates or logs; a prompt is answered once, so a wrong credential cannot lock the account.

## Install

macOS or Linux, amd64 or arm64 (WSL2 works, Windows does not):

```bash
curl -fsSL https://raw.githubusercontent.com/fqix/autoflow/main/install.sh | sh
```

The script installs the latest release into `~/.local/bin` after checking its sha256. Options go after `sh -s --`: `--version vX.Y.Z`, `--dir <path>`, `--from-source` (Go 1.27+), `--uninstall` (keeps config and accounts). With Go: `go install github.com/fqix/autoflow/cmd/autoflow@latest`.

### Container

`ghcr.io/fqix/autoflow` (amd64, arm64; `:vX.Y.Z`, `:latest`, `:main`) holds the binary, a shell, `ssh` and gnome-keyring, runs as uid 10001 and reads the config from `/config`:

```bash
docker run --rm -v "$PWD/flows":/config:ro -e VPN_SEED ghcr.io/fqix/autoflow run <flow>
```

| Secrets in the container | How |
|---|---|
| none | `env` / `command` sources, a `totp` source for codes |
| secret store (`keychain`, `otp`, `pass`) | `-e AUTOFLOW_KEYRING_PASSWORD` (or `_FILE`) and `-v autoflow-keyring:/home/autoflow/.local/share/keyrings`; the password is all that protects the volume |
| a [store file](#store-file) or a [KeePass](#keepass) database | a volume on `/store`: `-e AUTOFLOW_STORE_FILE=/store/autoflow.json -e AUTOFLOW_OTP_KEY`, or `-e AUTOFLOW_KEEPASS_FILE=/store/secrets.kdbx` with `keepass.key` |

No Chromium in the image; `handoff` needs `docker run -it`; mounted files must be readable by uid 10001. `docker build .` builds it (`--build-arg GOPROXY=direct` where proxy.golang.org is unreachable).

### Platforms

| Feature | macOS | Linux |
|---|---|---|
| flows, batch, `keepass` | built in | built in |
| `keychain` / `otp` / `pass` storage | login keychain (`security`) | Secret Service (`secret-tool`; GNOME Keyring, KWallet, KeePassXC) |
| `otp add --qr` (file, clipboard, screen) | built in | built in for PNG, JPEG and GIF files; `wl-paste`/`xclip` for the clipboard, a screenshot tool for the screen |
| `browser` steps | `autoflow browser install` | same, plus `--with-deps` |

On a headless Linux server, start a Secret Service yourself (`gnome-keyring-daemon --unlock` inside `dbus-run-session`).

## Quick start

```bash
mkdir -p ~/.config/autoflow
cp examples/vpn-openconnect.yaml ~/.config/autoflow/10-vpn.yaml   # adapt to your setup
autoflow lint                       # validate the config
autoflow secrets check              # check every secret source (prints lengths only)
autoflow run vpn --dry-run          # show the plan: runs guards and checks, fetches no secret, runs no step
autoflow run vpn                    # run it; skipped when already connected
```

The config is `$AUTOFLOW_CONFIG`, else `~/.config/autoflow`: one file, or a directory whose `*.yaml` / `*.yml` files are merged (duplicate names are errors).

## Configuration reference

```yaml
version: 1
vars:                         # use as {{.vars.name}} in templates
  proxy: tp.example.com:443

secrets:                      # exactly one source per secret
  pw:   {keychain: {service: teleport, account: alice}}   # macOS keychain / Linux Secret Service; account is optional
  otp:  {cotp: {issuer: Teleport, label: alice}}         # master password from secret store service cotp-master unless master: <secret>
  seed: {env: VPN_SEED}
  vpn:  {totp: {seed: seed, digits: 6, period: 30, algorithm: sha1}}  # built-in RFC 6238
  tok:  {command: "op read op://vault/item/token"}      # stdout, trailing newline removed
  tp:   {otp: {name: teleport}}                          # an account managed by `autoflow otp`
  tpw:  {pass: {name: teleport}}                         # a password managed by `autoflow pass`
  kp:   {keepass: {entry: work/vpn, field: UserName}}    # a KeePass entry: its Password, a field, or with otp: true a code

otp_key: tok                  # optional: the secret that provides the OTP master key; nothing is read without it
keepass: {file: ~/secrets.kdbx, key: pw}   # optional: the KeePass database and the secret with its passphrase

inventory:                    # batch target groups (ssh aliases, kube contexts, ...)
  dev: [host-a, host-b]

flows:
  name:
    desc: description
    params:                   # pass with -p key=value, use as {{.params.key}}
      host: {desc: target, allow: [a, b], allow_from: dev, default: a}   # allow ∪ inventory[allow_from]; or required: true
    guards:
      - ssh_direct: "{{.params.host}}"                    # ssh -G check: refuse ProxyJump / ProxyCommand
    check: {run: "cmd", ok: 'regexp', not_ok: 'regexp', timeout: 30s,
            expires: 'Valid until:\s+(.+?) \[',   # optional: group 1 is the expiry time, shown by autoflow check
            expires_in: 'valid for (\S+?)\]'}      # optional: group 1 is the remaining lifetime (Go duration)
    steps:
      - name: optional display name
        run: "shell command"       # a string runs via /bin/sh -c; a list is exec'd directly (recommended)
        register: out              # later: {{.reg.out.out}} / {{.reg.out.rc}}
        when: 'reg.x.out contains "y"'      # an expression; the step runs when it is true
        retry: {times: 2, delay: 5s}
        timeout: 30s
        ignore_error: false              # true: keep going; register still records rc / out of the failure
        env: {KUBECONFIG: "{{.vars.kubeconfig}}"}   # run / interact: extra environment variables for the program
        cwd: ~/src/app                   # run / interact: its working directory
      - id: build                  # with an id: {{.steps.build.outcome}} / .rc / .outputs.<key>
        run: 'echo "tag=v1" >> "$AUTOFLOW_OUTPUT"'
        outputs: [tag]             # later: {{.steps.build.outputs.tag}}
        sensitive_outputs: []      # only via send_reg: build.<key>
      - run: [vault, read, -field=token, secret/x]
        register: tok
        sensitive: true            # never forwarded, logged or usable in templates; only via send_reg
      - interact:
          run: [prog, arg]
          answers:                 # exactly one of send (secret) / text (literal) / send_reg (register); may be left out when success is set
            - {expect: 'regexp', send: secret-name, max: 1}
            - {expect: 'Token:', send_reg: tok}
            - {expect: 'Continue\?', text: "y"}
          success: ['regexp']      # when set, must appear or the step fails
          fail: ['regexp']         # aborts immediately and is never retried
          echo: true               # forward output (secrets masked, control sequences stripped)
          handoff: false           # true: hand the terminal to you after login
      - ensure: other-flow         # or {flow: other, params: {k: v}}; the target needs a check
    on_fail:                       # runs when a step fails (or the check still fails afterwards)
      - run: 'echo {{quote .fail.step}} failed: {{quote .fail.error}} >> ~/autoflow-failures.log'   # quote keeps it shell-safe
```

- Templates are Go `text/template`; a missing key is an error. Data: `.vars`, `.params`, `.reg`, `.steps`, `.fail` (in `on_fail`), `.pass` ([Passwords](#passwords)). Functions: `env`, `contains`, `hasPrefix`, `hasSuffix`, `trim`, `lower`, `upper`, `quote` (a shell single-quoted literal).
- `autoflow lint` parses string-form commands as bash and reports syntax errors with line and column, templates included: build a command whose syntax comes from a template in list form.

## Commands and exit codes

| Command | Description |
|---|---|
| `autoflow list` | list flows, parameters and inventory groups |
| `autoflow lint` | validate references, regexps, templates, `when` expressions, shell syntax, parameter constraints and cycles |
| `autoflow check <flow> [-p k=v]` | run only the check: exit 0 when satisfied, 1 otherwise; shows the expiry if the check has `expires` / `expires_in` |
| `autoflow check --all [--json]` | run every flow's check and show which logins are valid and until when; a flow with one parameter that lists its values is checked for each |
| `autoflow run <flow> [-p k=v] [--dry-run] [--force]` | run a flow; `--force` ignores the top-level check |
| `autoflow exec <flow> [-p k=v] -- <command>` | run a command with the flow's login in place, see [below](#a-command-behind-a-login-autoflow-exec) |
| `autoflow doctor [flow]` | check what flows need: programs, secrets, the clock, the browser, valid logins; never logs in |
| `autoflow secrets check [name...]` | verify secret sources, printing only source and length |
| `autoflow proxy <flow> [-p k=v] [-v]` | run as an ssh ProxyCommand, see [below](#ssh-proxycommand-autoflow-proxy) |
| `autoflow browser install \| status` | download / check the Chromium used by `browser` steps |
| `autoflow otp ...` | manage TOTP accounts and their master key |
| `autoflow pass ...` | manage passwords; export / import passwords and TOTP accounts |
| `autoflow keepass ...` | create a KeePass database, write, import and export entries |
| `autoflow completion bash \| zsh \| fish \| powershell` | print a shell completion script |

Exit codes: `0` success, `1` failure, `2` usage or config error, `3` a prompt exceeded `max`, `4` a `fail` pattern matched, `124` timeout.

Every command takes `--help`; options go after the subcommand, and an option a command does not use is an error. Completion (`eval "$(autoflow completion bash)"`, `source <(autoflow completion zsh)`, `autoflow completion fish > ~/.config/fish/completions/autoflow.fish`) also completes flow names, `-p` names and values, `--targets` and secret names from the config in use.

### Alfred (macOS)

`contrib/alfred` is an [Alfred](https://www.alfredapp.com/) workflow (Powerpack). Every release from v0.13.0 carries it: download [`autoflow.alfredworkflow`](https://github.com/fqix/autoflow/releases/latest/download/autoflow.alfredworkflow) and open it to import it (importing it again updates it). To build it yourself, run `contrib/alfred/build.sh` in a clone on macOS and open `dist/autoflow.alfredworkflow`.

| Keyword | Enter | Also |
|---|---|---|
| `af <flow>` | `autoflow run` | for a flow with a `check`: ⌘ runs only the check, ⌥ adds `--force` |
| `otp <name>` | copies the code (the next one when this one is about to expire) | ⌃ deletes the account; `otp add <name>` adds one from a QR code on the screen or the clipboard, or a typed link or seed |
| `pw <name>` | copies the password | ⇧ copies the user name, ⌘ opens the URL, ⌥ replaces the password with a generated one, ⌃ deletes it; `pw add <name> [user] [URL]` stores a typed one, the one on the clipboard (then cleared) or a generated one |

Every action is an object of its own in Alfred's workflow editor, reached through a connection that carries its modifier key, so a key can be changed there. Results come as notifications, posted with osascript (Alfred's own do not reach Notification Center on every macOS), so macOS lists them under Script Editor, whose notifications have to be allowed in System Settings; flow output goes to `~/Library/Logs/autoflow-alfred.log`. Copied codes and passwords are marked concealed and transient, so clipboard histories skip them, and are cleared after 30 seconds; secrets typed in a dialog or taken from the clipboard reach autoflow on stdin. Alfred runs the workflow without a terminal or your shell profile: `autoflow` is looked up in `~/.local/bin`, `~/go/bin` and Homebrew's folders, exported variables such as `AUTOFLOW_CONFIG` go in the workflow's environment variables, the master key and the KeePass passphrase have to come from `otp_key` and `keepass.key`, and flows with `handoff` or with parameters that have no default stay in the terminal.

## OTP accounts

autoflow keeps TOTP accounts in the OS secret store (service `autoflow-otp`); use one with `secrets: {x: {otp: {name: teleport}}}`.

```bash
autoflow otp add teleport                 # an otpauth:// link or Base32 seed, from the terminal (a * per character) or a pipe
autoflow otp add github --qr screen       # or --qr <image file> / --qr clipboard (macOS: needs Screen Recording for the terminal)
autoflow otp import --qr ~/export.png     # every account of a Google Authenticator export code (--dry-run first)
autoflow otp import-cotp --dry-run        # migrate cotp accounts
autoflow otp list [--codes]               # names and parameters; --codes adds the current codes
autoflow otp code teleport                # the current code on stdout
autoflow otp rm vpn --yes                 # delete (irreversible)
```

`add` never takes the seed as an argument and prints the current code to compare with your phone; `otp <command> --help` has the details. `--keychain <path>` (macOS) uses another keychain file.

### Master key

With a master key the store holds only ciphertext (AES-256-GCM, one derived key per account), and every command and flow that uses an account needs the key. Without one, accounts are plain `otpauth://` links that any process running as you can read.

```bash
autoflow otp key new | pass insert -m autoflow/otp-key                            # print a new key, once
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate           # encrypt the accounts (--dry-run first)
autoflow otp key status                                                           # protected or not, and is the key the right one
AUTOFLOW_OTP_KEY=$(pass show old) AUTOFLOW_OTP_KEY_NEW=$(pass show new) autoflow otp key rotate
```

- The key comes from `AUTOFLOW_OTP_KEY`, else the file `AUTOFLOW_OTP_KEY_FILE` names, else the secret the config names as `otp_key` (a `keychain`, `keepass`, `command` or `env` source), else the terminal. It is fetched before a flow starts; without it and without a terminal the command exits with 2 and nothing runs. A flow that sends no OTP, `--dry-run` and `otp key status` need no key.
- Give it per command rather than `export`ing it; autoflow removes it from the environment of what it starts.
- There is no way back to plain storage and no recovery: lose the key, and every account has to be enrolled again.
- `otp_key` is a convenience, not a barrier: a keychain item handed out without asking lets any process of yours get codes again. Create the item with `-T ""` (macOS) to be asked each time:
  ```bash
  security add-generic-password -s autoflow -a AUTOFLOW_OTP_KEY -w                                # macOS; then otp-master: {keychain: {service: autoflow, account: AUTOFLOW_OTP_KEY}}
  secret-tool store --label 'autoflow OTP master key' service autoflow account AUTOFLOW_OTP_KEY   # Linux
  ```

### Store file

Without a keychain or a Secret Service (a container, a server), `AUTOFLOW_STORE_FILE=<file>` keeps OTP accounts and passwords in that file instead. It holds only entries encrypted with the [master key](#master-key) (the first write records which one), has mode 0600 and is written under a lock. `keychain` sources still read the platform store. `autoflow pass export` / `import` move entries between a keychain and a file.

## Passwords

`autoflow pass` keeps passwords next to the OTP accounts, under the same master key; a password and an OTP account with the same name are one login. Passwords are never stored in the clear: a store without a master key takes none.

```bash
autoflow pass add teleport --user alice --url https://tp.example.com   # asks twice (a * per character), or reads a pipe
autoflow pass gen vpn --length 32 --no-symbols     # store a random password and print it once
autoflow pass list                                 # name, user, URL, and whether a password / an OTP account is stored
autoflow pass show teleport                        # the password on stdout
autoflow pass export --out backup.json             # passwords and OTP accounts as JSON, still encrypted (--plain: in the clear)
autoflow pass import backup.json --dry-run         # keeps what is stored unless --force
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

- `{{.pass.<name>.user}}` and `{{.pass.<name>.url}}` read an entry's user name and URL, which are stored in the clear and need no key (`{{index .pass.<name> "url"}}` for one that may be empty). The name is written out, so a missing entry stops the flow before its first step. The password only leaves the store through `send`.
- An encrypted export opens only with the same master key and under the same names; an import stores everything under the target's own key.

## KeePass

A `keepass` source reads an entry of a KeePass database (`.kdbx`), which autoflow reads and writes itself ([gokeepasslib](https://github.com/tobischo/gokeepasslib)); KeePassXC and the KeePass apps open the same file.

```bash
autoflow keepass init                                   # a new KDBX 4 database; the passphrase is asked for twice
autoflow keepass set work/vpn                           # the password; --field UserName|URL|Notes|otp|... for another field
pbpaste | autoflow keepass set work/vpn --field otp --force   # the otpauth:// link that otp: true reads
autoflow keepass import --all --prefix autoflow/        # copy autoflow's pass / otp entries; --secret <secret>=<entry>[#field] for config secrets
autoflow keepass export --all --prefix autoflow/ --out kp.json   # back again: a file that autoflow pass import reads
autoflow keepass ls                                     # the entry paths
```

```yaml
keepass:
  file: ~/Sync/secrets.kdbx                  # optional: else $AUTOFLOW_KEEPASS_FILE, else ~/.local/share/autoflow/secrets.kdbx
  key: keepass-pw                            # the secret with the passphrase (keychain, command or env)
  key_file: ~/.config/autoflow/keepass.key   # optional
secrets:
  keepass-pw: {keychain: {service: autoflow, account: keepass}}
  vpn_pw:     {keepass: {entry: work/vpn}}                   # the Password
  vpn_user:   {keepass: {entry: work/vpn, field: UserName}}  # another field, by its KeePass name
  vpn_otp:    {keepass: {entry: work/vpn, otp: true}}        # a TOTP code from the otp field
```

- An entry is its path below the root group (`group/title`), as `autoflow keepass ls` shows it. A missing field, or a path two entries share, is an error.
- The passphrase comes from `keepass.key`, else the terminal, before a flow starts (without either it is an error); a wrong one stops with exit code 2 before anything is sent. A run decrypts the file once (about half a second) and keeps only the entries the config names.
- autoflow opens KDBX 3.1 and 4 with Argon2d or AES-KDF, not Argon2id (switch to Argon2d in KeePassXC), and writes only KDBX 4.
- `set` and `import` change an entry only with `--force`, keeping its earlier state in its history. Writes replace the file atomically and are refused when it changed meanwhile: close the database in KeePassXC first.
- `export` writes the format of `autoflow pass export` (encrypted with the master key unless `--plain`): Password, UserName and URL become a password entry, the `otp` field an OTP account; other fields are left out and named. A path with `/` cannot be a name there: use `--prefix` or name the entries. To back up the database itself, copy the `.kdbx` file.
- `gopass` sources were removed in v0.11.0: copy entries over with `command` sources (`gopass show -o <entry>`) and `autoflow keepass import --secret`.

## Advanced flows

### Conditions (when)

```yaml
  - run: [kubectl, cordon, "{{.params.node}}"]
    when: 'params.node != "" && reg.nodes.out contains "NotReady"'
  - run: [./rollback.sh]
    when: 'steps.deploy.outcome == "failure" || reg.probe.rc != 0'
```

`when` is an [expr](https://expr-lang.org) expression that must be a boolean (test `params.host != ""`, not `params.host`). It reads `vars`, `params`, `reg.<name>.rc` / `.out`, `steps.<id>.outcome` / `.rc` / `.outputs.<key>` and `fail.step` / `fail.error`, never a secret; lint rejects names that do not exist, and reading the register of a step that did not run is an error. Operators include `== != < > && || !`, `contains`, `startsWith`, `endsWith`, `matches` and `in`.

### Cleanup, environment and sensitive output

- `on_fail` steps run in order when a step fails (after its retries), the check still fails afterwards, or on Ctrl-C. They read `{{.fail.step}}` and `{{.fail.error}}`; a failing cleanup step is logged and the flow returns the original error.
- `env` and `cwd` apply to one `run` or `interact` step. Values are templates and never hold a secret; `cwd` may start with `~/`.
- `sensitive: true` keeps a registered output in memory only; it reaches a prompt only through `send_reg`.

### Passing values between steps (outputs)

A step with an `id` appends `key=value` lines (or `key<<DELIM` ... `DELIM`) to `$AUTOFLOW_OUTPUT` and declares the keys, like GitHub Actions' `$GITHUB_OUTPUT`:

```yaml
steps:
  - id: resolve
    run: 'echo "digest=$(crane digest ghcr.io/example/web:1.4)" >> "$AUTOFLOW_OUTPUT"'
    outputs: [digest]
  - run: [kubectl, set, image, deploy/web, "web=ghcr.io/example/web@{{.steps.resolve.outputs.digest}}"]
```

A declared output that was not written fails the step; `sensitive_outputs` keeps a value out of templates and logs (`send_reg: <id>.<key>`). `steps.<id>.outcome` is `success`, `failure`, `cancelled` or `skipped`. Example: [examples/outputs.yaml](examples/outputs.yaml).

### Dependency graphs (needs)

```yaml
flows:
  release-preflight:
    max_parallel: 3
    steps:
      - {id: cluster-a, run: [kubectl, --context, kind-a, get, nodes], register: nodes_a}
      - {id: cluster-b, run: [kubectl, --context, kind-b, get, nodes], register: nodes_b}
      - {id: summary, needs: [cluster-a, cluster-b], run: [sh, -c, 'echo "$1 / $2"', sh, "{{.reg.nodes_a.rc}}", "{{.reg.nodes_b.rc}}"]}
```

Steps with `needs` run as a graph, independent ones in parallel (up to `max_parallel`, default 4). The first failure cancels the rest and runs `on_fail`; `ignore_error` or a skipped step unblocks its dependents. A step may only read what it needs. Example: [examples/dag.yaml](examples/dag.yaml).

### Handing the terminal back (handoff)

With `handoff: true` an interact step hands the terminal to you once a `success` pattern matches (or every answer was used): you land in the remote shell right after the OTP. Without `answers` it hands over as soon as `success` shows. It needs an interactive terminal, cannot run in batch, and a run has one at most; add a `success` pattern where a prompt may not appear at all (a reused ssh ControlMaster).

### A command behind a login (autoflow exec)

```bash
autoflow exec teleport -- kubectl get pods -o json | jq '.items | length'
```

The flow's check runs first. When it passes, the command starts right away; otherwise the flow logs in, with its output on stderr, and commands started side by side log in once. The command then takes autoflow's place: it has the terminal and the signals, and its exit code is the one you see. When the login fails the command does not start and the exit code is the flow's. The flow needs a `check` and cannot have a `handoff` or `proxy` step.

### Browser logins (browser step)

For web systems you run yourself (an internal Grafana, an SSO page with TOTP), a `browser` step drives a headless Chromium through [Playwright](https://playwright.dev) with the same secrets as `interact`. Install it once with `autoflow browser install` (about 800 MB).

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

- Actions: `goto`, `fill` (`text` / `send` / `send_reg` / `from`), `click`, `press`, `select`, `read`, `wait_for`, `wait_url`, `frame`, `window`, and `if` on what was read. [examples/authentication-test.yaml](examples/authentication-test.yaml) shows each of them against a public practice site.
- The page text is matched against `fail` after every action (exit 4, no retry).
- With `state`, the session is saved to `~/.local/state/autoflow/browser/<state>.json` (mode 0600; treat it like a password) and `check.browser` reuses it. `headed: true` shows the window.
- Public logins such as Google or GitHub block automated browsers; use tokens there.

### ssh ProxyCommand (autoflow proxy)

`autoflow proxy` answers the bastion's prompts and then passes the stream through, so ssh, scp, rsync, git and VS Code Remote-SSH reach hosts behind an MFA bastion without typing anything.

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

- Once the target's SSH banner arrives, answers, `fail` patterns and the timeout stop, so long-lived connections are never cut. autoflow is silent unless the login fails (`-v` logs to stderr).
- Parallel connections log in one at a time, and an OTP ledger in `~/.local/state/autoflow` keeps two processes from sending the same code.
- Add `guards: [{ssh_direct: bastion}]`, and `ControlMaster auto` / `ControlPersist` on the bastion so later connections need no OTP. The proxy step is the flow's last; the flow has no top-level `check` and no handoff, and cannot run in batch or with `autoflow run`. Example: [examples/ssh-proxycommand.yaml](examples/ssh-proxycommand.yaml).

## Batch runs

```bash
autoflow run kube-nodes --targets dev                 # expand inventory group dev
autoflow run kube-nodes --targets dev,prod-cluster --parallel 8 --fail-fast
autoflow check kube-api --targets dev --json          # batch check, JSON on stdout
```

| Option | Description |
|---|---|
| `--targets` | comma-separated inventory groups (expanded) or single targets |
| `--target-param` | the parameter that receives the target; optional when the flow has one |
| `--parallel` | concurrency, default 4 |
| `--fail-fast` | start no new targets after a failure |
| `--json` | print the summary as JSON; command output goes to `results[].output` |

All targets are validated before any runs (one invalid target exits 2); output is prefixed with `[target] `; each target ends `ok`, `skipped` (check passed), `planned` (dry-run), `failed` or `not_run`, and the exit code is 0 only when every target succeeded. Targets that `ensure` the same login flow log in once.

## Security model

- Secrets are fetched only when a prompt matches and are written to the pty; they never appear in argv, env vars or templates, and are replaced with `******` in output.
- A `fail` match, a prompt seen more than `max` times (default 1), or a failed step that already sent a secret is **never retried**: retrying burns OTPs and risks a lockout. `autoflow doctor` looks for the cause without logging in.
- An OTP code is never sent twice, within one run or across processes.
- `params.allow` / `allow_from` restrict parameter values, and `ssh_direct` keeps credentials away from unexpected jump hosts.
- [KeePass](#keepass) entries are only as safe as the database's passphrase (and key file): keep the passphrase where `keepass.key` asks you (a keychain item created with `-T ""`) rather than in a variable, and the database file where only you can read it.
- Secrets and TOTP seeds live on this machine, so the second factor is as strong as the machine. A [master key](#master-key) keeps the seeds encrypted in the secret store, and stored [passwords](#passwords) always are.

Found a way around one of these? Please report it privately: see [SECURITY.md](SECURITY.md).

## Project status

autoflow is pre-1.0: the config schema and the command line can still change between minor versions. A breaking change carries `!` or `BREAKING CHANGE:` in its commit message, and each [release](https://github.com/fqix/autoflow/releases) lists the changes since the one before.

## Contributing

Issues and pull requests are welcome in the [issue tracker](https://github.com/fqix/autoflow/issues). For a bug, the failing output and the same flow with `--dry-run` (which fetches no secret) usually suffice; never paste a password, a TOTP seed or a master key. Security problems go privately, as [SECURITY.md](SECURITY.md) describes.

```bash
go build -o bin/autoflow ./cmd/autoflow
go vet ./... && go test -race -count=1 ./...     # what CI runs
golangci-lint run
go run ./cmd/autoflow lint -c examples           # the shipped examples must stay valid
docker run --rm -v "$PWD":/src -w /src golang:1.27-trixie bash scripts/e2e/run.sh   # Linux end-to-end tests
```

- Go 1.27+ on macOS or Linux; the code stays cgo-free. Some tests skip without what they need (macOS keychain, `autoflow browser install`).
- A change in behaviour also updates both READMEs, the command's `--help` and, where it helps, [examples/](examples/README.md). Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
- Pull requests are merged Prow-style: a maintainer comments `/lgtm` and `/approve`; once the checks pass the pull request is merged with a merge commit.

## Acknowledgements

autoflow stands on [creack/pty](https://github.com/creack/pty) (pseudo-terminals), [cobra](https://github.com/spf13/cobra) (command line), [expr](https://github.com/expr-lang/expr) (`when` conditions), [mvdan/sh](https://github.com/mvdan/sh) (shell syntax checks in lint), [heimdalr/dag](https://github.com/heimdalr/dag) (dependency graphs), [playwright-go](https://github.com/mxschmitt/playwright-go) (browser steps), [gokeepasslib](https://github.com/tobischo/gokeepasslib) (KeePass databases), and [yaml.v3](https://github.com/go-yaml/yaml).

## License

[MIT](LICENSE)
