# autoflow

**Describe the prompts in YAML; autoflow runs the command in a pty and answers them.**

[![CI](https://github.com/fqix/autoflow/actions/workflows/ci.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/ci.yml)
[![Image](https://github.com/fqix/autoflow/actions/workflows/image.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/image.yml)
[![Release](https://img.shields.io/github/v/release/fqix/autoflow)](https://github.com/fqix/autoflow/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/fqix/autoflow)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

English | [简体中文](README.zh-CN.md)

Config-driven terminal automation. You describe in YAML *which command to run, which prompts to expect and what to answer*; autoflow runs it in a pseudo-terminal (pty) and answers for you. MFA logins (Teleport, JumpServer) are one use case: a new system means more config, not another expect script.

A whole flow fits in one file. This one runs as it is:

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

The token is read from its source only when the prompt appears, typed into the pty, and masked in the output. Real flows take it from the keychain, a TOTP account or a password store, and add a `check` so that a session that is still valid is not logged in again: see [examples/](examples/README.md).

## Contents

- [Features](#features)
- [Install](#install) · [Quick start](#quick-start)
- [Configuration reference](#configuration-reference) · [Commands and exit codes](#commands-and-exit-codes)
- Secrets: [OTP accounts](#otp-accounts) · [Passwords](#passwords) · [KeePass](#keepass)
- [Advanced flows](#advanced-flows) · [Batch runs](#batch-runs)
- [Security model](#security-model)
- [Project status](#project-status) · [Contributing](#contributing) · [Acknowledgements](#acknowledgements) · [License](#license)

## Features

- **Answers prompts**: regexps matched in a pty, answered from the keychain, a TOTP account, a command or an env var. Afterwards the terminal can be handed back to you (`handoff`), or the flow can be an ssh `ProxyCommand` so ssh / scp / rsync / VS Code Remote-SSH pass an MFA bastion on their own.
- **Multi-step flows**: `run` / `interact` / `ensure` / `browser` steps with `when`, `retry`, `timeout`, `register`, in order or as a dependency graph (`needs`); named outputs between steps; `on_fail` cleanup.
- **Idempotent**: a flow with a `check` is skipped when the check already passes.
- **Batch**: `--targets` runs a flow over many targets in parallel, with a summary table or `--json`.
- **Safe defaults**: secrets never appear in argv, env vars, templates or logs; a prompt is answered at most once, so a wrong credential cannot lock the account.

## Install

macOS or Linux, amd64 or arm64 (Windows is not supported; WSL2 works):

```bash
curl -fsSL https://raw.githubusercontent.com/fqix/autoflow/main/install.sh | sh
```

The script downloads the latest release, verifies its sha256 and installs `autoflow` into `~/.local/bin` without sudo. Options go after `sh -s --`:

| Option | Meaning |
|---|---|
| `--version v0.1.0` | a specific release (default: latest; also `AUTOFLOW_VERSION`) |
| `--dir /usr/local/bin` | install directory (default `~/.local/bin`; also `AUTOFLOW_INSTALL_DIR`) |
| `--from-source` | build with `go install` instead of downloading (needs Go 1.27+) |
| `--uninstall` | remove the binary; config, state and OTP accounts are kept |

With Go 1.27+: `go install github.com/fqix/autoflow/cmd/autoflow@latest`.

### Container

Images for amd64 and arm64 are published to `ghcr.io/fqix/autoflow`: `:vX.Y.Z` and `:latest` with each release, `:main` from the main branch. They hold the binary with a shell, `ssh` and a secret store (gnome-keyring), run as uid 10001 and read the config from `/config`.

```bash
docker run --rm -v "$PWD/flows":/config:ro -e VPN_SEED ghcr.io/fqix/autoflow run <flow>
# with the secret store: a keyring password, and a volume that keeps the keyring
docker run --rm -it -v autoflow-keyring:/home/autoflow/.local/share/keyrings -e AUTOFLOW_KEYRING_PASSWORD ghcr.io/fqix/autoflow otp add vpn
docker build -t autoflow --build-arg VERSION=$(git describe --tags --always) .   # or build it; add --build-arg GOPROXY=direct if proxy.golang.org is unreachable
```

- The secret store starts only when the container gets a keyring password, in `AUTOFLOW_KEYRING_PASSWORD` or in the file `AUTOFLOW_KEYRING_PASSWORD_FILE` names: `keychain` / `otp` sources and `autoflow otp` then work as on a Linux desktop. The password unlocks the keyring, or creates it the first time; a wrong one exits with 2. Without the volume the keyring is gone with the container.
- That password is all that protects the volume: whoever can start the container with it can read what is stored. A [master key](#master-key) still encrypts OTP accounts on top of it.
- Without a keyring password there is no secret store: use `env` or `command` sources, and a `totp` source for codes. OTP accounts and passwords can also live in a [store file](#store-file) on a volume, which needs the master key but no keyring: `-e AUTOFLOW_STORE_FILE=/store/autoflow.json -e AUTOFLOW_OTP_KEY -v autoflow-store:/store`.
- A `keepass` source needs the database on a volume (`-e AUTOFLOW_KEEPASS_FILE=/store/secrets.kdbx -v autoflow-store:/store`) and its passphrase through `keepass.key`, for example an `env` source; `autoflow keepass init` creates it there.
- No Chromium and no QR decoder, so no browser steps and no `--qr`. A flow with `handoff` needs `docker run -it`.
- Mounted files have to be readable by uid 10001.

### Platforms

| Feature | macOS | Linux |
|---|---|---|
| pty engine, flows, batch | built in | built in |
| `keychain` secrets, `autoflow otp` and `autoflow pass` storage | login keychain via `security` | Secret Service via `secret-tool` (libsecret-tools; GNOME Keyring, KWallet, KeePassXC) |
| `otp add --qr <image>` | CoreImage, nothing to install | `zbarimg` (zbar-tools) |
| `otp add --qr clipboard` | built in | `wl-paste` (Wayland) or `xclip` (X11), plus `zbarimg` |
| `otp add --qr screen` | `screencapture` | `grim` + `slurp`, `gnome-screenshot`, `spectacle` or ImageMagick `import`, plus `zbarimg` |
| `browser` steps (web logins) | `autoflow browser install` (Playwright driver + Chromium) | same, plus `--with-deps` for Chromium's system libraries |
| `keepass` secrets, `autoflow keepass` | built in, no KeePass program needed | built in, no KeePass program needed |

On a headless Linux server, start a Secret Service yourself (for example `gnome-keyring-daemon --unlock` inside `dbus-run-session`).

## Quick start

```bash
mkdir -p ~/.config/autoflow
cp examples/vpn-openconnect.yaml ~/.config/autoflow/10-vpn.yaml   # adapt to your setup
autoflow lint                       # validate the config
autoflow secrets check              # check every secret source (prints lengths only)
autoflow run vpn --dry-run          # show the plan: runs guards and checks, fetches no secret, runs no step
autoflow run vpn                    # run it; skipped when already connected
```

More examples are in [examples/](examples/README.md). The config is `$AUTOFLOW_CONFIG`, else `~/.config/autoflow`: one file, or a directory whose `*.yaml` / `*.yml` files are merged (duplicate names are errors).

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
  tok:  {command: "gopass show -o x"}                    # stdout, trailing newline removed
  tp:   {otp: {name: teleport}}                          # an account managed by `autoflow otp`
  tpw:  {pass: {name: teleport}}                         # a password managed by `autoflow pass` (see "Passwords")
  kp:   {keepass: {entry: work/vpn, field: UserName}}    # an entry of the KeePass database: its Password, a field, or with otp: true a code (see "KeePass")

otp_key: tok                  # optional: the secret that provides the OTP master key (see "Master key"); nothing is read without it
keepass: {file: ~/secrets.kdbx, key: pw}   # optional: the KeePass database behind keepass sources and the secret with its passphrase (see "KeePass")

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
        when: 'reg.x.out contains "y"'      # an expression; the step runs when it is true (see Conditions)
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

Templates use Go `text/template`; referencing a missing key is an error. Data: `.vars`, `.params`, `.reg`, `.steps`, `.fail` (in `on_fail`) and `.pass` (the user name and URL of a stored login, see [Passwords](#passwords)). Functions: `env`, `contains`, `hasPrefix`, `hasSuffix`, `trim`, `lower`, `upper`, and `quote` (a shell single-quoted literal, for string-form commands).

String-form commands (`run`, `interact.run`, `check.run`, the same in `on_fail`, and the `command` secret source) still run with `/bin/sh -c`, but `autoflow lint` parses them as bash first and reports a syntax error with its line and column. Each `{{...}}` is replaced by a placeholder word of the same length for this, so a template that produces shell syntax itself (an unbalanced quote, a `fi`) is reported too: build such a command from list form instead.

## Commands and exit codes

| Command | Description |
|---|---|
| `autoflow list` | list flows, parameters and inventory groups |
| `autoflow lint` | validate references, regexps, templates, `when` expressions, shell syntax, parameter constraints and cycles |
| `autoflow check <flow> [-p k=v]` | run only the check: exit 0 when satisfied, 1 otherwise; shows when the session expires if the check has `expires` / `expires_in` |
| `autoflow run <flow> [-p k=v] [--dry-run] [--force]` | run a flow; `--force` ignores the top-level check |
| `autoflow secrets check [name...]` | verify secret sources, printing only source and length |
| `autoflow proxy <flow> [-p k=v] [-v]` | run as an ssh ProxyCommand, see below |
| `autoflow browser install \| status` | download / check the Chromium used by `browser` steps |
| `autoflow otp ...` | manage TOTP accounts and their master key, see below |
| `autoflow pass ...` | manage passwords; export / import passwords and TOTP accounts, see below |
| `autoflow keepass ...` | create a KeePass database, write entries, copy autoflow's entries or config secrets into it and export entries for `autoflow pass import`, see [KeePass](#keepass) |
| `autoflow completion bash \| zsh \| fish \| powershell` | print a shell completion script |

Exit codes: `0` success, `1` failure, `2` usage or config error, `3` a prompt exceeded `max`, `4` a `fail` pattern matched, `124` timeout.

Every command and subcommand takes `--help`, which lists the options it accepts; an option a command does not use is an error. Options go after the subcommand (`autoflow otp list --json`) and may follow the positional arguments. Long options take two dashes (`--dry-run`); `-c`, `-p` and `-v` are the short forms of `--config`, `--param` and `--verbose`.

### Shell completion

```bash
eval "$(autoflow completion bash)"                                    # bash: add to ~/.bashrc
source <(autoflow completion zsh)                                     # zsh: add to ~/.zshrc, after compinit
autoflow completion fish > ~/.config/fish/completions/autoflow.fish   # fish: once
```

Tab completes commands, options, flow names, `-p` names and values, `--targets` and secret names, from the config in use (`-c <path>` earlier on the line is honoured). An `AUTOFLOW_CONFIG=...` prefix on the same line is not seen: export it or use `-c`. The scripts are generated by cobra (`autoflow completion <shell> --help` has the details for each shell); after an upgrade, regenerate a script that was saved to a file.

### Alfred (macOS)

`contrib/alfred` is an [Alfred](https://www.alfredapp.com/) workflow (Powerpack). Build it in a clone and open the result to import it:

```bash
contrib/alfred/build.sh            # writes dist/autoflow.alfredworkflow
open dist/autoflow.alfredworkflow
```

| Keyword | Lists | Enter |
|---|---|---|
| `af` | flows, with their `desc` | runs `autoflow run <flow>`; for a flow with a `check`, ⌘ Enter runs only the check (`autoflow check`) and ⌥ Enter ignores it (`autoflow run --force`) |
| `otp` | OTP accounts whose name, issuer or account contains the words typed | copies `autoflow otp code <name>`; ⌃ Enter deletes the account (`otp rm`) once a dialog confirms it |
| `otp add <name>` | ways to add the account | `autoflow otp add <name>` from a QR code on the screen (`--qr screen`), a QR image on the clipboard (`--qr clipboard`), or an otpauth:// link or Base32 seed typed in a dialog |
| `pw` | logins that have a stored password | copies `autoflow pass show <name>`; ⌃ Enter deletes the password (`pass rm`) once a dialog confirms it |
| `pw add <name> [user] [URL]` | ways to add the password | `autoflow pass add` with a password typed twice in a dialog, or `autoflow pass gen`, whose password is copied |

The workflow tells how an action went in a notification (`af` also posts one when it starts): the result and the last line of output (on failure the last `❌` line), and appends the whole output to `~/Library/Logs/autoflow-alfred.log`. A code or password goes from autoflow to the pasteboard through a pipe, marked concealed and transient (nspasteboard.org) so that clipboard histories, Alfred's included, skip it, and is cleared after 30 seconds unless something else was copied meanwhile. A password or seed typed in a dialog reaches autoflow on stdin, never as an argument. The icons are drawn in `contrib/alfred/icons/*.svg`; `build.sh` renders them with AppKit. Alfred starts the workflow without a terminal and without your shell profile:

- `autoflow` and the commands that flows run are looked up in `~/.local/bin`, `~/go/bin`, `/opt/homebrew/bin`, `/usr/local/bin` and the system directories;
- variables your shell exports (`AUTOFLOW_CONFIG`, `AUTOFLOW_OTP_KEY_FILE`, `AUTOFLOW_STORE_FILE`, ...) are not seen: set them as the workflow's environment variables in Alfred;
- the notifications are posted with osascript (Alfred's own do not reach Notification Center on every macOS), so macOS lists them under Script Editor: allow its notifications in System Settings;
- nothing can be asked on the terminal, so give the master key through `otp_key` and the KeePass passphrase through `keepass.key`, and run flows with `handoff` or without defaults for their parameters from a terminal.

## OTP accounts

autoflow keeps TOTP accounts in the OS secret store (service `autoflow-otp`), so cotp is optional. Use one in a flow with `secrets: {x: {otp: {name: teleport}}}`.

```bash
autoflow otp add teleport                 # prompts for an otpauth:// link or Base32 seed (no echo)
pbpaste | autoflow otp add vpn --issuer VPN --digits 8     # from a pipe; flags apply to bare seeds
autoflow otp add github --qr ~/Desktop/qr.png              # from a QR code image file
autoflow otp add github --qr clipboard                     # from an image on the clipboard (e.g. ⌃⇧⌘4 on macOS)
autoflow otp add github --qr screen                        # drag-select the QR code on screen
autoflow otp list                         # names and parameters only, never the seed
autoflow otp list --codes                 # the same plus each account's current code and the seconds it stays valid
autoflow otp code teleport                # current code on stdout, seconds left on stderr
autoflow otp rm vpn --yes                 # delete (irreversible)
autoflow otp import --qr screen --dry-run                  # preview every account in a Google Authenticator export code
autoflow otp import --qr ~/Desktop/export.png              # import them, named after their issuer
autoflow otp import-cotp --dry-run        # preview migrating every cotp account
autoflow otp import-cotp --issuer 'teleport*'              # import matching accounts
```

- `add` reads the seed from a terminal (no echo), a pipe or a QR code, never from an argument, and prints the current code afterwards so you can compare it with your phone. `--qr` takes one account: a plain `otpauth://` code or a Google Authenticator export code with a single account. On macOS `--qr screen` needs the Screen Recording permission for your terminal.
- `import --qr` stores every account in the image: Google Authenticator export codes (Transfer accounts → Export accounts) and plain codes. A large export is split over several codes; import each in turn. Accounts are named after their issuer (`github`), or issuer and account (`github-alice`) when that name is taken. An account that is already stored keeps its name and is left alone unless `--force`, so repeating an import is safe. `--issuer <glob>` selects, `--dry-run` previews; HOTP and MD5 are skipped.
- `import-cotp` migrates cotp accounts the same way (master password from the secret store, `--cotp-master`, default `cotp-master`).
- `list` never reads a seed. `list --codes` and `code` print codes on stdout: use them on your own terminal.
- `--keychain <path>` (macOS) uses a keychain file other than the default.

### Master key

By default an account is stored as a plain `otpauth://` link, which any process running as you can read from the secret store without being asked. With a master key the store holds only ciphertext (AES-256-GCM, one derived key per account), and every `otp` command and every flow that uses an account needs the key.

```bash
autoflow otp key new | pass insert -m autoflow/otp-key                            # print a new key, once; keep it in a password manager
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate --dry-run # which accounts would be encrypted
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate           # encrypt them and record the key's id
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow run teleport              # from now on: the key, for this one command
autoflow otp key status                                                           # protected or not, and is the key at hand the right one
AUTOFLOW_OTP_KEY=$(pass show old) AUTOFLOW_OTP_KEY_NEW=$(pass show new) autoflow otp key rotate
```

- **Where the key comes from**, in order: `AUTOFLOW_OTP_KEY`; the file named by `AUTOFLOW_OTP_KEY_FILE` (not readable by group or others); the secret named by `otp_key` in the config, if any; a prompt on the terminal (no echo, gives up after one minute; a key that is about to become the store's key is asked for twice). autoflow never stores the key.
- The key is fetched before a flow starts, never in the middle of a login. Without a key and without a terminal (CI, a service) the command exits with code 2 and nothing is run. A flow that sends no OTP, `--dry-run` and `otp key status` need no key.
- Give the key per command, as above; do not `export` it in a shell profile. autoflow removes `AUTOFLOW_OTP_KEY` from the environment of everything it starts, but other processes of the same user can see the environment autoflow itself was started with (`ps eww`); the file variant avoids that.
- A wrong key is reported as such, and a value copied onto another account does not decrypt. Issuer and account names stay readable next to each item.
- `rotate` re-encrypts with the key in `AUTOFLOW_OTP_KEY_NEW` (or `_NEW_FILE`) and can be repeated after an interruption. There is no way back to plain storage and no recovery: lose the key, and every account has to be enrolled again.
- A store that was never migrated keeps working without a key.

To skip typing the key, name a secret that holds it with the top-level `otp_key` (any `keychain`, `keepass`, `command` or `env` source). Nothing is read without it, and the `otp` commands read the config (`-c`) for this one setting:

```yaml
secrets:
  otp-master: {keychain: {service: autoflow, account: AUTOFLOW_OTP_KEY}}   # or {command: "pass show autoflow/otp-key"}
otp_key: otp-master
```

```bash
security add-generic-password -s autoflow -a AUTOFLOW_OTP_KEY -w                                # macOS: asks for the value
secret-tool store --label 'autoflow OTP master key' service autoflow account AUTOFLOW_OTP_KEY   # Linux: asks for the value
```

`otp_key` is a convenience, not a barrier: a keychain item added like this is handed out without asking, so every process running as you can get codes again; what remains is that the seeds are not stored in the clear. A source that asks you each time keeps the protection: on macOS add `-T ""` when creating the item (macOS then asks for the keychain password on every read; answer "Allow", not "Always Allow"), on Linux use a `command` source with a password manager that asks.

### Store file

On a machine without a keychain or a Secret Service (a container, a server without a desktop session), name a file in `AUTOFLOW_STORE_FILE`: OTP accounts and passwords are then kept in it instead.

```bash
export AUTOFLOW_STORE_FILE=~/.local/share/autoflow/store.json
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp add teleport      # the first write records the master key
autoflow otp key status                                                        # says which file is in use
autoflow pass export --out backup.json                                         # where the keychain is: an encrypted export ...
AUTOFLOW_STORE_FILE=store.json AUTOFLOW_OTP_KEY=... autoflow pass import backup.json   # ... goes into a store file with the same key
```

- The file only holds encrypted entries. Nothing is written to it without a [master key](#master-key), and the first write records which key the file belongs to (run from a terminal without one, that command asks for it, twice); every later command needs that key, as with a protected secret store.
- It is written with mode 0600, in one step and under a lock, so two autoflow processes do not lose each other's entries. Names, issuers, user names and URLs are in it in the clear, as they are next to the items of a secret store.
- Only `otp` and `pass` sources and the `autoflow otp` / `autoflow pass` commands use it. A `keychain` source still reads the platform secret store, and `--keychain` cannot be combined with it; a `keychain:` that the config names for an `otp` or `pass` entry is not used, and autoflow says so.

## Passwords

`autoflow pass` keeps passwords next to the OTP accounts, in the same secret store and under the same [master key](#master-key). A password and an OTP account with the same name are one login. Unlike OTP accounts, passwords are never stored in the clear: a store without a master key takes none (`autoflow otp key new`, then `autoflow otp key migrate`).

```bash
autoflow pass add teleport --user alice --url https://tp.example.com   # asks twice without echo; or: pbpaste | autoflow pass add teleport
autoflow pass gen vpn --length 32 --no-symbols     # store a random password and print it once (24 characters by default)
autoflow pass list                                 # name, user, URL, and whether a password / an OTP account is stored
autoflow pass show teleport                        # the password on stdout
autoflow pass edit teleport --user bob             # change the user name or URL, keep the password
autoflow pass rm teleport --yes                    # delete the password; the OTP account stays (autoflow otp rm)
autoflow pass export --out backup.json             # passwords and OTP accounts as JSON, still encrypted (file mode 0600)
autoflow pass export teleport --plain              # in the clear, for moving to another tool
autoflow pass import backup.json --dry-run         # preview; without --dry-run it writes, keeping what is stored unless --force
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

- Templates read the user name and URL of an entry with `{{.pass.<name>.user}}` and `{{.pass.<name>.url}}` (`{{(index .pass "my-login").user}}` for a name with `.` or `-`). The name is written out, never computed, so the entries a flow reads are looked up before its first step; a missing entry, or a field that the entry does not have set, is a usage error (exit 2) and none of that flow's steps run. `user` and `url` are the only fields, and lint refuses any other. A field that may be left empty is read with `{{index .pass.<name> "url"}}`, which gives an empty string when it is not set. The password is not a field: it only leaves the store through `send`.
- The user name and URL are stored in the clear next to the entry and need no key, so `--dry-run` shows them. The master key covers the password only.
- An encrypted export holds the values as they are stored: only the same master key opens them, and only under the same names. `--plain` decrypts; treat that file like the passwords themselves. An import stores everything under the target store's own key.
- `autoflow otp key rotate` re-encrypts passwords together with the accounts, and `otp key status` counts them.

## KeePass

A `keepass` source reads an entry of a KeePass database (a `.kdbx` file), the format of KeePassXC, KeePass and the KeePass apps for phones. autoflow reads and writes it in-process ([gokeepasslib](https://github.com/tobischo/gokeepasslib)), so it needs no other program: `autoflow keepass` creates a database and writes entries, and KeePassXC opens the same file.

```bash
autoflow keepass init                                   # a new KDBX 4 database; the passphrase is asked for twice
autoflow keepass set work/vpn                           # the password, asked for twice
autoflow keepass set work/vpn --field UserName --force  # another field; the value is typed or piped, never an argument
pbpaste | autoflow keepass set work/vpn --field otp --force   # the otpauth:// link that otp: true reads, in KeePassXC's otp field
autoflow keepass import --all --prefix autoflow/        # copy every autoflow pass / otp entry (--dry-run first)
autoflow keepass import --secret vpn_pw=work/vpn --secret vpn_seed=work/vpn#otp  # copy keychain, command or env secrets of the config
autoflow keepass export --all --prefix autoflow/ --out ~/kp.json   # entries as an export that `autoflow pass import` reads
autoflow keepass ls                                     # the entry paths
```

```yaml
keepass:
  file: ~/Sync/secrets.kdbx                  # optional: else $AUTOFLOW_KEEPASS_FILE, else ~/.local/share/autoflow/secrets.kdbx
  key: keepass-pw                            # the secret that holds the passphrase (a keychain, command or env source)
  key_file: ~/.config/autoflow/keepass.key   # optional: a KeePass key file, used with the passphrase
secrets:
  keepass-pw: {keychain: {service: autoflow, account: keepass}}
  vpn_pw:     {keepass: {entry: work/vpn}}                   # the entry's Password
  vpn_user:   {keepass: {entry: work/vpn, field: UserName}}  # another field, by its KeePass name
  vpn_otp:    {keepass: {entry: work/vpn, otp: true}}        # a TOTP code from the seed in the entry's otp field
  otp-master: {keepass: {entry: autoflow/otp-key}}           # the OTP master key can live in KeePass too
otp_key: otp-master
```

- An entry is named by its path below the root group, groups and title separated by `/`, as `autoflow keepass ls` and `keepassxc-cli` show it. Fields go by their KeePass names (`Title`, `UserName`, `Password`, `URL`, `Notes`) or are custom ones; a missing field is an error, and so is a path that two entries share.
- The passphrase comes from the secret that `keepass.key` names (a `keychain`, `command` or `env` source), else it is asked for on the terminal (hidden, 1 minute), before a flow starts. The database is decrypted right away, so a wrong passphrase or key file stops with exit code 2 before anything is sent; without `keepass.key` and without a terminal it is an error. A run decrypts the file once (the key derivation takes about half a second for a database that `autoflow keepass init` made) and keeps only the entries that `keepass` sources of the config name.
- With `otp: true` the seed is in the `otp` field, where KeePassXC keeps it, or in the `field` given: an `otpauth://totp/` link or a bare base32 seed. autoflow computes the code and never sends the same one twice, as with the other code sources.
- `autoflow keepass init` creates a KDBX 4 database (Argon2d over 64 MiB, tuned to about half a second here, and ChaCha20), locked with the passphrase and with `keepass.key_file` when the config names one (the key file must exist). An existing file is left alone.
- autoflow opens KDBX 3.1 and 4 databases whose key derivation is Argon2d or AES-KDF. It cannot open one that uses Argon2id (KeePassXC offers it): switch that one to Argon2d in KeePassXC's database security settings. It writes only KDBX 4 databases; a KDBX 3.1 one is read-only until KeePassXC saves it as KDBX 4. The end-to-end tests check both directions against KeePassXC 2.7 (`keepassxc-cli`).
- `set` and `import` change an existing entry only with `--force`: its earlier state goes into its history, as an edit in KeePassXC does, and its other fields stay. Fields other than `Title`, `UserName`, `URL` and `Notes` are stored protected. The file is replaced atomically under a lock file next to it; when another program changed it in the meantime (KeePassXC saving it), nothing is written: close the database there and try again. `import` writes all its entries or none.
- `autoflow keepass export` is the way back: it writes entries in the format of `autoflow pass export` (encrypted with the OTP master key unless `--plain`), so `autoflow pass import` reads it, from a file or a pipe (`autoflow keepass export teleport | autoflow pass import -`). An entry's Password, UserName and URL become a password entry and its `otp` field an OTP account of the same name; Notes, other fields, attachments and history have no place in it, and their field names are listed on stderr. `--prefix` strips a group path, the reverse of `import --prefix`; an entry whose name autoflow's stores cannot hold (a path with `/`) stops the export before anything is written. To back up the database itself, copy the `.kdbx` file: it is encrypted as it is.
- `--dry-run` reads nothing; `autoflow keepass import --dry-run` unlocks the database to tell which entries exist, but reads no secret it would copy. `autoflow secrets check <name>` decrypts and shows the length only. gokeepasslib keeps the passphrase and the values as Go strings, which cannot be wiped; autoflow wipes its own copies.
- From gopass: `gopass` sources, `gopass_key` and `autoflow gopass` were removed after v0.10.0. With the `gopass` command, read each entry through `command` sources (`{command: "gopass show -o teleport"}` for the password, `{command: "gopass show teleport otpauth"}` for the otpauth:// link), copy them with `autoflow keepass import --secret <secret>=<entry> --secret <secret>=<entry>#otp`, check them with `autoflow secrets check`, then point the secrets at `keepass` sources.

## Advanced flows

### Conditions (when)

```yaml
  - run: [kubectl, cordon, "{{.params.node}}"]
    when: 'params.node != "" && reg.nodes.out contains "NotReady"'
  - run: [./rollback.sh]
    when: 'steps.deploy.outcome == "failure" || reg.probe.rc != 0'
```

- `when` is an [expr](https://expr-lang.org) expression, not a template. The step runs only when it is `true`; an expression that is not a boolean fails lint, so test a value explicitly: `params.host != ""`, not `params.host`.
- It reads `vars.<name>`, `params.<name>`, `reg.<name>.rc` / `.out`, `steps.<id>.outcome` / `.rc` / `.outputs.<key>` and, in `on_fail`, `fail.step` / `fail.error`. Write `steps["my-id"]` for an id with `-`. Names are written out, never computed, so lint knows which steps and registers a step depends on: it rejects names that do not exist, and in a graph a step has to `needs` what its `when` reads.
- It never sees a secret: not the output of a sensitive register, not a sensitive output, not a password entry.
- Reading the register of a step that did not run is an error, not `rc == 0`.
- `--dry-run` evaluates a `when` that reads only `vars` and `params`; one that reads `reg` or `steps` shows ❓.
- Operators include `== != < <= > >=`, `&& || !` (or `and or not`), `contains`, `startsWith`, `endsWith`, `matches` (a regexp) and `in`.

### Cleanup (on_fail)

- `on_fail` steps run in order when a step fails (after its retries) or the check still fails afterwards, and also after Ctrl-C.
- Templates can use `{{.fail.step}}`, `{{.fail.error}}` and earlier `.reg` values; `when` reads them as `fail.step` and `fail.error`.
- A failing cleanup step is logged as 🟡 and the next one still runs; the flow returns the original error.

### Environment and working directory (env / cwd)

```yaml
steps:
  - run: [kubectl, get, nodes]
    env: {KUBECONFIG: "{{.vars.kubeconfig}}", HTTPS_PROXY: ""}
  - run: [make, "image-{{.params.arch}}"]
    cwd: "~/src/{{.params.repo}}"
```

- `env` and `cwd` apply to that one `run` or `interact` step. The program gets autoflow's environment plus `env`; an empty value sets a variable to empty.
- Values are templates and can never hold a secret; do not put credentials in `env`.
- `cwd` may start with `~/`; a missing directory fails the step. `AUTOFLOW_OUTPUT` is reserved.

### Sensitive output (sensitive + send_reg)

- `sensitive: true` on a `run` with `register` keeps the output in memory only: it is never forwarded, logged or usable in templates.
- The value can only be sent to a prompt with `send_reg`, e.g. to fetch a one-time token with a command and feed it to an interactive login.

### Passing values between steps (outputs)

`register` keeps a step's whole output; named outputs pass just the values you pick, like GitHub Actions' `$GITHUB_OUTPUT`. A `run` or `interact` step with an `id` appends lines to `$AUTOFLOW_OUTPUT` and declares the keys:

```yaml
steps:
  - id: resolve
    run: |
      echo "digest=$(crane digest ghcr.io/example/web:1.4)" >> "$AUTOFLOW_OUTPUT"
      printf 'notes<<EOF\nline 1\nline 2\nEOF\n' >> "$AUTOFLOW_OUTPUT"
    outputs: [digest, notes]
  - run: [kubectl, set, image, deploy/web, "web=ghcr.io/example/web@{{.steps.resolve.outputs.digest}}"]
```

- Format: `key=value` per line, or `key<<DELIM` ... `DELIM` for multi-line values.
- `{{.steps.<id>.outcome}}` (`steps.<id>.outcome` in `when`) is `success`, `failure`, `cancelled` or `skipped`, and `.rc` the exit status, so `when` and `on_fail` can branch on any earlier step.
- A declared output that was not written fails the step. `sensitive_outputs: [key]` keeps a value out of templates and logs; send it with `send_reg: <id>.<key>`.
- Lint checks every `{{.steps...}}` reference, and every `steps...` read in `when`. Example: [examples/outputs.yaml](examples/outputs.yaml).

### Dependency graphs (needs)

Give steps an `id` and list what each `needs`: the flow then runs as a graph, with independent steps in parallel (up to `max_parallel`, default 4).

```yaml
flows:
  release-preflight:
    max_parallel: 3
    steps:
      - {id: cluster-a, run: [kubectl, --context, kind-a, get, nodes], register: nodes_a}
      - {id: cluster-b, run: [kubectl, --context, kind-b, get, nodes], register: nodes_b}
      - {id: summary, needs: [cluster-a, cluster-b], run: [sh, -c, 'echo "$1 / $2"', sh, "{{.reg.nodes_a.rc}}", "{{.reg.nodes_b.rc}}"]}
```

- The first failure cancels the steps still running and starts no more; then `on_fail` runs. A failure with `ignore_error`, or a step skipped by `when`, unblocks its dependents.
- A step may only read registers and outputs of steps it needs; lint rejects the rest, as well as cycles, duplicate ids and handoff / proxy steps in a graph.
- The graph is printed before it runs, and output lines are prefixed with the step id. Example: [examples/dag.yaml](examples/dag.yaml).

### Handing the terminal back (handoff)

- With `handoff: true` on an interact step, the terminal is handed to you once a `success` pattern matches (or, without one, once every answer has been used): you land in the remote shell right after the OTP.
- An interact step may have no `answers` at all when it has a `success` pattern: it starts the program and goes on, or hands the terminal over, as soon as the pattern shows. That is for a program that needs a terminal and a person, such as a sign-in that ends with a code to paste.
- From then on keystrokes pass straight through and answers, `fail` patterns and the timeout no longer apply; the program's exit status is not treated as a failure.
- It needs an interactive terminal, cannot run in batch, and a run may contain one handoff at most.
- If a prompt may not appear at all (ssh reusing a ControlMaster connection), add a `success` pattern such as the shell prompt; otherwise the run waits for the timeout.

### Browser logins (browser step)

For web systems you run yourself (an internal Grafana, an SSO page with a TOTP step), a `browser` step drives a headless Chromium through [Playwright](https://playwright.dev) with the same secrets as `interact`. Install the browser once with `autoflow browser install` (about 800 MB; `--with-deps` adds system libraries on Linux).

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

- Actions: `goto`, `fill` (`text` / `send` / `send_reg` / `from`), `click`, `press`, `select` (an option of a drop-down, by `value` or by `label`), `read`, `wait_for` (a selector), `wait_url` (a regexp), `frame`, `window`. Selectors are Playwright selectors.
- `read: {selector: ..., as: name}` takes the text of an element (the value, for a form field) and keeps it under a name; with `match: regexp` it keeps the first group. A later `fill` of the same step types it with `from: name`, and a step with an `id` that lists the name under `outputs` or `sensitive_outputs` hands it to later steps. What is read is never logged, and a step that has typed it is not retried.
- `frame: <selector>` makes the actions after it act inside that iframe, and a further `frame` is looked for inside it; `frame: ''` goes back to the page. `window: new` waits for a window the actions have not been in and acts in it (the one that opened first, when there are several), `window: {url: regexp}` picks the window at that address when the page opens several, and `window: main` returns to the first one.
- `if: {read: name, match: regexp}` next to an action runs it only when what was read under that name matches: a page that asks one of several questions gets the answer that fits.
- The page text is matched against `fail` after every action: a wrong password or a challenge stops the run at once (exit 4), with no retry.
- With `state`, the session is saved to `~/.local/state/autoflow/browser/<state>.json` (mode 0600; treat it like a password) and `check.browser` reuses it (it opens `goto` and passes on `expect_url` and / or `expect_selector`), so logging in only happens when it is gone. `state` may be a template, e.g. `web-{{.params.host}}`.
- `headed: true` opens a visible window for debugging.
- Public logins such as Google or GitHub block automated browsers; use tokens there. Examples: [authentication-test.yaml](examples/authentication-test.yaml) runs as it is against a public practice site; [github.yaml](examples/github.yaml) logs in with a token.

### ssh ProxyCommand (autoflow proxy)

`autoflow proxy` is an ssh `ProxyCommand`: it answers the bastion's prompts, then passes the stream through, so ssh, scp, rsync, git and VS Code Remote-SSH reach hosts behind an MFA bastion without typing anything.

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

- Once the target's SSH banner arrives the login is done: answers, `fail` patterns and the timeout stop, so long-lived connections are never cut.
- autoflow is silent unless the login fails; `-v` shows the log on stderr.
- Parallel connections log in one at a time, and an OTP ledger in the state directory (`~/.local/state/autoflow`, or `--state-dir`) keeps two processes from sending the same code.
- Add `guards: [{ssh_direct: bastion}]` so the password only goes to a directly reached bastion, and `ControlMaster auto` / `ControlPersist` on the bastion so later connections need no OTP.
- The proxy step must be the flow's last step; the flow has no top-level `check` and no handoff, and cannot run in batch or with `autoflow run`. Example: [examples/ssh-proxycommand.yaml](examples/ssh-proxycommand.yaml).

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

- All targets are validated first; one invalid target exits 2 and nothing runs.
- Output is prefixed with `[target] `. Statuses: `ok`, `skipped` (check passed), `planned` (dry-run), `failed`, `not_run`.
- Exit code 0 when every target succeeded, else 1; each target's own code is in the summary.
- Targets that `ensure` the same login flow log in once: the first runs it, the others wait and skip.

## Security model

- Secrets are fetched only when a prompt matches and are written to the pty; they never appear in argv, env vars or templates, and are replaced with `******` in output.
- A `fail` match, a prompt seen more than `max` times (default 1), or a failed step that already sent a secret is **never retried**: retrying burns OTPs and risks a lockout.
- An OTP code is never sent twice, within one run or across processes.
- `params.allow` / `allow_from` restrict parameter values, and `ssh_direct` keeps credentials away from unexpected jump hosts.
- [KeePass](#keepass) entries are only as safe as the database's passphrase (and key file): keep the passphrase where `keepass.key` asks you (a keychain item created with `-T ""`) rather than in a variable, and the database file where only you can read it.
- Secrets and TOTP seeds live on this machine, so the second factor is as strong as the machine. A [master key](#master-key) keeps the seeds encrypted in the secret store, and stored [passwords](#passwords) always are.

Found a way around one of these? Please report it privately: see [SECURITY.md](SECURITY.md).

## Project status

autoflow is pre-1.0: the config schema and the command line can still change between minor versions. A change that breaks existing configs or commands carries `!` or a `BREAKING CHANGE:` note in its commit message; each [release](https://github.com/fqix/autoflow/releases) links to the full list of changes since the one before. Commands and config sections that were removed are still recognised, so that autoflow can say what replaced them instead of failing on an unknown name.

## Contributing

Bug reports and pull requests are welcome in the [issue tracker](https://github.com/fqix/autoflow/issues). For a bug, the output of the failing command and of the same flow with `--dry-run` (it prints the plan and fetches no secret) is usually enough, together with the config with hosts and names replaced. Never paste a password, a TOTP seed or a master key.

A security problem does not belong in a public issue: report it privately, as [SECURITY.md](SECURITY.md) describes.

```bash
git clone https://github.com/fqix/autoflow && cd autoflow
go build -o bin/autoflow ./cmd/autoflow
go vet ./... && go test -race -count=1 ./...     # what CI runs
golangci-lint run
go run ./cmd/autoflow lint -c examples           # the shipped examples must stay valid
```

- Go 1.27+ on macOS or Linux. The code stays cgo-free: releases are cross-compiled with `CGO_ENABLED=0`.
- Some tests skip themselves when the machine lacks what they need: keychain tests run on macOS only, QR tests need `qrencode` (plus `zbarimg` on Linux), browser tests need `autoflow browser install`.
- The Linux end-to-end tests (a real Secret Service, and an OpenSSH bastion with password and TOTP behind `ProxyCommand autoflow proxy`) run in a throwaway container:
  ```bash
  docker run --rm -v "$PWD":/src -w /src golang:1.27-trixie bash scripts/e2e/run.sh
  ```
- A change in behaviour also updates both READMEs, the command's `--help` and, where it helps, a file in [examples/](examples/README.md).
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
- Pull requests are merged by comments, as in Prow: a maintainer writes `/lgtm` after a review (github-actions then approves the pull request) and `/approve` to merge. Once both labels are on and the checks pass, the pull request is merged with a merge commit; a new push takes `lgtm` off again.

## Acknowledgements

autoflow stands on [creack/pty](https://github.com/creack/pty) (pseudo-terminals), [cobra](https://github.com/spf13/cobra) (command line), [expr](https://github.com/expr-lang/expr) (`when` conditions), [mvdan/sh](https://github.com/mvdan/sh) (shell syntax checks in lint), [heimdalr/dag](https://github.com/heimdalr/dag) (dependency graphs), [playwright-go](https://github.com/mxschmitt/playwright-go) (browser steps), [gokeepasslib](https://github.com/tobischo/gokeepasslib) (KeePass databases), and [yaml.v3](https://github.com/go-yaml/yaml).

## License

[MIT](LICENSE)
