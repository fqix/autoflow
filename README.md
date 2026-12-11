# autoflow

[![CI](https://github.com/fqix/autoflow/actions/workflows/ci.yml/badge.svg)](https://github.com/fqix/autoflow/actions/workflows/ci.yml)

English | [简体中文](README.zh-CN.md)

Config-driven terminal automation. You describe in YAML *which command to run, which prompts to expect and what to answer*; autoflow runs it in a pseudo-terminal (pty) and answers for you. It can also run a flow across many targets in parallel. MFA logins (Teleport, JumpServer) are just one use case: adding a new system means adding config, not writing another expect script.

- **Auto-answering interactive commands**: prompts are matched by regexp in a pty and answered from the keychain, cotp, a built-in TOTP generator, a command or an env var; after login the terminal can be handed back to you (`handoff`), or the flow can serve as an ssh `ProxyCommand` so ssh / scp / rsync / VS Code Remote-SSH pass an MFA bastion on their own (`autoflow proxy`)
- **Multi-step flows**: `run` / `interact` / `ensure` / `browser` steps with `when`, `retry`, `timeout`, `register`, `ignore_error` and per-step `env` / `cwd`, in order or as a dependency graph (`needs`, independent steps in parallel); named outputs between steps (`$AUTOFLOW_OUTPUT`, as in GitHub Actions); `on_fail` cleanup when something fails
- **Idempotent**: a flow can declare a `check`; it is skipped when the check already passes and re-checked after running
- **Batch**: `--targets` runs one flow over an inventory group or a list in parallel, with per-target prefixed output and a summary table or `--json`; when many targets `ensure` the same login flow, it logs in only once
- **Safe defaults**: secrets never appear in argv, env vars, templates or logs; each prompt is answered at most once by default so a wrong credential cannot lock the account; the `ssh_direct` guard refuses targets reached through a jump host

## Install

macOS or Linux, amd64 or arm64 (Windows is not supported; WSL2 works):

```bash
curl -fsSL https://raw.githubusercontent.com/fqix/autoflow/main/install.sh | sh
```

Binaries come from GitHub Releases; until the first release is published, add `--from-source` (needs Go 1.27+). The script downloads the latest release, verifies its sha256 against the release's `checksums.txt`, and installs `autoflow` into `~/.local/bin` without sudo. Options go after `sh -s --`:

| Option | Meaning |
|---|---|
| `--version v0.1.0` | a specific release (default: latest; also `AUTOFLOW_VERSION`) |
| `--dir /usr/local/bin` | install directory (default `~/.local/bin`; also `AUTOFLOW_INSTALL_DIR`) |
| `--from-source` | build with `go install` instead of downloading (needs Go 1.27+) |
| `--uninstall` | remove the binary; config, state and OTP accounts are kept |

With Go 1.27+ you can also run `go install github.com/fqix/autoflow/cmd/autoflow@latest`, or `go install ./cmd/autoflow` in a clone. Maintainers publish a release by pushing a `v*` tag; [.github/workflows/release.yml](.github/workflows/release.yml) builds the archives with [scripts/release.sh](scripts/release.sh).

### Container

Images for amd64 and arm64 are published to `ghcr.io/fqix/autoflow` by [.github/workflows/image.yml](.github/workflows/image.yml): `:vX.Y.Z` and `:latest` with each release, `:main` from the main branch. They hold the binary on `debian:trixie-slim` with a shell and `ssh`, run as a non-root user and read the config from `/config`.

```bash
docker run --rm -v "$PWD/flows":/config:ro -e VPN_SEED ghcr.io/fqix/autoflow run <flow>
```

To build it yourself from the `Dockerfile`:

```bash
docker build -t autoflow --build-arg VERSION=$(git describe --tags --always) .
docker buildx build --platform linux/amd64,linux/arm64 -t <registry>/autoflow .   # the Go stage cross-compiles; only the small runtime stage is emulated
```

Where the build cannot reach `proxy.golang.org`, add `--build-arg GOPROXY=direct` or the URL of a mirror.

A container has no OS secret store, so `keychain` and `otp` sources and `autoflow otp` do not work in it: take secrets from `env` or `command` sources, and TOTP codes from a `totp` source whose seed comes from one of those. Browser steps need Chromium, which the image does not carry. A flow with `handoff` needs `docker run -it`. The image runs as uid 10001, so the config and anything else you mount has to be readable by that user.

### Platforms

| Feature | macOS | Linux |
|---|---|---|
| pty engine, flows, batch | built in | built in |
| `keychain` secrets and `autoflow otp` storage | login keychain via `security` | Secret Service via `secret-tool` (libsecret-tools; GNOME Keyring, KWallet, KeePassXC) |
| `otp add --qr <image>` | CoreImage, nothing to install | `zbarimg` (zbar-tools) |
| `otp add --qr clipboard` | built in | `wl-paste` (Wayland) or `xclip` (X11), plus `zbarimg` |
| `otp add --qr screen` | `screencapture` | `grim` + `slurp`, `gnome-screenshot`, `spectacle` or ImageMagick `import`, plus `zbarimg` |
| `browser` steps (web logins) | `autoflow browser install` (Playwright driver + Chromium) | same, plus `--with-deps` for Chromium's system libraries |

On Linux, `secret-tool` needs a running Secret Service and an unlocked collection, which a desktop session provides. On a headless server, start one yourself (for example `gnome-keyring-daemon --unlock` inside `dbus-run-session`).

## Quick start

```bash
mkdir -p ~/.config/autoflow
cp examples/autoflow.example.yaml ~/.config/autoflow/10-mfa.yaml   # adapt to your setup
autoflow lint                       # validate the config
autoflow secrets check              # check every secret source (prints lengths only)
autoflow run teleport --dry-run     # show the plan: runs guards and checks, fetches no secret, runs no step
autoflow run teleport               # run it; skipped when already logged in
```

More examples (VPN, database shells, network devices, Kubernetes batches, deploy with rollback, one-time tokens, installers) are in [examples/](examples/README.md).

The config path is `$AUTOFLOW_CONFIG`, else `~/.config/autoflow`. It may be a single file or a directory: all `*.yaml` / `*.yml` files in it are merged in file-name order, and duplicate var / secret / flow / inventory names are errors.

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

otp_key: tok                  # optional: the secret that provides the OTP master key (see "Master key"); nothing is read without it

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
        when: '{{contains .reg.x.out "y"}}'   # skipped when it renders to "", false, 0 or no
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
          answers:                 # exactly one of send (secret) / text (literal) / send_reg (register)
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

Templates use Go `text/template`; referencing a missing key is an error. Functions: `env`, `contains`, `hasPrefix`, `hasSuffix`, `trim`, `lower`, `upper`, and `quote` (a shell single-quoted literal, for string-form commands).

## Commands and exit codes

| Command | Description |
|---|---|
| `autoflow list` | list flows, parameters and inventory groups |
| `autoflow lint` | validate references, regexps, templates, parameter constraints and ensure cycles |
| `autoflow check <flow> [-p k=v]` | run only the check: exit 0 when satisfied, 1 otherwise; shows when the session expires if the check has `expires` / `expires_in` |
| `autoflow run <flow> [-p k=v] [--dry-run] [--force]` | run a flow; `--force` ignores the top-level check |
| `autoflow secrets check [name...]` | verify secret sources, printing only source and length |
| `autoflow proxy <flow> [-p k=v] [-v]` | run as an ssh ProxyCommand, see below |
| `autoflow browser install \| status` | download / check the Chromium used by `browser` steps |
| `autoflow completion bash \| zsh \| fish` | print a shell completion script, see below |

Exit codes: `0` success, `1` failure, `2` usage or config error, `3` a prompt exceeded `max`, `4` a `fail` pattern matched, `124` timeout.

### Shell completion

```bash
eval "$(autoflow completion bash)"                                    # bash: add to ~/.bashrc
source <(autoflow completion zsh)                                     # zsh: add to ~/.zshrc, after compinit
autoflow completion fish > ~/.config/fish/completions/autoflow.fish   # fish: once
```

Tab completes commands and their options, flow names (`run` offers runnable flows, `check` those with a check, `proxy` those with a proxy step), `-p` parameter names and their allowed values, `--target-param`, `--targets` (inventory groups and members, also after a comma) and secret names for `secrets check`. Names come from the config in use, so `-c <path>` earlier on the line is honoured; a config that cannot be read simply completes nothing. An `AUTOFLOW_CONFIG=...` prefix on the same line is only seen in fish (bash and zsh do not hand it to completion functions, so export the variable or use `-c` there), and the macOS system bash 3.2 does not complete at all after a `VAR=x` prefix. On zsh you can instead save the script once as `_autoflow` in a directory on `$fpath`.

## OTP accounts

autoflow can keep TOTP accounts itself, so cotp is optional. Each account is an item in the OS secret store (service `autoflow-otp`, account = name) whose value is the `otpauth://` URI; issuer, digits and the other non-secret parameters are stored next to it (the keychain item's comment on macOS, a `meta` attribute on Linux) so they can be listed without reading the secret.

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

- `add` never takes the secret as an argument; it reads a terminal without echo or a pipe, and passes it on stdin (`security -i` on macOS, `secret-tool store` on Linux), so the seed never appears in argv / `ps`. After saving it prints the current code so you can compare it with your phone.
- QR codes are read with macOS's built-in CoreImage detector (through `osascript`), so nothing needs installing there; on Linux they are decoded with `zbarimg`, and a missing tool is named in the error. PNG, JPEG and small screenshots work. `clipboard` and `screen` keep the image in a private temp directory and delete it right after decoding. If `screen` reports no image on macOS, grant your terminal the Screen Recording permission. A file literally named `clipboard` or `screen` can be given as `./clipboard`. `add --qr` wants exactly one account: a plain `otpauth://` code, or a Google Authenticator export code (`otpauth-migration://`) that carries a single account.
- `import --qr` stores every account in the image: Google Authenticator export codes (in the app: Transfer accounts → Export accounts) and plain `otpauth://` codes, several per image if they fit. The app splits a large export over several codes; autoflow says which one it read ("export code 1 of 3"), so import each in turn. An account is named after its issuer (`github`), or after issuer and account (`github-alice`) when the issuer repeats in the batch or the name is taken. An account that is already stored (same issuer and account) keeps its name: it is reported as existing and left alone unless `--force`, so repeating an import never duplicates an account and never replaces a different one. `--issuer <glob>` selects accounts and `--dry-run` previews the names. HOTP accounts and MD5 are skipped with a note. Compare the result with `autoflow otp list --codes`.
- `list` reads only the parameters stored next to each seed. `list --codes` also reads every seed to compute the codes (`--json` then carries `code` and `left`, the seconds it stays valid) and prints them on stdout, so use it on your own terminal; an account whose code cannot be computed is shown with `-` and the command exits 1.
- `import-cotp` runs `cotp export --otp-uri --path /dev/stdout` with the master password from the secret store (`--cotp-master`, default `cotp-master`), so the plaintext export stays in memory and is never written to a file. Accounts are named, and existing ones kept, as for `import --qr`.
- Use an account in a flow with `secrets: {x: {otp: {name: teleport}}}`; the replay protection described below applies to it as well.
- `--keychain <path>` (macOS only) uses a specific keychain file instead of the default one (the tests use throwaway keychains this way).

### Master key

By default each account is stored as a plain `otpauth://` link, and any process running as you can read it from the secret store without being asked (on macOS: `security find-generic-password -w`). A master key closes that gap: the store then holds only ciphertext (AES-256-GCM with one derived key per account), and every `otp` command and every flow that uses an account has to be given the key.

```bash
autoflow otp key new | pass insert -m autoflow/otp-key                            # print a new key, once; keep it in a password manager
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate --dry-run # which accounts would be encrypted
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate           # encrypt them and record the key's id
AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow run teleport              # from now on: the key, for this one command
autoflow otp key status                                                           # protected or not, and is the key at hand the right one
AUTOFLOW_OTP_KEY=$(pass show old) AUTOFLOW_OTP_KEY_NEW=$(pass show new) autoflow otp key rotate
```

- The key comes from `AUTOFLOW_OTP_KEY` or, when that is not set, from the file named by `AUTOFLOW_OTP_KEY_FILE`, which must not be readable by group or others (a Kubernetes secret mounted with `defaultMode: 0400`, a systemd credential). autoflow never stores the key.
- When the key is in neither variable, the config names no secret for it (`otp_key`, see below) and the accounts a command needs are protected, autoflow asks for the key on the terminal (`/dev/tty`, no echo) before it does anything else: before a flow starts, never in the middle of a login. It gives up after one minute without input, and a key that is not the store's is refused at once. A key that is about to become the store's key (`otp key migrate` on plain accounts, the new key of `rotate`) is asked for twice. A flow that sends no OTP, `--dry-run` and `otp key status` do not ask. Without a terminal (CI, a service) nothing is asked and the command fails, naming the two variables.
- Give it per command, from a password manager, as above. Do not `export` it in a shell profile: every process started from that shell would have it, which is exactly what the key is there to prevent. autoflow takes `AUTOFLOW_OTP_KEY` out of its own environment when it starts, so steps, `command` secrets and ssh under `autoflow proxy` do not inherit it. While autoflow runs, other processes of the same user can still see the environment it was started with (`ps eww`); the file variant avoids that.
- After `migrate`, a command that cannot get the key fails with exit code 2, and a wrong key is reported as a wrong key: the store records the key's id, a value derived from the key that does not reveal it. An encrypted value copied onto another account does not decrypt. Issuer, account name and the other parameters shown by `otp list` stay readable next to each item; `otp list --codes` takes them from the encrypted account and says so when the two differ.
- `rotate` re-encrypts every account with the key in `AUTOFLOW_OTP_KEY_NEW` (or `AUTOFLOW_OTP_KEY_NEW_FILE`) and can be run again after an interruption. There is no way back to plain storage and no recovery without the key: lose it, and every account has to be enrolled again.
- A store that was never migrated keeps working without a key. For ssh through `ProxyCommand autoflow proxy`, start ssh with the variable set, or use `AUTOFLOW_OTP_KEY_FILE` where you cannot (VS Code Remote-SSH).

The key can also come from a secret of the config: name that secret with the top-level `otp_key`. autoflow asks it after the two variables and before the terminal. Without `otp_key` nothing is read. Any source that holds a value works (`keychain`, `command`, `env`):

```yaml
secrets:
  otp-master: {keychain: {service: autoflow, account: AUTOFLOW_OTP_KEY}}   # macOS keychain / Linux Secret Service
  # otp-master: {command: "pass show autoflow/otp-key"}                    # or the CLI of a password manager
otp_key: otp-master
```

```bash
security add-generic-password -s autoflow -a AUTOFLOW_OTP_KEY -w                                # macOS: -w at the end makes security ask for the value
secret-tool store --label 'autoflow OTP master key' service autoflow account AUTOFLOW_OTP_KEY   # Linux: asks "Password:" when stdin is a terminal
autoflow otp key status                                                                         # says whether the configured key is the right one
```

The `autoflow otp` commands read the config for this one setting (`-c` as usual). A config that is missing or does not lint, and a source that has no key, are noted and skipped, and the terminal is asked; a source that gives another key, or takes more than a minute, is an error.

Know what this gives up: `otp_key` is a convenience, not a barrier. A keychain item added as above is handed out without asking (`security` reads it silently, and the Secret Service gives the items of an unlocked collection to any program in your session), so with the key next to the accounts every process running as you can get codes again, by running autoflow or by reading both items; what is left is that the seeds are not stored in the clear. A source that asks you each time keeps the protection. On macOS, add `-T ""` when creating the item and no application is trusted with it: macOS then asks for the keychain password each time autoflow reads the key (answer "Allow", not "Always Allow"). gnome-keyring has no such per-item setting; on Linux use a `command` source with a password manager that asks each time (`pass` with a short gpg-agent cache, for example).

## Advanced flows

### Cleanup (on_fail)

- `on_fail` runs, in order, when a step fails (after its retries) or when the check still fails after the steps.
- Templates can use `{{.fail.step}}` (the failed step) and `{{.fail.error}}` (first line of the error), plus earlier `.reg` values.
- Each cleanup step is independent: a failure is logged as 🟡 and the next one still runs; the flow returns the original error.
- Cleanup also runs after Ctrl-C (with its own 2-minute timeout). Dry-run only shows the on_fail plan.

### Environment and working directory (env / cwd)

```yaml
steps:
  - run: [kubectl, get, nodes]
    env: {KUBECONFIG: "{{.vars.kubeconfig}}", HTTPS_PROXY: ""}
  - run: [make, "image-{{.params.arch}}"]
    cwd: "~/src/{{.params.repo}}"
```

- `env` and `cwd` apply to `run` and `interact` steps, in `steps` and in `on_fail`. The program gets autoflow's own environment plus `env` (a variable set here wins; an empty value sets it to empty). They affect that one step only and are not inherited by later steps or by flows reached through `ensure`.
- Values are templates, so they can use vars, params and earlier results, and for the same reason never a secret: sensitive registers and outputs are rejected by lint here as everywhere else. Do not put credentials in `env`; other processes of the same user can read a program's environment.
- `cwd` may start with `~/`; a relative path is relative to where autoflow was started. A directory that does not exist fails the step before the program starts. `AUTOFLOW_OUTPUT` is reserved.
- `--dry-run` shows both under the command, except values read with the `env` template function, which appear as `‹from environment›`.

### Sensitive output (sensitive + send_reg)

- Add `sensitive: true` to a `run` with `register`: stdout is kept in memory only, stderr is discarded, and nothing is forwarded, logged or put into batch results.
- Referencing `{{.reg.name.out}}` in a template is rejected by lint; the value can only be sent to a prompt with an interact `send_reg`, and it is masked as `******` in output too. It is wiped when the flow ends.
- Useful for "fetch a one-time token with a command, then feed it to an interactive login".

### Passing values between steps (outputs)

`register` keeps a step's whole output; named outputs pass exactly the values you pick, the way GitHub Actions' `$GITHUB_OUTPUT` does. A `run` or `interact` step with an `id` appends lines to `$AUTOFLOW_OUTPUT` and declares the keys:

```yaml
steps:
  - id: resolve
    run: |
      echo "digest=$(crane digest ghcr.io/example/web:1.4)" >> "$AUTOFLOW_OUTPUT"
      printf 'notes<<EOF\nline 1\nline 2\nEOF\n' >> "$AUTOFLOW_OUTPUT"
    outputs: [digest, notes]
  - run: [kubectl, set, image, deploy/web, "web=ghcr.io/example/web@{{.steps.resolve.outputs.digest}}"]
```

- Format: `key=value` per line, or `key<<DELIM` ... `DELIM` for multi-line values; a later line for the same key wins. Keys start with a letter or `_`.
- `{{.steps.<id>.outcome}}` is `success`, `failure`, `cancelled` (stopped because another step failed, or by Ctrl-C) or `skipped` (empty when the step never ran), and `.rc` its exit status, so `when` and `on_fail` can branch on any earlier step. Outputs written before a failure are kept.
- A declared output the step did not write fails the step; an undeclared one is ignored with a 🟡 line.
- `sensitive_outputs: [key]` keeps a value out of templates, logs and batch results; send it to a prompt with `send_reg: <id>.<key>`. `$AUTOFLOW_OUTPUT` is a pipe (`/dev/fd/3`), not a file, so no value touches the disk, and it is wiped when the flow ends.
- Lint checks every `{{.steps...}}` reference: the id exists, the step runs earlier (in a graph: is needed, directly or not), and the key is declared. Up to 1 MiB per step; `--dry-run` shows placeholders such as `‹resolve.digest›`. Example: [examples/outputs.yaml](examples/outputs.yaml).

### Dependency graphs (needs)

Give steps an `id` and list what each `needs`; as soon as any step uses `needs`, the flow runs as a graph. A step starts once the steps it needs have finished, independent steps run in parallel (up to `max_parallel`, default 4), and branches join again. Flows without `needs` keep running their steps in order.

```yaml
flows:
  release-preflight:
    max_parallel: 3
    steps:
      - {id: cluster-a, run: [kubectl, --context, kind-a, get, nodes], register: nodes_a}
      - {id: cluster-b, run: [kubectl, --context, kind-b, get, nodes], register: nodes_b}
      - {id: summary, needs: [cluster-a, cluster-b], run: [sh, -c, 'echo "$1 / $2"', sh, "{{.reg.nodes_a.rc}}", "{{.reg.nodes_b.rc}}"]}
```

- The first failure cancels the steps still running (their process groups are killed) and starts no more; then `on_fail` runs, in order. A failure with `ignore_error`, or a step skipped by `when`, counts as finished and unblocks its dependents.
- A step may only read registers and outputs (`{{.reg.x...}}`, `{{.steps.x...}}`, `send_reg`) of steps it needs, directly or through others; lint rejects the rest, since in parallel the value might not exist yet. Lint also rejects unknown or cyclic `needs`, duplicate ids, `needs` in `on_fail`, and handoff / proxy steps (they need the terminal).
- Before running, the graph is printed one step per line: its level, what it needs, and markers for `when` / `ignore_error`:

  ```
  📊 graph: 3 steps in 2 levels, up to 3 at a time
    L1  cluster-a
    L1  cluster-b
    L2  summary    <- cluster-a, cluster-b
  ```

- Output lines are prefixed with the step id, so parallel output never interleaves mid-line. `--dry-run` also prints each level as it goes and shows placeholders such as `‹nodes_a output›` for registers.
- Secrets behave as before: OTP sources are still resolved one at a time and never repeat a code. Example: [examples/dag.yaml](examples/dag.yaml).

### Handing the terminal back (handoff)

- With `handoff: true` on an interact step, once a `success` pattern matches (or, without `success` patterns, once every answer has been used), the terminal is handed to you, e.g. you land in the remote shell right after the OTP is answered.
- After handoff the terminal is in raw mode and keystrokes pass straight through; the window size follows your terminal (invalid sizes such as 0×0 are ignored); answers, `fail` patterns and the timeout no longer apply; output still masks sent secrets but keeps control sequences, so full-screen programs work.
- It requires an interactive terminal: a non-terminal stdin is an error. Flows with handoff (directly or through ensure) cannot run in batch, and one run may contain at most one handoff.
- Without `success` patterns, handoff waits until every answer has been used. If a prompt may not appear at all (for example ssh reusing an existing ControlMaster connection, so no OTP is asked), either force a fresh connection (`-o ControlMaster=no -o ControlPath=none`) or add a `success` pattern such as the shell prompt; otherwise the run waits until the timeout.
- Once handed off, the program's exit status is not treated as a failure: the session was yours (ssh, for instance, returns the status of the last remote command).

### Browser logins (browser step)

For web systems you run yourself (an internal Grafana, a JumpServer web console, an SSO page with a TOTP step), a `browser` step drives a headless Chromium through [Playwright](https://playwright.dev) with the same secrets as `interact`, and a `check.browser` reuses the saved session so logging in only happens when it is gone. Install the browser once with `autoflow browser install` (Playwright driver + Chromium and its headless shell, about 800 MB in the user cache directory; `--with-deps` adds Chromium's system libraries on Linux); `autoflow browser status` tells whether it starts.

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

- Actions: `goto`, `fill` (`text` / `send` / `send_reg`, like interact answers), `click`, `press`, `wait_for` (a selector becomes visible), `wait_url` (the URL matches a regexp). Selectors are Playwright selectors (CSS, `text=...`, `role=...`).
- After every action, and while waiting, the page text is matched against `fail`: a wrong password or a challenge stops the run at once (exit 4) and nothing is retried once a secret was typed.
- The session is saved to `~/.local/state/autoflow/browser/<state>.json` (mode 0600; it holds cookies, so treat it like a password) only after all actions succeed. `check.browser` opens `goto` with it and passes when the page settles on `expect_url` and / or shows `expect_selector` (it waits for the network to go quiet and for the result to hold a second, so single-page apps that route to their login page after loading are caught). `state` may use templates, e.g. `web-{{.params.host}}`, to keep one session per target.
- `headed: true` opens a visible window, for debugging or to finish a step by hand. Secrets never appear in logs or errors.
- Public logins such as Google or GitHub block automated browsers on purpose, and autoflow does not try to hide itself; use tokens there (see [examples/github.yaml](examples/github.yaml), [examples/google-cloud.yaml](examples/google-cloud.yaml)). Full examples: [examples/web-login.yaml](examples/web-login.yaml), and [examples/oauth.yaml](examples/oauth.yaml) for OAuth device-grant approval and client credentials. Without `state` a browser step starts from a fresh browser every time and saves nothing.

### ssh ProxyCommand (autoflow proxy)

`autoflow proxy` lets plain ssh, scp, rsync, git and VS Code Remote-SSH reach hosts behind an MFA bastion without typing anything: autoflow is the ssh `ProxyCommand`, answers the bastion's prompts, then passes the encrypted stream through untouched.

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

- The proxy step's program gets ssh's stream as stdin / stdout, while its stderr and controlling terminal are a pty, so prompts that ssh reads from `/dev/tty` are still answered. The first byte on stdout (the target's SSH banner) means the login is done: from then on answers, `fail` patterns and the timeout stop, so long-lived connections are never cut.
- Everything else (logs, output of earlier steps such as an `ensure` login, the program's stderr) goes to stderr. Without `-v` autoflow stays silent and prints the held-back log only when the login fails.
- Parallel connections (VS Code, rsync, ansible) log in one at a time per flow, and a cross-process OTP ledger (`otp-ledger.json` in the state directory, `~/.local/state/autoflow` unless `--state-dir` says otherwise; hashes only) makes sure two processes never send the same code, which servers reject. `run` uses the same ledger.
- Add `guards: [{ssh_direct: bastion}]` so the password only goes to a directly reached bastion; it also catches a `Host` pattern that matches the bastion itself, which would make ssh call autoflow recursively.
- Add `ControlMaster auto` / `ControlPersist` to the bastion's ssh config so later connections reuse the login and need no OTP at all. See [examples/ssh-proxycommand.yaml](examples/ssh-proxycommand.yaml).
- The proxy step must be the flow's last step, without `retry`; the flow has no top-level `check` (put logins it needs behind `ensure`), no handoff, and cannot run in batch or with `autoflow run`. `--dry-run` shows the plan.

## Batch runs

```bash
autoflow run node-gpus --targets dev                 # expand inventory group dev
autoflow run node-gpus --targets dev,host-c --parallel 8 --fail-fast
autoflow check jms --targets dev --json              # batch check, JSON on stdout
```

| Option | Description |
|---|---|
| `--targets` | comma-separated; each item is an inventory group (expanded) or a single target; duplicates dropped, order kept |
| `--target-param` | which parameter receives the target; optional when the flow has one parameter, or one with `allow_from` |
| `--parallel` | concurrency, default 4 |
| `--fail-fast` | start no new targets after a failure (running ones finish); unstarted ones become `not_run` |
| `--json` | print the summary as JSON; command output goes only to `results[].output` (last 64 KB) |

- All targets are validated before anything starts; one invalid target exits 2 and nothing runs.
- Logs and command output are prefixed with `[target] ` line by line, so interleaved output stays readable.
- Target statuses: `ok`, `skipped` (check passed), `planned` (dry-run), `failed`, `not_run`; batch checks report `satisfied` / `unsatisfied`.
- Batch exit code: 0 when every target succeeded (or was satisfied / planned), else 1; each target's own exit code is in the summary table and in `exit_code` in JSON.
- Targets that `ensure` the same flow with the same params are serialized: the first runs it, the others wait and skip on its check, so there are no parallel logins and no wasted OTPs.

## Security model

- Secrets are fetched only when a prompt matches and are written to the child through the pty; they never appear in argv, env vars or template data.
- Sent values are replaced with `******` in forwarded output and in output tails shown in errors (including terminal echo and values split across reads).
- `max` defaults to 1; a `fail` match or exceeding `max` aborts immediately and is **never retried**, and neither is a failed interactive step that already sent a secret: retrying only burns OTPs and risks a lockout.
- OTP replay protection: each cotp / totp secret is resolved serially and never yields the previous code again (it waits for the next period, at most 40 seconds). This works within one autoflow process; separate processes logging into the same account at the same time can still collide.
- `params.allow` / `allow_from` restrict parameter values, and `ssh_direct` keeps credentials away from unexpected jump hosts; batch targets may not start with `-` or contain whitespace, so they cannot be parsed as options.
- Secrets and TOTP seeds still live on this machine (keychain / Secret Service / cotp), so the strength of the second factor depends on the security of the machine itself. A [master key](#master-key) keeps the TOTP seeds encrypted in the secret store, so that reading them takes the key as well.

## License

MIT
