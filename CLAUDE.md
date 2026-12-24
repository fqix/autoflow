# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

autoflow is a single Go binary (`github.com/fqix/autoflow`, Go 1.27, macOS and Linux only) for
config-driven terminal automation: it runs commands in a pty and answers prompts from YAML,
orchestrates multi-step flows, runs them across many targets, acts as an ssh `ProxyCommand`,
drives web logins through Playwright and keeps OTP accounts and passwords in the OS secret store.

`README.md` is the user-facing reference for the config schema, commands and exit codes;
`README.zh-CN.md` is its translation. `docs/` is the GitHub Pages landing page (plain HTML and
CSS, `index.html` and `zh/index.html`, served from `main` as it is): an overview that links to
the READMEs, so it changes only when a feature, an install method or the security model does.
A behaviour change is not done until both READMEs, the command's help in `internal/cli` (the
`Short` / `Long` / `Example` of its cobra command and the descriptions of its options) and,
where it helps, a file in `examples/` are updated.

## Commands

```bash
go build -o bin/autoflow ./cmd/autoflow          # bin/ and dist/ are gitignored
go vet ./...
go test -race -count=1 ./...                      # what CI runs
go test -race -count=1 -run 'TestExamplesLint' ./internal/config   # a single test
golangci-lint run                                 # v2 config: standard linters + gofmt + goimports (CI pins v2.15.0)
go run ./cmd/autoflow lint -c examples            # lint the shipped examples as one config
go run ./cmd/autoflow run <flow> -c <file> --dry-run   # plan only: guards and checks run, no secret is fetched
```

Tests that skip silently depending on the machine (CI lists them in a "Tests skipped" step):

- keychain / `autoflow otp` tests need macOS (they use throwaway keychain files, never the login keychain)
- browser tests (`internal/browser`, `internal/flow` `-run 'Login|Wrong|Wait|MatchFail|Browser'`) need
  `go run ./cmd/autoflow browser install`; `AUTOFLOW_BROWSER_TESTS=1` turns "not installed" into a failure

Linux end-to-end tests (real Secret Service, real OpenSSH bastion with password + TOTP behind
`ProxyCommand autoflow proxy`, once more with both in a KeePass database that `autoflow keepass`
creates and `keepassxc-cli` reads and changes) run as root in a
throwaway container:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.27-trixie bash scripts/e2e/run.sh   # SKIP_UNIT=1 skips vet/test
```

Keep that image's Go version (also in `.github/workflows/ci.yml` and the `Dockerfile`) in step with `go.mod`.

Releases: pushing a `v*` tag runs `scripts/release.sh`, which cross-compiles with `CGO_ENABLED=0`
(the code must stay cgo-free). Archive names carry no version because `install.sh` downloads
`releases/latest/download/<asset>`. A second job on `macos-latest` then builds the Alfred workflow
(`contrib/alfred/build.sh <tag>`: AppKit icons and plutil, so macOS only) and adds
`autoflow.alfredworkflow` and its line in `checksums.txt` to the release; CI builds it on every
pull request too.

`.github/workflows/image.yml` builds the `Dockerfile` for amd64 and arm64 on every push and pull
request, runs flows in the image (without a secret store, with its keyring, with a store file, and
with a KeePass database), and publishes it to
`ghcr.io/fqix/autoflow` (`:main` from main, `:vX.Y.Z` and `:latest` from a tag). It uses plain
`docker` commands, no extra actions. The image's entry point is `scripts/docker-entrypoint.sh`:
given a keyring password it starts a session bus and gnome-keyring before it execs autoflow.

`.github/workflows/lgtm.yml` only calls the workflow of the same name in `fqix/.github` (`@main`,
shared with the other fqix repositories: change it there), which gives maintainers (write access)
Prow-style commands: `/lgtm` and `/approve` add the
`lgtm` and `approved` labels (`cancel` after either removes it; `/lgtm` also approves the pull
request as github-actions, which the repository's Actions settings must allow, and loses that
approval with its label), a new push removes `lgtm` (where the `pull_request` token may; the merge
refuses an `lgtm` older than the head commit's push in any case), and once both labels are on, the
pull request's checks are awaited and it is merged (a merge commit) with the `MERGE_TOKEN` secret (not
`GITHUB_TOKEN`, whose push would start no workflow on main). Dependabot (`.github/dependabot.yml`)
opens weekly grouped pull requests for the Go modules and the actions. The Go version stays a
manual bump across the files named above: when a module update raises the `go` line in `go.mod`,
the image build and e2e fail on that pull request until they follow.

## Architecture

Request path for `autoflow run`: `cmd/autoflow/main.go` (only `main`, and the `version` that
release builds inject) → `cli.Main` → the cobra tree (`newRootCmd` in `internal/cli/root.go`) →
`newRunCmd` → `app.loadConfig` (`config.Load`, which merges a file or a directory of YAML, then
`config.Lint`) → `flow.Runner`. `otp`, `pass`, `keepass`, `proxy` and `browser` do not use
`loadConfig`: `proxy` calls `loadLinted` itself, `otp` and `pass` load the config leniently for
`otp_key` only (`app.otpStore`), `keepass` leniently for its `keepass` block (and with
`loadLinted` for `import --secret`), `browser` does not read it.

`internal/cli` follows the usual cobra layout: one `new...Cmd(a *app)` constructor per command,
which declares that command's options, its argument count (`cobra.ExactArgs`, ...) and its help.
The `app` holds the streams and the one `opts` the options are read into. A handler reports its
own errors and returns an exit code; `RunE` wraps it with `exit(code)`, an `exitError` that
`Main` turns back into the process's exit code. Any other error is cobra's (unknown command or
option, wrong number of arguments): `Main` prints it and exits 2. A command that only holds
subcommands goes through `group`, so that a mistyped subcommand is an error and not a help
page with exit code 0 (`TestCommandsHaveHelp` checks this). Shell completion is cobra's
(`completion <shell>` and the hidden `__complete`); `completion.go` only adds what the config
knows (flows, `-p` names and values, targets, secret names) as `ValidArgsFunction` /
`RegisterFlagCompletionFunc` callbacks.

| Package | Role |
|---|---|
| `internal/cli` | The command line: the cobra command tree, option parsing, completion callbacks, master key handling (`otpkey.go`), the KeePass passphrase (`keepass.go`) and the `exec` / `doctor` / `otp` / `pass` / `keepass` / `proxy` / `browser` commands. Tests drive it through `Main`. |
| `internal/config` | YAML types, loading/merging (`KnownFields` on, so unknown keys fail), and all static validation (`lint.go`; `dag.go` with the needs graph on `heimdalr/dag`; `shell.go`, which parses string commands as bash with `mvdan.cc/sh/v3/syntax` after replacing each `{{...}}` by a placeholder of the same length). Executes nothing. |
| `internal/tmpl` | `text/template` rendering over `Data{Vars, Params, Reg, Steps, Fail, Pass}`; a missing key is an error. `Data.Secret` rides along but templates cannot read it. `Pass` is a lookup, called for the entries a template names (`PassRefs` walks the parse tree). |
| `internal/secret` | `Resolver` for the secret sources (keychain, cotp, totp, otp, pass, keepass, command, env; `keepass.go` reads and writes a KDBX file through gokeepasslib behind `keepass` sources and `autoflow keepass`), the platform `Keyring`, `OTPStore` behind `autoflow otp`, `PassStore` behind `autoflow pass` (both on `items`), export / import, and the cross-process `OTPLedger`. |
| `internal/term` | The pty engine (`term.Run`): regexp answers with `max`, success/fail patterns, output masking, terminal handoff (raw mode) and proxy mode. |
| `internal/flow` | `Runner`: params → guards → check → steps → re-check → `on_fail`. Also batch (`batch.go`), the dependency-graph executor (`dag.go`), named outputs (`outputs.go`), the checks of all flows (`sessions.go`), the browser adapter and expiry parsing. |
| `internal/browser` | Playwright wrapper: actions, fail patterns on page text, saved session state. |
| `internal/when` | The `when` condition: an `expr-lang/expr` expression over `Env{Vars, Params, Reg, Steps, Fail}` that must be a boolean. `Compile` type-checks it, `Refs` walks its syntax tree for what it reads (lint and the reference collectors use it), and `Eval` runs it for both executors and `on_fail`. It never gets `Data.Secret`, `Pass` or a sensitive register's output. |
| `internal/guard`, `lockfile`, `qr` | `ssh -G` direct-connection guard, flock with context, QR decoding (CoreImage on macOS, gozxing on Linux). |

Things that span several files and are easy to break:

- **Secrets never reach argv, env, templates or logs.** They are fetched lazily through a
  `Value func(ctx) ([]byte, error)` closure only when a prompt matches (so OTPs are fresh), written
  to the pty, masked by `term`'s redactor, and wiped. Anything secret-bearing between steps
  (`sensitive` registers, `sensitive_outputs`) lives in `tmpl.Data.Secret` and is only reachable
  through `send_reg`; do not put such values in `Data.Reg` / `Data.Steps`. External commands get
  secrets on stdin, never as arguments.
- **Never retry an authentication that may have used a credential.** `Runner.step` refuses to
  retry `ErrUsage`, `term.ErrRepeated`, `term.ErrFail` and `noRetry` (a secret was already sent).
  Exit codes come from sentinel errors in `flow.ExitCode`, so wrap with `%w` and keep the
  sentinel in the chain.
- **Lint is the gate; the runtime assumes a linted config.** Every command that uses
  the config lints it first. The one
  exception is shell completion (`internal/cli/completion.go`): it only looks up names and has to
  work while the config is being edited, so it must not rely on anything lint guarantees. Adding a config field usually touches:
  the struct in `config/config.go`, `config/lint.go`, the reference collectors in `config/dag.go`
  (`stepTexts`, `StepIDRefs`, `stepRegRefs` — a template-bearing field missing there escapes the
  "may only read what it needs" check), the runner, the `--dry-run` path, and both READMEs.
  A field that holds an expression rather than a template is not a `stepTexts` entry: like
  `when`, it is compiled in lint (`checkWhen`) and its `when.Refs` feed `StepIDRefs` /
  `stepRegRefs` (`whenRefs`). A field that holds a shell command string goes through `checkCmd`
  (or `shellSyntax` when it is not a template), so lint parses it.
- **Two executors, one step.** `Runner.run` has the ordered loop; `runDAG` takes over as soon as
  any step has `needs` (`Flow.IsDAG`). They only decide when a step starts: what a step means
  (`when`, `ignore_error`, cancellation, outcomes, dry-run placeholders) lives in `runStep`, and
  `recordStep` files its result. Tests of step semantics run on both (`bothExecutors`).
  `on_fail` has its own loop in `failed`: a failing cleanup step never stops the others.
- **stdout vs stderr is part of the contract.** Command output goes to `Runner.Stdout`, progress
  and logs to `Runner.Stderr`. Under `autoflow proxy`, real stdout is the ssh byte stream and
  nothing else may be written to it. Batch gives each target a `fork`ed Runner with prefixed writers.
- **Serialization points.** `ensure` targets are locked per flow+params (`keyedMutex`) so parallel
  targets log in once; OTP secrets are resolved one at a time per account identity and never
  return the same code twice, in-process and across processes via `otp-ledger.json`; `proxy`
  takes a per-flow file lock until the stream is up.
- **A protected OTP store needs the master key on every path.** The key comes from
  `AUTOFLOW_OTP_KEY` / `AUTOFLOW_OTP_KEY_FILE`, read once in `realMain` (`opts.loadMasterKeys`),
  which also removes the variable from the environment so that no child inherits it. It travels
  as `OTPStore.Key` and `Resolver.OTPKey`: code that builds either must pass it on (`newResolver`
  does). A command that will need the key calls `opts.needMasterKey` first: when the
  environment gave none it resolves the secret the config names as `otp_key` (nothing is read
  without it), else asks on `/dev/tty` (`askMasterKey`), each for at most a minute. For this
  one setting the `otp` commands load the config too, leniently (`otpConfig`). The tests point
  `AUTOFLOW_CONFIG` at nothing and replace `askMasterKey`, so they never reach the developer's
  real key or terminal; it is asked before a flow starts,
  never from inside the resolver, where a prompt would eat a step's timeout. Reading a seed verifies the key by decrypting; any other store operation must call
  `guard`. `internal/secret/masterkey.go` has the format, `otpkeyops.go` migrate / rotate / status.
- **Passwords are never stored in the clear.** `PassStore` refuses to write into a store that has
  no master key (`ErrPassNeedsKey`), so a password entry is always ciphertext; OTP accounts may
  still be plain. The two kinds are sealed in separate domains (`sealDomain` in `masterkey.go`):
  the same name and key must not let an OTP link open as a password, which would be typed at a
  prompt. `Migrate`, `Rotate` and `KeyStatus` cover both kinds; a new kind of entry has to be
  added there too, or a rotation locks it out. The user name and URL of an entry are metadata,
  stored in the clear: `PassStore.Meta` reads them without the key, which is what
  `{{.pass.<name>.user}}` and `--dry-run` rely on. `pass export` writes ciphertext unless
  `--plain`, and so does `keepass export` (the same format, sealed with the OTP master key);
  nothing else may print a password except `pass show` and `pass gen` on stdout.
- **A store file is the platform store by another name.** `AUTOFLOW_STORE_FILE` (read in
  `opts.loadMasterKeys`) travels as `OTPStore.File`, `PassStore.File` and `Resolver.StoreFile`,
  and `items` / `Keyring` branch on it (`internal/secret/filestore.go`): code that builds a
  store or a resolver must pass it on, or it reaches for the keychain instead. The file never
  holds a plain entry: `OTPStore.put` refuses a write without a key, and the first write
  records the key (`initFile`), which only write paths call, never a read or a `--dry-run`.
  The commands that write take the store with `keyToWrite`, so that a new file's key is asked
  for on the terminal when none was given.
  The generic `keychain` source does not use it.
- **A KeePass database is one file, decrypted once and written whole.** `secret.Keepass` decrypts
  the KDBX file in `Open` (the Argon2 key derivation is the slow part, so `opts.needKeepassKey`
  opens it once, before a flow starts, and hands the same `Keepass` to every resolver as
  `Resolver.Keepass`; code that builds a resolver must pass it on, like the master key:
  `newResolver`, `secretsCheck`, `readConfiguredKey` for an `otp_key` kept in KeePass) and
  keeps only the entries that `keepass` sources of the config name. The passphrase comes from
  the secret `keepass.key` names, else `/dev/tty`; there is no agent, so no terminal and no
  `keepass.key` is an error. Writes go through `Keepass.Update`: lock file, decode, change,
  encode, atomic rename, refused when the file changed meanwhile (KeePassXC saving) and for
  KDBX 3 files (gokeepasslib writes KDBX 3 attachments that KeePassXC reads as empty).
  gokeepasslib takes Argon2id's id for AES-KDF, so `decode` checks the KDF id itself.
  `KeepassEditor.saveHistory` keeps KeePass's history shape (one `History`, entries without
  their own history): gokeepasslib does not enforce it, and KeePassXC refuses a file that
  breaks it. `scripts/e2e/proxycommand.sh` checks both directions against `keepassxc-cli`.
- **No unattended logins.** Background session keepalive (`keep`, `status`, `service`, `notify`)
  was removed on purpose: a login happens only when `run`, `exec` or `proxy` is invoked.
  `check --all` and `doctor` must never log in (`Runner.Sessions` runs checks only).
- **`exec` checks before it unlocks.** `run` asks for the KeePass passphrase and the master key up
  front; `exec` runs the check first, because it stands in front of every command and opening a
  KeePass database takes half a second. Its stdout belongs to the command, which replaces the
  process (`execProcess`, a variable for the tests).
- **Platform differences are data, not build tags.** `Keyring`, `OTPStore` and `qr.Decoder`
  take a `GOOS` value and shell out to OS tools (`security`, `secret-tool`,
  `osascript`, `wl-paste`) through an injectable `Runner` func, so both the macOS and Linux paths
  are unit-tested on either OS. Only `term/rawmode_{darwin,linux}.go` use build constraints.

## Testing conventions

- The test binary doubles as a fake interactive program: `TestMain` in `internal/cli`,
  `internal/flow` and `internal/term` checks `AUTOFLOW_FAKE` and acts as one instead of running
  tests. The modes differ per package (`internal/cli` only has `repeat`; see `fake` / `fakeMain`
  in that package's test file). Test configs refer to the binary as `$FAKE` and to a temp dir as `$DIR`.
- Flow tests write inline YAML and go through `config.Parse` → `config.Lint` → `Runner`
  (`newEnv(t).runner(doc)` in `internal/flow/runner_test.go`), so they also exercise lint.
- External tools are faked by injecting `Runner` funcs, clocks (`Now`) and `Sleep`, not by
  putting stubs on `PATH`.
- `TestExamplesLint` loads every file in `examples/` alone and the directory as a whole: each
  example must be self-contained and names must not clash across files.
- The cli tests point `AUTOFLOW_KEEPASS_FILE` at a file that does not exist, so that they never
  open the developer's KeePass database (`newKeepassFile` gives a test its own). The `secret`
  and `cli` tests lower `secret.KeepassArgon2Memory` / `KeepassUnlockTime` so that databases
  open fast. `scripts/e2e/proxycommand.sh` covers a database end to end, with `keepassxc-cli`
  on the other side.

## Conventions

- Code comments, log lines and error messages are in English (the Chinese lives in
  `README.zh-CN.md` and the bilingual `examples/README.md`). Progress lines start with a
  single-codepoint status emoji (`⏳ ✅ ❌ 🟡 ⏩ 🔁` and a few others); reuse the existing ones
  with the same meaning, since tests assert on log output.
- Dependencies are deliberately few (`creack/pty`, `playwright-go`, `yaml.v3`, `cobra` with `pflag`,
  `heimdalr/dag` for the needs and ensure graphs, `mvdan.cc/sh/v3` for its `syntax` parser only,
  `expr-lang/expr` for `when`, `google/renameio` for replacing files in one step,
  `makiuchi-d/gozxing` for QR codes on Linux and in tests, `clipperhouse/displaywidth` for
  aligning tables, and `tobischo/gokeepasslib` for KeePass databases); raw mode is done
  with termios ioctls from the standard library rather than `golang.org/x/term`.
- Commit messages follow Conventional Commits (`feat:`, `docs:`, `ci:`, `refactor:`), in English.
