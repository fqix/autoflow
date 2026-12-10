# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

autoflow is a single Go binary (`github.com/fqix/autoflow`, Go 1.27, macOS and Linux only) for
config-driven terminal automation: it runs commands in a pty and answers prompts from YAML,
orchestrates multi-step flows, runs them across many targets, acts as an ssh `ProxyCommand`,
drives web logins through Playwright, and keeps login sessions alive in the background.

`README.md` is the user-facing reference for the config schema, commands and exit codes;
`README.zh-CN.md` is its translation. A behaviour change is not done until both READMEs, the
`usage` string in `cmd/autoflow/main.go` and, where it helps, a file in `examples/` are updated.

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
- QR tests need `qrencode`, plus `zbarimg` on Linux
- browser tests (`internal/browser`, `internal/flow` `-run 'Login|Wrong|Wait|MatchFail|Browser'`) need
  `go run ./cmd/autoflow browser install`; `AUTOFLOW_BROWSER_TESTS=1` turns "not installed" into a failure

Linux end-to-end tests (real Secret Service, real OpenSSH bastion with password + TOTP behind
`ProxyCommand autoflow proxy`) run as root in a throwaway container:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.27-trixie bash scripts/e2e/run.sh   # SKIP_UNIT=1 skips vet/test
```

Keep that image's Go version (also in `.github/workflows/ci.yml`) in step with `go.mod`.

Releases: pushing a `v*` tag runs `scripts/release.sh`, which cross-compiles with `CGO_ENABLED=0`
(the code must stay cgo-free). Archive names carry no version because `install.sh` downloads
`releases/latest/download/<asset>`.

## Architecture

Request path for `autoflow run`: `cmd/autoflow/main.go` `realMain` → `config.Load` (merges a
file or a directory of YAML) → `config.Lint` → `flow.Runner`. `keep`, `status`, `service`, `otp`,
`proxy` and `browser` branch off before that shared load: `keep`, `proxy` and `service` call
`loadLinted` themselves, the others do not read the config at all. `completion` and the hidden
`__complete` (called by the completion scripts) are handled even earlier, before option parsing;
`__complete` reads the config with `config.Load` only, without lint.

| Package | Role |
|---|---|
| `internal/config` | YAML types, loading/merging (`KnownFields` on, so unknown keys fail), and all static validation (`lint.go`, `dag.go`). Executes nothing. |
| `internal/tmpl` | `text/template` rendering over `Data{Vars, Params, Reg, Steps, Fail}`; a missing key is an error. `Data.Secret` rides along but templates cannot read it. |
| `internal/secret` | `Resolver` for the secret sources (keychain, cotp, totp, otp, command, env), the platform `Keyring`, `OTPStore` behind `autoflow otp`, and the cross-process `OTPLedger`. |
| `internal/term` | The pty engine (`term.Run`): regexp answers with `max`, success/fail patterns, output masking, terminal handoff (raw mode) and proxy mode. |
| `internal/flow` | `Runner`: params → guards → check → steps → re-check → `on_fail`. Also batch (`batch.go`), the dependency-graph executor (`dag.go`), named outputs (`outputs.go`), the browser adapter and expiry parsing. |
| `internal/browser` | Playwright wrapper: actions, fail patterns on page text, saved session state. |
| `internal/keep` | `Keeper` scheduling, persisted state, backoff/disable rules, the `notify` command (`notify.go`: the event goes in `AUTOFLOW_*` environment variables, never through templates); renders the launchd plist and systemd unit. |
| `internal/guard`, `lockfile`, `qr` | `ssh -G` direct-connection guard, flock with context, QR decoding via OS tools. |

Things that span several files and are easy to break:

- **Secrets never reach argv, env, templates or logs.** They are fetched lazily through a
  `Value func(ctx) ([]byte, error)` closure only when a prompt matches (so OTPs are fresh), written
  to the pty, masked by `term`'s redactor, and wiped. Anything secret-bearing between steps
  (`sensitive` registers, `sensitive_outputs`) lives in `tmpl.Data.Secret` and is only reachable
  through `send_reg`; do not put such values in `Data.Reg` / `Data.Steps`. External commands get
  secrets on stdin, never as arguments.
- **Never retry an authentication that may have used a credential.** `Runner.step` refuses to
  retry `ErrUsage`, `term.ErrRepeated`, `term.ErrFail` and `noRetry` (a secret was already sent);
  `keep` disables an entry outright on exit codes 2/3/4. Exit codes come from sentinel errors in
  `flow.ExitCode`, so wrap with `%w` and keep the sentinel in the chain.
- **Lint is the gate; the runtime assumes a linted config.** Every command that uses
  the config lints it first, and `keep` ignores a reloaded config that fails lint. The one
  exception is shell completion (`cmd/autoflow/completion.go`): it only looks up names and has to
  work while the config is being edited, so it must not rely on anything lint guarantees. Adding a config field usually touches:
  the struct in `config/config.go`, `config/lint.go`, the reference collectors in `config/dag.go`
  (`stepTexts`, `StepIDRefs`, `stepRegRefs` — a template-bearing field missing there escapes the
  "may only read what it needs" check), the runner, the `--dry-run` path, and both READMEs.
- **Steps run through two executors.** `Runner.run` has the ordered loop; `runDAG` takes over as
  soon as any step has `needs` (`Flow.IsDAG`). Step semantics (`when`, `ignore_error`,
  `recordStep` outcomes, dry-run placeholders) must be changed in both.
- **stdout vs stderr is part of the contract.** Command output goes to `Runner.Stdout`, progress
  and logs to `Runner.Stderr`. Under `autoflow proxy`, real stdout is the ssh byte stream and
  nothing else may be written to it. Batch gives each target a `fork`ed Runner with prefixed writers.
- **Serialization points.** `ensure` targets are locked per flow+params (`keyedMutex`) so parallel
  targets log in once; OTP secrets are resolved one at a time per account identity and never
  return the same code twice, in-process and across processes via `otp-ledger.json`; `proxy`
  takes a per-flow file lock until the stream is up; `keep` is single-instance via flock.
- **Platform differences are data, not build tags.** `Keyring`, `OTPStore`, `qr.Decoder` and
  `cmdService` take a `GOOS` value and shell out to OS tools (`security`, `secret-tool`,
  `osascript`, `zbarimg`) through an injectable `Runner` func, so both the macOS and Linux paths
  are unit-tested on either OS. Only `term/rawmode_{darwin,linux}.go` use build constraints.

## Testing conventions

- The test binary doubles as a fake interactive program: `TestMain` in `cmd/autoflow`,
  `internal/flow` and `internal/term` checks `AUTOFLOW_FAKE` and acts as one instead of running
  tests. The modes differ per package (`cmd/autoflow` only has `repeat`; see `fake` / `fakeMain`
  in that package's test file). Test configs refer to the binary as `$FAKE` and to a temp dir as `$DIR`.
- Flow tests write inline YAML and go through `config.Parse` → `config.Lint` → `Runner`
  (`newEnv(t).runner(doc)` in `internal/flow/runner_test.go`), so they also exercise lint.
- External tools are faked by injecting `Runner` funcs, clocks (`Now`) and `Sleep`, not by
  putting stubs on `PATH`.
- `TestExamplesLint` loads every file in `examples/` alone and the directory as a whole: each
  example must be self-contained and names must not clash across files.

## Conventions

- Code comments, log lines and error messages are in English (the Chinese lives in
  `README.zh-CN.md` and the bilingual `examples/README.md`). Progress lines start with a
  single-codepoint status emoji (`⏳ ✅ ❌ 🟡 ⏩ 🔁` and a few others); reuse the existing ones
  with the same meaning, since tests assert on log output.
- Dependencies are deliberately few (`creack/pty`, `playwright-go`, `yaml.v3`); raw mode is done
  with termios ioctls from the standard library rather than `golang.org/x/term`.
- Commit messages follow Conventional Commits (`feat:`, `docs:`, `ci:`, `refactor:`), in English.
