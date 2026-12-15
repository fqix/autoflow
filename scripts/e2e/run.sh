#!/usr/bin/env bash
# Linux end-to-end tests for autoflow, run as root in a throwaway Debian container:
#
#   docker run --rm -v "$PWD":/src -w /src golang:1.27-trixie bash scripts/e2e/run.sh
#
# Steps: install tools -> (unit tests) -> build -> Secret Service / QR checks ->
# real OpenSSH bastion with password + TOTP behind `ProxyCommand autoflow proxy`, the second
# time with the password and seed in a KeePass database that autoflow creates and
# keepassxc-cli reads and changes.
# SKIP_UNIT=1 skips `go vet` / `go test` (CI runs them in a separate job).
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
E2E=$PWD/scripts/e2e
T0=$(date +%s); N=6; i=0; FAIL=0; CUR=
step() { i=$((i+1)); CUR=$1; S0=$(date +%s); echo "⏳ $i/$N › $CUR"; }
finish() {
	local rc=$1 d=$(( $(date +%s) - S0 ))s
	if [ "$rc" = 0 ]; then echo "✅ $i/$N › $CUR  $d"; else echo "❌ $i/$N › $CUR  $d (rc=$rc)"; FAIL=1; fi
}

step "install zbar / libsecret / gnome-keyring / openssh / keepassxc-cli"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends \
	zbar-tools qrencode libsecret-tools gnome-keyring dbus dbus-daemon \
	openssh-server openssh-client libpam-google-authenticator procps keepassxc-minimal >/dev/null 2>&1
finish $?

step "go vet + go test -race"
if [ -n "${SKIP_UNIT:-}" ]; then
	echo "⏩ skipped (SKIP_UNIT)"; finish 0
else
	go vet ./... && go test -race -count=1 ./... 2>&1 | grep -E '^(ok|FAIL|---|panic)|_test.go'
	finish "${PIPESTATUS[0]}"
fi

step "build autoflow"
# -buildvcs=false: the checkout may belong to another user than this root container, and
# git then refuses to report VCS status ("dubious ownership").
if go build -buildvcs=false -o /usr/local/bin/autoflow ./cmd/autoflow && autoflow version; then
	finish 0
else
	finish 1
	echo "📊 stopping: nothing else can run without the binary"
	exit 1
fi

step "Secret Service + QR"
dbus-run-session -- bash "$E2E/secret-service.sh"
finish $?

step "OpenSSH bastion behind ProxyCommand autoflow proxy"
bash "$E2E/proxycommand.sh"
finish $?

step "summary"; finish $FAIL
echo "📊 total $(( $(date +%s) - T0 ))s"
exit $FAIL
