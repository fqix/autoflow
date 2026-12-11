#!/bin/sh
# Install autoflow from a GitHub release (macOS and Linux, amd64 / arm64).
#
#   curl -fsSL https://raw.githubusercontent.com/fqix/autoflow/main/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --version v0.2.0 --dir /usr/local/bin
#   curl -fsSL .../install.sh | sh -s -- --from-source     # go install instead (Go 1.27+)
#   curl -fsSL .../install.sh | sh -s -- --uninstall
#
# Environment: AUTOFLOW_VERSION, AUTOFLOW_INSTALL_DIR, and AUTOFLOW_BASE_URL (a mirror, or a
# directory served over HTTP holding the release assets, e.g. for testing).
#
# The archive is checked against the release's checksums.txt before anything is installed.
# No sudo is used: the default directory is ~/.local/bin.
set -eu

REPO=fqix/autoflow
VERSION=${AUTOFLOW_VERSION:-latest}
DIR=${AUTOFLOW_INSTALL_DIR:-${HOME}/.local/bin}
BASE=${AUTOFLOW_BASE_URL:-}
MODE=install

usage() {
	cat <<EOF
Install autoflow from a GitHub release (macOS and Linux, amd64 / arm64).

  curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- [options]

  --version vX.Y.Z   a specific release (default: latest; env AUTOFLOW_VERSION)
  --dir PATH         install directory (default: ~/.local/bin; env AUTOFLOW_INSTALL_DIR)
  --from-source      build with go install instead (Go 1.27+)
  --uninstall        remove the binary (config, state and OTP accounts are kept)

AUTOFLOW_BASE_URL points downloads at a mirror or a directory of release assets.
EOF
}

while [ $# -gt 0 ]; do
	case $1 in
	--version) VERSION=${2:?--version needs a value}; shift 2 ;;
	--version=*) VERSION=${1#*=}; shift ;;
	--dir) DIR=${2:?--dir needs a value}; shift 2 ;;
	--dir=*) DIR=${1#*=}; shift ;;
	--from-source) MODE=source; shift ;;
	--uninstall) MODE=uninstall; shift ;;
	-h | --help) usage; exit 0 ;;
	*) echo "❌ unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done

STEP=0
TOTAL=5
step() { STEP=$((STEP + 1)); echo "⏳ $STEP/$TOTAL › $*"; }
ok() { echo "✅ $STEP/$TOTAL › $*"; }
die() { echo "❌ $*" >&2; exit 1; }

case $VERSION in
*[!0-9A-Za-z.+-]*) die "invalid version: $VERSION (use latest or vX.Y.Z)" ;;
latest | v[0-9]*) ;;
[0-9]*) VERSION=v$VERSION ;;
*) die "invalid version: $VERSION (use latest or vX.Y.Z)" ;;
esac
# GOBIN must be absolute, and so should the PATH hint.
case $DIR in
/*) ;;
*) DIR=$(pwd)/$DIR ;;
esac

if [ "$MODE" = uninstall ]; then
	if [ -e "$DIR/autoflow" ]; then
		rm -f "$DIR/autoflow"
		echo "🧹 removed $DIR/autoflow"
	else
		echo "⏩ $DIR/autoflow does not exist"
	fi
	echo "📝 kept: config (~/.config/autoflow), state (~/.local/state/autoflow) and OTP accounts in the"
	echo "   secret store (service autoflow-otp). If an older version installed the background service, remove it too:"
	echo "   macOS: ~/Library/LaunchAgents/io.github.fqix.autoflow.keep.plist (launchctl bootout first)"
	echo "   Linux: ~/.config/systemd/user/autoflow-keep.service (systemctl --user disable --now first)"
	exit 0
fi

# --- platform
os=$(uname -s)
case $os in
Darwin) os=darwin ;;
Linux) os=linux ;;
MINGW* | MSYS* | CYGWIN* | Windows_NT) die "Windows is not supported; install autoflow inside WSL2 instead" ;;
*) die "unsupported OS: $os (macOS and Linux only)" ;;
esac
arch=$(uname -m)
case $arch in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) die "unsupported CPU: $arch (amd64 and arm64 only)" ;;
esac
# A shell running under Rosetta reports x86_64 on Apple silicon; install the native build.
if [ "$os" = darwin ] && [ "$arch" = amd64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
	arch=arm64
fi

if [ "$MODE" = source ]; then
	TOTAL=2
	step "go install github.com/$REPO/cmd/autoflow@$VERSION into $DIR"
	command -v go >/dev/null 2>&1 || die "--from-source needs Go 1.27+ (https://go.dev/dl/)"
	mkdir -p "$DIR"
	GOBIN=$DIR go install "github.com/$REPO/cmd/autoflow@$VERSION"
	ok "built"
else
	asset=autoflow_${os}_${arch}.tar.gz
	if [ -n "$BASE" ]; then
		url=${BASE%/}
	elif [ "$VERSION" = latest ]; then
		url=https://github.com/$REPO/releases/latest/download
	else
		url=https://github.com/$REPO/releases/download/$VERSION
	fi

	if command -v curl >/dev/null 2>&1; then
		fetch() { curl -fsSL --retry 3 --connect-timeout 15 -o "$2" "$1"; }
	elif command -v wget >/dev/null 2>&1; then
		fetch() { wget -q -T 15 -t 3 -O "$2" "$1"; }
	else
		die "curl or wget is required"
	fi
	if command -v sha256sum >/dev/null 2>&1; then
		sha256() { sha256sum "$1" | cut -d' ' -f1; }
	elif command -v shasum >/dev/null 2>&1; then
		sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
	else
		die "sha256sum or shasum is required to verify the download"
	fi

	tmp=$(mktemp -d 2>/dev/null || mktemp -d -t autoflow)
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 130' INT TERM # leaving through exit still runs the EXIT cleanup

	step "download $asset ($VERSION) from $url"
	if ! fetch "$url/$asset" "$tmp/$asset"; then
		die "download failed: $url/$asset
   If no release has been published yet, build from source instead: sh -s -- --from-source"
	fi
	ok "downloaded $(wc -c <"$tmp/$asset" | tr -d ' ') bytes"

	step "verify the sha256 checksum"
	fetch "$url/checksums.txt" "$tmp/checksums.txt" || die "cannot download checksums.txt from $url"
	want=$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' "$tmp/checksums.txt")
	[ -n "$want" ] || die "checksums.txt has no entry for $asset"
	got=$(sha256 "$tmp/$asset")
	[ "$got" = "$want" ] || die "checksum mismatch for $asset: got $got, want $want"
	ok "checksum matches"

	step "extract"
	tar -xzf "$tmp/$asset" -C "$tmp" autoflow
	ok "extracted"

	step "install into $DIR"
	mkdir -p "$DIR" 2>/dev/null || die "cannot create $DIR; pick another one with --dir"
	[ -w "$DIR" ] || die "$DIR is not writable; pick another one with --dir (or run with sudo for a system directory)"
	# Copy then rename, so a running autoflow (e.g. an ssh ProxyCommand) is replaced atomically.
	cp "$tmp/autoflow" "$DIR/.autoflow.new"
	chmod 755 "$DIR/.autoflow.new"
	mv -f "$DIR/.autoflow.new" "$DIR/autoflow"
	ok "installed $DIR/autoflow"
fi

step "check"
"$DIR/autoflow" version
ok "done"

case ":$PATH:" in
*":$DIR:"*) ;;
*)
	echo "💡 $DIR is not on your PATH; add it to your shell profile:"
	echo "   export PATH=\"$DIR:\$PATH\""
	;;
esac
if [ "$os" = linux ]; then
	echo "💡 optional on Linux: libsecret-tools (secret-tool) for the keychain / otp store, zbar-tools for QR import"
fi
echo "📄 next: autoflow --help, examples at https://github.com/$REPO/tree/main/examples"
