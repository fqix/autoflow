#!/usr/bin/env bash
# Build release archives for every supported platform into dist/:
#
#   scripts/release.sh [version]        # version defaults to `git describe`
#
# Produces dist/autoflow_<os>_<arch>.tar.gz (binary, LICENSE, READMEs) and dist/checksums.txt.
# Asset names carry no version so install.sh can use .../releases/latest/download/<asset>.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
PLATFORMS=(darwin/amd64 darwin/arm64 linux/amd64 linux/arm64)
N=$(( ${#PLATFORMS[@]} + 1 )); i=0
step() { i=$((i+1)); echo "⏳ $i/$N › $*"; }

rm -rf dist && mkdir -p dist
for p in "${PLATFORMS[@]}"; do
	os=${p%/*} arch=${p#*/} name=autoflow_${os}_${arch}
	step "build $name ($VERSION)"
	stage=dist/$name
	mkdir -p "$stage"
	# Pure Go (creack/pty needs no cgo), so every target cross-compiles from one machine.
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X main.version=$VERSION" -o "$stage/autoflow" ./cmd/autoflow
	cp LICENSE README.md README.zh-CN.md "$stage/"
	# No macOS extended attributes / AppleDouble files: GNU tar warns about them on Linux.
	COPYFILE_DISABLE=1 tar --no-xattrs -C "$stage" -czf "dist/$name.tar.gz" autoflow LICENSE README.md README.zh-CN.md
	rm -rf "$stage"
done

step "checksums"
(
	cd dist
	if command -v sha256sum >/dev/null; then sha256sum ./*.tar.gz; else shasum -a 256 ./*.tar.gz; fi |
		sed 's| \./| |' > checksums.txt
)
cat dist/checksums.txt
echo "✅ dist/ ready for $VERSION"
