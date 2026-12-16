#!/bin/bash
# Packs the Alfred workflow into dist/autoflow.alfredworkflow (a zip of info.plist, af.sh and
# the icons rendered from icons/*.svg). Open the file to import it.
#
#   contrib/alfred/build.sh [version]   # version defaults to `git describe`
#
# macOS only: the icons are rendered with AppKit and the version is set with plutil. The Release
# workflow builds it on a macOS runner and uploads it to the release.
set -euo pipefail

src=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$src/../.." && pwd)
out="$root/dist/autoflow.alfredworkflow"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

render() { # <icon name> <path in the workflow>
	osascript -l JavaScript "$src/render-icon.js" "$src/icons/$1.svg" "$work/$2" 256 >/dev/null
}

plutil -lint "$src/info.plist" >/dev/null
cp "$src/info.plist" "$src/af.sh" "$work/"
chmod 755 "$work/af.sh"
plutil -replace version -string "${1:-$(git -C "$root" describe --tags --always --dirty)}" "$work/info.plist"

# icon.png is the workflow's icon, <uid>.png the icon of an object in Alfred's editor, and
# icons/<name>.png what af.sh puts on the items it lists.
mkdir "$work/icons"
render autoflow icon.png
for name in autoflow otp pw; do
	render "$name" "icons/$name.png"
done
plutil -convert json -o - "$src/info.plist" |
	jq -r '.objects[] | select(.type == "alfred.workflow.input.scriptfilter") | "\(.uid) \(.config.keyword)"' |
	while read -r uid keyword; do
		case $keyword in
		af) render autoflow "$uid.png" ;;
		otp | "otp add") render otp "$uid.png" ;;
		pw | "pw add") render pw "$uid.png" ;;
		*)
			echo "❌ no icon for keyword $keyword" >&2
			exit 1
			;;
		esac
	done

mkdir -p "$root/dist"
rm -f "$out"
(cd "$work" && zip -q -r -X "$out" .)
echo "✅ $out"
