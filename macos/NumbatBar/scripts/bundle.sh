#!/usr/bin/env bash
# Builds NumbatBar.app: the SwiftPM menu bar executable plus a numbat CLI built
# from this checkout, wrapped in a minimal LSUIElement bundle and ad-hoc signed.
#
#   macos/NumbatBar/scripts/bundle.sh            # -> macos/NumbatBar/build/NumbatBar.app
#   macos/NumbatBar/scripts/bundle.sh --install  # also installs to /Applications and relaunches it
#   NUMBATBAR_SKIP_CLI=1 macos/NumbatBar/scripts/bundle.sh   # use an installed numbat instead
set -euo pipefail

install=0
[[ "${1:-}" == "--install" ]] && install=1

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="$here/build"
app="$out/NumbatBar.app"
version="${NUMBATBAR_VERSION:-0.1.0}"
# Build number: commits on this branch, so every build orders correctly; commit for traceability.
build="$(git -C "$repo" rev-list --count HEAD)"
commit="$(git -C "$repo" rev-parse --short HEAD)$(git -C "$repo" diff --quiet HEAD -- || echo -dirty)"

swift build --package-path "$here" -c release --arch arm64 --arch x86_64
bin_dir="$(swift build --package-path "$here" -c release --arch arm64 --arch x86_64 --show-bin-path)"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin_dir/NumbatBar" "$app/Contents/MacOS/NumbatBar"
cp -R "$bin_dir/NumbatBar_NumbatBarCore.bundle" "$app/Contents/Resources/"

rm -rf "$out/AppIcon.iconset"
swift "$here/tools/make-icon.swift" "$out/AppIcon.iconset"
iconutil -c icns "$out/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"
rm -rf "$out/AppIcon.iconset"

if [[ -z "${NUMBATBAR_SKIP_CLI:-}" ]]; then
  for arch in arm64 amd64; do
    (cd "$repo" && CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" go build -trimpath -o "$out/numbat-$arch" ./cmd/numbat)
  done
  lipo -create -output "$app/Contents/Resources/numbat" "$out/numbat-arm64" "$out/numbat-amd64"
  rm -f "$out/numbat-arm64" "$out/numbat-amd64"
fi

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>ai.perplexity.numbat.bar</string>
  <key>CFBundleName</key><string>NumbatBar</string>
  <key>CFBundleDisplayName</key><string>Numbat</string>
  <key>CFBundleExecutable</key><string>NumbatBar</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$build</string>
  <key>NumbatBarCommit</key><string>$commit</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>Apache-2.0</string>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$app"
echo "$app ($version, build $build, $commit)"

if (( install )); then
  dest="/Applications/NumbatBar.app"
  pkill -x NumbatBar || true
  rm -rf "$dest"
  ditto "$app" "$dest"
  open "$dest"
  echo "installed $dest"
fi
