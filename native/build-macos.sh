#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${1:-$(go env GOARCH)}"
case "$ARCH" in
  arm64|amd64) ;;
  *) echo "unsupported GOARCH: $ARCH (use arm64 or amd64)" >&2; exit 2 ;;
esac
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build-macos.sh must run on macOS with Xcode Command Line Tools" >&2
  exit 2
fi
if ! xcode-select -p >/dev/null 2>&1; then
  echo "Xcode/Command Line Tools not selected; install them before building Wails" >&2
  exit 2
fi

OUT="$ROOT/native/build/macos"
APP="$OUT/WMPFWorkbench.app"
if [[ -e "$APP" ]]; then
  echo "refusing to overwrite existing output: $APP" >&2
  exit 2
fi
TMP=""
mkdir -p "$OUT"
TMP="$(mktemp -d "$OUT/.macos-build.XXXXXX")"
cleanup() { if [[ -n "$TMP" ]]; then rm -rf "$TMP"; fi; }
trap cleanup EXIT

(
  cd "$ROOT/native"
  export CGO_LDFLAGS="${CGO_LDFLAGS:-} -framework UniformTypeIdentifiers"
  CGO_ENABLED=1 GOOS=darwin GOARCH="$ARCH" go build -tags production -trimpath -ldflags='-s -w' -o "$TMP/WMPFWorkbench" ./cmd/workbench-gui
)
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
install -m 0755 "$TMP/WMPFWorkbench" "$APP/Contents/MacOS/WMPFWorkbench"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
  <key>CFBundleExecutable</key><string>WMPFWorkbench</string>
  <key>CFBundleIdentifier</key><string>org.wmpfworkbench.native</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>WMPFWorkbench</string>
  <key>CFBundleDisplayName</key><string>小程序工作台</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0.9</string>
  <key>CFBundleVersion</key><string>1.0.9</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
/usr/bin/plutil -lint "$APP/Contents/Info.plist" >/dev/null
# Seal the final app bundle for local macOS validation. Ad-hoc signing is not
# Developer ID signing and does not provide notarization or distributability.
/usr/bin/codesign --force --deep --sign - "$APP"
/usr/bin/codesign --verify --deep --strict "$APP"
printf 'Built %s (%s, ad-hoc signed for local use)\n' "$APP" "$ARCH"
