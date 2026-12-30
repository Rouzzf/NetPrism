#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_BUNDLE="${ROOT_DIR}/dist/NetPrism.app"
CONTENTS="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS}/MacOS"
RESOURCES_DIR="${CONTENTS}/Resources"

echo "[1/5] Generating macOS AppIcon.icns..."
python3 "${ROOT_DIR}/scripts/generate-icon.py"

echo "[2/5] Building optimized Release binaries..."
if [[ -z "${CI:-}" ]]; then
  cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release --workspace --offline
else
  cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release --workspace
fi

echo "[3/5] Assembling ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp "${ROOT_DIR}/target/release/netprism-app" "${MACOS_DIR}/netprism-app"
cp "${ROOT_DIR}/target/release/netprism-daemon" "${MACOS_DIR}/netprism-daemon"
chmod +x "${MACOS_DIR}/netprism-app" "${MACOS_DIR}/netprism-daemon"

if [[ -f "${ROOT_DIR}/assets/sing-box" ]]; then
  cp "${ROOT_DIR}/assets/sing-box" "${RESOURCES_DIR}/sing-box"
  chmod +x "${RESOURCES_DIR}/sing-box"
elif command -v sing-box >/dev/null 2>&1; then
  cp "$(command -v sing-box)" "${RESOURCES_DIR}/sing-box"
  chmod +x "${RESOURCES_DIR}/sing-box"
fi

if [[ -f "${ROOT_DIR}/assets/AppIcon.icns" ]]; then
  cp "${ROOT_DIR}/assets/AppIcon.icns" "${RESOURCES_DIR}/AppIcon.icns"
fi

if [[ -d "${ROOT_DIR}/assets/wallpapers" ]]; then
  mkdir -p "${RESOURCES_DIR}/wallpapers"
  cp -R "${ROOT_DIR}/assets/wallpapers/." "${RESOURCES_DIR}/wallpapers/"
fi

cat > "${CONTENTS}/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>NetPrism</string>
  <key>CFBundleDisplayName</key>
  <string>NetPrism</string>
  <key>CFBundleIdentifier</key>
  <string>com.netprism.desktop</string>
  <key>CFBundleVersion</key>
  <string>1.0.0</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0</string>
  <key>CFBundleExecutable</key>
  <string>netprism-app</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

echo "[4/5] Ad-hoc signing NetPrism.app..."
codesign --force --deep --sign - "${APP_BUNDLE}" >/dev/null 2>&1 || true

echo "[5/5] Done!"
du -sh "${APP_BUNDLE}"
ls -lh "${MACOS_DIR}" "${RESOURCES_DIR}"
