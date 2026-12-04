#!/usr/bin/env bash
# Package ClaudeGuard into a signed macOS .app bundle and distributable .dmg
# Usage:
#   ./scripts/package-macos.sh [--arch arm64|x86_64] [--version 5.0.0] [--out-dir dist/macos] [--profile release|debug] [--skip-build]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HOST_ARCH="$(uname -m)"
ARCH="${HOST_ARCH}"
PROFILE="release"
OUT_DIR="${ROOT_DIR}/dist/macos"
SKIP_BUILD="0"
VERSION=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="$2"; shift 2 ;;
    --version)
      VERSION="$2"; shift 2 ;;
    --out-dir)
      OUT_DIR="$2"; shift 2 ;;
    --profile)
      PROFILE="$2"; shift 2 ;;
    --skip-build)
      SKIP_BUILD="1"; shift ;;
    -h|--help)
      sed -n '2,5p' "$0"; exit 0 ;;
    *)
      echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

case "${ARCH}" in
  arm64|aarch64)
    ARCH_LABEL="arm64"
    RUST_TARGET="aarch64-apple-darwin"
    ;;
  x86_64|amd64)
    ARCH_LABEL="x86_64"
    RUST_TARGET="x86_64-apple-darwin"
    ;;
  *)
    echo "Unsupported macOS arch: ${ARCH} (expected arm64 or x86_64)" >&2
    exit 1
    ;;
esac

if [[ -z "${VERSION}" ]]; then
  VERSION="$(grep -m1 '^version' "${ROOT_DIR}/crates/cg-daemon/Cargo.toml" | sed -E 's/.*"([^"]+)".*/\1/')"
fi
VERSION="${VERSION#v}"

CARGO_PROFILE_FLAG=""
TARGET_SUBDIR="debug"
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_PROFILE_FLAG="--release"
  TARGET_SUBDIR="release"
fi

echo "📦 Packaging ClaudeGuard v${VERSION} for macOS (${ARCH_LABEL}, target=${RUST_TARGET}, profile=${PROFILE})"

if [[ "${SKIP_BUILD}" != "1" ]]; then
  echo "→ Building claudeguard-daemon & claudeguard-cli..."
  (cd "${ROOT_DIR}" && cargo build -p cg-daemon --bins --target "${RUST_TARGET}" ${CARGO_PROFILE_FLAG})
  echo "→ Building claudeguard-gui..."
  (cd "${ROOT_DIR}" && cargo build --manifest-path crates/cg-gui/Cargo.toml --bin claudeguard-gui --target "${RUST_TARGET}" ${CARGO_PROFILE_FLAG})
fi

DAEMON_BIN="${ROOT_DIR}/target/${RUST_TARGET}/${TARGET_SUBDIR}/claudeguard-daemon"
CLI_BIN="${ROOT_DIR}/target/${RUST_TARGET}/${TARGET_SUBDIR}/claudeguard-cli"
GUI_BIN="${ROOT_DIR}/crates/cg-gui/target/${RUST_TARGET}/${TARGET_SUBDIR}/claudeguard-gui"

# Allow fallback to default target dir when --skip-build is used for native host builds
if [[ ! -f "${DAEMON_BIN}" && -f "${ROOT_DIR}/target/${TARGET_SUBDIR}/claudeguard-daemon" ]]; then
  DAEMON_BIN="${ROOT_DIR}/target/${TARGET_SUBDIR}/claudeguard-daemon"
  CLI_BIN="${ROOT_DIR}/target/${TARGET_SUBDIR}/claudeguard-cli"
fi
if [[ ! -f "${GUI_BIN}" && -f "${ROOT_DIR}/crates/cg-gui/target/${TARGET_SUBDIR}/claudeguard-gui" ]]; then
  GUI_BIN="${ROOT_DIR}/crates/cg-gui/target/${TARGET_SUBDIR}/claudeguard-gui"
fi

for bin in "${DAEMON_BIN}" "${CLI_BIN}" "${GUI_BIN}"; do
  if [[ ! -f "${bin}" ]]; then
    echo "ERROR: missing binary: ${bin}" >&2
    exit 1
  fi
done

mkdir -p "${OUT_DIR}"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/claudeguard-pkg.XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT

APP_BUNDLE="${STAGE_DIR}/ClaudeGuard.app"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

cp "${GUI_BIN}" "${APP_BUNDLE}/Contents/MacOS/claudeguard-gui"
cp "${DAEMON_BIN}" "${APP_BUNDLE}/Contents/MacOS/claudeguard-daemon"
cp "${CLI_BIN}" "${APP_BUNDLE}/Contents/MacOS/claudeguard-cli"
chmod 755 "${APP_BUNDLE}/Contents/MacOS/"*

cp "${ROOT_DIR}/scripts/uninstall-macos.sh" "${APP_BUNDLE}/Contents/Resources/uninstall-macos.sh"
chmod 755 "${APP_BUNDLE}/Contents/Resources/uninstall-macos.sh"

# Generate multi-resolution .icns from assets/icon.png using macOS sips + iconutil
ICON_SRC="${ROOT_DIR}/assets/icon.png"
if [[ -f "${ICON_SRC}" ]]; then
  echo "→ Generating ClaudeGuard.icns from assets/icon.png..."
  ICONSET="${STAGE_DIR}/ClaudeGuard.iconset"
  mkdir -p "${ICONSET}"
  for sz in 16 32 128 256 512; do
    sips -z "${sz}" "${sz}" "${ICON_SRC}" --out "${ICONSET}/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "${sz2}" "${sz2}" "${ICON_SRC}" --out "${ICONSET}/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "${ICONSET}" -o "${APP_BUNDLE}/Contents/Resources/ClaudeGuard.icns"
  rm -rf "${ICONSET}"
fi

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleDisplayName</key>
    <string>ClaudeGuard</string>
    <key>CFBundleExecutable</key>
    <string>claudeguard-gui</string>
    <key>CFBundleIconFile</key>
    <string>ClaudeGuard</string>
    <key>CFBundleIdentifier</key>
    <string>com.claudeguard.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>ClaudeGuard</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
EOF

# Layered code signing (inner binaries first, then outer .app bundle)
SIGN_ID="${APPLE_SIGNING_IDENTITY:--}"
SIGN_ARGS=(--force --sign "${SIGN_ID}")
if [[ "${SIGN_ID}" != "-" ]]; then
  SIGN_ARGS+=(--options runtime --timestamp)
fi

echo "→ Signing inner binaries and ClaudeGuard.app (identity=${SIGN_ID})..."
codesign "${SIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/MacOS/claudeguard-daemon"
codesign "${SIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/MacOS/claudeguard-cli"
codesign "${SIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/MacOS/claudeguard-gui"
codesign "${SIGN_ARGS[@]}" "${APP_BUNDLE}"

echo "→ Verifying signature..."
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"

# Copy .app into out-dir for direct local inspection as well
rm -rf "${OUT_DIR}/ClaudeGuard.app"
cp -R "${APP_BUNDLE}" "${OUT_DIR}/ClaudeGuard.app"

# Build distributable .dmg with Applications drag-install symlink
DMG_STAGE="${STAGE_DIR}/dmg-root"
mkdir -p "${DMG_STAGE}"
cp -R "${APP_BUNDLE}" "${DMG_STAGE}/ClaudeGuard.app"
ln -s /Applications "${DMG_STAGE}/Applications"

DMG_NAME="ClaudeGuard-v${VERSION}-macos-${ARCH_LABEL}.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"
rm -f "${DMG_PATH}"

echo "→ Creating ${DMG_NAME}..."
hdiutil create \
  -volname "ClaudeGuard" \
  -srcfolder "${DMG_STAGE}" \
  -ov \
  -format UDZO \
  "${DMG_PATH}" >/dev/null

if [[ "${SIGN_ID}" != "-" ]]; then
  codesign --force --sign "${SIGN_ID}" --timestamp "${DMG_PATH}"
  if [[ -n "${APPLE_NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
    echo "→ Submitting DMG for Apple notarization..."
    xcrun notarytool submit "${DMG_PATH}" --keychain-profile "${APPLE_NOTARY_KEYCHAIN_PROFILE}" --wait
    xcrun stapler staple "${DMG_PATH}"
  fi
fi

(cd "${OUT_DIR}" && shasum -a 256 "${DMG_NAME}" > "${DMG_NAME}.sha256")
echo "✅ Built: ${DMG_PATH}"
cat "${DMG_PATH}.sha256"
