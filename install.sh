#!/usr/bin/env bash
# Builds the Burrow macOS app from this repo, installs it in /Applications and opens it.
#
#   ./install.sh               build, install and open (or `make install`)
#   ./install.sh --build       only build target/macos-app/Burrow.app (`make app`)
#   ./install.sh --dmg         build a .dmg to share with others (`make dmg`)
#   ./install.sh --uninstall   remove the app; settings and passwords stay (`make uninstall`)
#
# Needs macOS 13 or later, the Xcode Command Line Tools and Rust; it offers to install
# what's missing. The first build takes a few minutes. Run it again to update.
# BURROW_INSTALL_DIR installs somewhere else (default /Applications, or ~/Applications
# when /Applications isn't writable).

set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"
BUILD="$ROOT/target/macos-app"
APP="$BUILD/Burrow.app"

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

MODE="${1:-install}"
case "$MODE" in
  install | --build | --dmg | --uninstall) ;;
  *) die "unknown option '$MODE'; use --build, --dmg or --uninstall, or nothing to install" ;;
esac

# Where the app is installed: /Applications, or ~/Applications when that isn't writable.
DEST="${BURROW_INSTALL_DIR:-/Applications}"
if [ -z "${BURROW_INSTALL_DIR:-}" ] && [ ! -w "$DEST" ]; then
  DEST="$HOME/Applications"
fi

quit_running_app() {
  pgrep -x Burrow >/dev/null 2>&1 || return 0
  say "Quitting the running Burrow (its tunnels stop)…"
  osascript -e 'tell application id "local.burrow" to quit' >/dev/null 2>&1 || true
  for _ in $(seq 1 20); do pgrep -x Burrow >/dev/null 2>&1 || break; sleep 0.25; done
  # A dialog (e.g. the unlock prompt) can block quitting; the tunnels exit with the app.
  pkill -x Burrow 2>/dev/null || true
}

if [ "$MODE" = --uninstall ]; then
  quit_running_app
  for dir in /Applications "$HOME/Applications"; do
    if [ -d "$dir/Burrow.app" ]; then rm -rf "$dir/Burrow.app" && say "Removed $dir/Burrow.app"; fi
  done
  echo "Your settings stay in ~/Library/Application Support/Burrow, and the passwords in the"
  echo "\"Burrow passwords\" Keychain item. Delete those too to remove everything."
  exit 0
fi

[ "$(uname -s)" = Darwin ] || die "the Burrow app only runs on macOS"
major="$(sw_vers -productVersion | cut -d. -f1)"
[ "$major" -ge 13 ] || die "the Burrow app needs macOS 13 or later"

# 1. Compilers: the Command Line Tools bring clang, the linker, Swift and the SDK.
if ! xcode-select -p >/dev/null 2>&1 || ! command -v swift >/dev/null 2>&1; then
  say "Installing the Xcode Command Line Tools (a system dialog opens)…"
  xcode-select --install 2>/dev/null || true
  die "finish installing the Command Line Tools, then run ./install.sh again"
fi

# 2. Rust, for the tunnel engine.
[ -x "$HOME/.cargo/bin/cargo" ] && export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  printf 'Rust is needed to build the tunnel engine. Install it now from https://rustup.rs? [Y/n] '
  read -r answer || answer=""
  case "$answer" in [nN]*) die "install Rust from https://rustup.rs, then run ./install.sh again" ;; esac
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
  export PATH="$HOME/.cargo/bin:$PATH"
fi

# 3. Build both halves.
say "Building the tunnel engine (Rust)…"
cargo build --release --locked --quiet
say "Building the app (Swift)…"
swift build -c release --package-path macos --quiet
SWIFT_BIN="$(swift build -c release --package-path macos --show-bin-path)/Burrow"

# 4. Put the app bundle together.
say "Assembling Burrow.app…"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$SWIFT_BIN" "$APP/Contents/MacOS/Burrow"
cp target/release/burrow "$APP/Contents/MacOS/burrow-cli"
cp macos/Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Burrow</string>
  <key>CFBundleDisplayName</key><string>Burrow</string>
  <key>CFBundleIdentifier</key><string>local.burrow</string>
  <key>CFBundleExecutable</key><string>Burrow</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>burrow</string>
</dict>
</plist>
PLIST
# Signed locally (ad hoc) with the hardened runtime. Apple Silicon needs a signature
# to run anything, and the Keychain uses it to know the app.
codesign --force --options runtime --sign - "$APP/Contents/MacOS/burrow-cli" 2>/dev/null
codesign --force --options runtime --sign - "$APP" 2>/dev/null

if [ "$MODE" = --build ]; then
  say "Built $APP"
  exit 0
fi

if [ "$MODE" = --dmg ]; then
  DMG="$BUILD/Burrow-$VERSION.dmg"
  STAGE="$BUILD/dmg"
  rm -rf "$STAGE" "$DMG"
  mkdir -p "$STAGE"
  ditto "$APP" "$STAGE/Burrow.app"
  ln -s /Applications "$STAGE/Applications"
  hdiutil create -quiet -volname Burrow -srcfolder "$STAGE" -format UDZO "$DMG"
  rm -rf "$STAGE"
  say "Built $DMG"
  echo "Open it and drag Burrow to Applications. The app isn't notarized by Apple, so the first"
  echo "time on another Mac, right-click Burrow → Open (or System Settings → Privacy & Security"
  echo "→ Open Anyway)."
  exit 0
fi

# 5. Install and open.
mkdir -p "$DEST"
quit_running_app
rm -rf "$DEST/Burrow.app"
ditto "$APP" "$DEST/Burrow.app"
say "Installed $DEST/Burrow.app"

if [ -z "${BURROW_NO_OPEN:-}" ]; then
  open "$DEST/Burrow.app"
  say "Burrow is open. Unlock it, then enter your server login in Settings."
fi
