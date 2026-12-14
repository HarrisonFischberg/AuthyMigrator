#!/bin/zsh
# Build AuthyMigrator.app with zero external dependencies.
set -e
cd "$(dirname "$0")"

APP="build/AuthyMigrator.app"
rm -rf build
mkdir -p "$APP/Contents/MacOS"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>AuthyMigrator</string>
    <key>CFBundleDisplayName</key><string>Authy Migrator</string>
    <key>CFBundleIdentifier</key><string>com.harrison.authymigrator</string>
    <key>CFBundleVersion</key><string>1.0</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleExecutable</key><string>AuthyMigrator</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSLocalNetworkUsageDescription</key>
    <string>Authy Migrator runs a small local proxy so your iPhone can sync Authy tokens to this Mac.</string>
</dict>
</plist>
PLIST

echo "Compiling…"
swiftc -swift-version 5 -parse-as-library -O \
    Sources/*.swift \
    -o "$APP/Contents/MacOS/AuthyMigrator"

codesign --force -s - "$APP" 2>/dev/null || true

echo "Built $APP"