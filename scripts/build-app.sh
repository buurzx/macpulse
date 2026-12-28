#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."

cargo build --release --target-dir target
bundle=MacPulse.app
contents="$bundle/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources"
install -m 755 target/release/macpulse "$contents/MacOS/macpulse"

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
iconset="$scratch/MacPulse.iconset"
mkdir "$iconset"

if [[ -f assets/icon.png ]]; then
    cp assets/icon.png "$scratch/master.png"
else
    echo "error: assets/icon.png not found" >&2
    exit 1
fi

for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$scratch/master.png" --out "$iconset/icon_${size}x${size}.png" >/dev/null
    sips -z "$((size * 2))" "$((size * 2))" "$scratch/master.png" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$contents/Resources/MacPulse.icns"

cat > "$contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>MacPulse</string>
    <key>CFBundleDisplayName</key><string>MacPulse</string>
    <key>CFBundleIdentifier</key><string>com.macpulse.app</string>
    <key>CFBundleVersion</key><string>0.1.0</string>
    <key>CFBundleShortVersionString</key><string>0.1.0</string>
    <key>CFBundleExecutable</key><string>macpulse</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleIconFile</key><string>MacPulse.icns</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
codesign --force --deep --sign - "$bundle"
