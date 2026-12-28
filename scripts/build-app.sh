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
clang -x c - -o "$scratch/draw-icon" -framework CoreGraphics -framework CoreFoundation -framework ImageIO <<'C'
#include <CoreGraphics/CoreGraphics.h>
#include <ImageIO/ImageIO.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    CGColorSpaceRef rgb = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGContextRef ctx = CGBitmapContextCreate(NULL, 1024, 1024, 8, 0, rgb, kCGImageAlphaPremultipliedLast);
    CGColorSpaceRelease(rgb);
    if (!ctx) return 1;
    CGContextSetRGBFillColor(ctx, 0.067, 0.086, 0.133, 1);
    CGPathRef box = CGPathCreateWithRoundedRect(CGRectMake(96, 96, 832, 832), 175, 175, NULL);
    CGContextAddPath(ctx, box);
    CGContextFillPath(ctx);
    CGPathRelease(box);

    const CGPoint pulse[] = {{230, 500}, {365, 500}, {445, 675}, {540, 345}, {625, 500}, {794, 500}};
    CGContextSetRGBStrokeColor(ctx, 0.49, 0.81, 1, 1);
    CGContextSetLineWidth(ctx, 48);
    CGContextSetLineCap(ctx, kCGLineCapRound);
    CGContextSetLineJoin(ctx, kCGLineJoinRound);
    CGContextAddLines(ctx, pulse, sizeof pulse / sizeof *pulse);
    CGContextStrokePath(ctx);

    CGImageRef image = CGBitmapContextCreateImage(ctx);
    CGContextRelease(ctx);
    if (!image) return 1;
    const char *path = argv[1];
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), false);
    CGImageDestinationRef output = CGImageDestinationCreateWithURL(url, CFSTR("public.png"), 1, NULL);
    CFRelease(url);
    if (!output) { CGImageRelease(image); return 1; }
    CGImageDestinationAddImage(output, image, NULL);
    CGImageRelease(image);
    bool saved = CGImageDestinationFinalize(output);
    CFRelease(output);
    return saved ? 0 : 1;
}
C
"$scratch/draw-icon" "$scratch/master.png"
for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$scratch/master.png" --out "$iconset/icon_${size}x${size}.png" >/dev/null
    sips -z "$((size * 2))" "$((size * 2))" "$scratch/master.png" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$contents/Resources/MacPulse.icns"

cat > "$contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>MacPulse</string>
    <key>CFBundleIdentifier</key><string>com.macpulse.app</string>
    <key>CFBundleExecutable</key><string>macpulse</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleIconFile</key><string>MacPulse.icns</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
codesign --force --deep --sign - "$bundle"
