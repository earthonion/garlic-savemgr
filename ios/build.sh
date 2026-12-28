#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/Payload/GarlicSaveMgr.app"
mkdir -p "$app"
cp Info.plist "$app/"
icon=../android/app/src/main/res/drawable/garlic.png
cp "$icon" "$app/Garlic.png"
sips -z 120 120 "$icon" --out "$app/AppIcon60x60@2x.png"
sips -z 180 180 "$icon" --out "$app/AppIcon60x60@3x.png"
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
xcrun --sdk iphoneos swiftc -swift-version 5 -parse-as-library -O -sdk "$sdk" \
    -target arm64-apple-ios16.0 -module-name GarlicSaveMgr \
    SaveMgr.swift GarlicSaveMgr.swift -o "$app/GarlicSaveMgr"
plutil -lint "$app/Info.plist"
xcrun vtool -show-build "$app/GarlicSaveMgr"
test "$(lipo -archs "$app/GarlicSaveMgr")" = arm64
output="$PWD/GarlicSaveMgr-iOS-0.1.0-alpha.2.ipa"
(cd "$work" && zip -q -r "$output" Payload)
unzip -t "$output"
