#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
app="build/SSH Key Manager.app"
mac="$app/Contents/MacOS"
mkdir -p "$mac" "$app/Contents/Resources" build/AppIcon.iconset
cp Info.plist "$app/Contents/Info.plist"
./compile Icon.swift -o build/Icon
build/Icon
cp build/AppIcon.icns "$app/Contents/Resources/AppIcon.icns"
./compile -O Helper/main.swift -o "$mac/Prompt"
./compile -O App/*.swift -o "$mac/SSHKeyManager"
codesign --force --sign - "$mac/Prompt"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
file "$mac/SSHKeyManager"
