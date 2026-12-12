#!/bin/zsh
# Compila o Capivara (universal: Apple Silicon + Intel) e gera build/Capivara.app
set -e
cd "$(dirname "$0")"

swift build -c release --triple arm64-apple-macosx14.0
swift build -c release --triple x86_64-apple-macosx14.0

APP=build/Capivara.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
lipo -create \
  .build/arm64-apple-macosx/release/Capivara \
  .build/x86_64-apple-macosx/release/Capivara \
  -output "$APP/Contents/MacOS/Capivara"
cp Resources/Info.plist "$APP/Contents/Info.plist"

if [ ! -f Resources/AppIcon.icns ]; then
  ICON=build/AppIcon.iconset; mkdir -p "$ICON"
  swift scripts/make_icon.swift build/icon.png
  for s in 16 32 128 256 512; do
    sips -z $s $s build/icon.png --out "$ICON/icon_${s}x${s}.png" >/dev/null
    sips -z $((s*2)) $((s*2)) build/icon.png --out "$ICON/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICON" -o Resources/AppIcon.icns
fi
cp Resources/AppIcon.icns Resources/avni-logo-claro.png Resources/avni-logo-escuro.png "$APP/Contents/Resources/"

codesign --force --deep --sign - "$APP"
echo "Pronto: $(pwd)/$APP"
