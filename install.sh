#!/bin/bash
# Instala (ou atualiza) o Capivara a partir da última release do GitHub.
# Uso: curl -fsSL https://raw.githubusercontent.com/mdollis/capivara/main/install.sh | bash
set -euo pipefail

REPO="mdollis/capivara"
URL="https://github.com/$REPO/releases/latest/download/Capivara.zip"
DEST="/Applications"
[ -w "$DEST" ] || DEST="$HOME/Applications"
mkdir -p "$DEST"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "Baixando a última versão do Capivara..."
curl -fL --progress-bar "$URL" -o "$TMP/Capivara.zip"
ditto -x -k "$TMP/Capivara.zip" "$TMP"

pkill -x Capivara 2>/dev/null || true
rm -rf "$DEST/Capivara.app"
mv "$TMP/Capivara.app" "$DEST/"
# O app não é notarizado pela Apple: remove a marca de "baixado da internet" para o macOS deixar abrir.
xattr -dr com.apple.quarantine "$DEST/Capivara.app" 2>/dev/null || true

echo "Instalado em $DEST/Capivara.app"
open "$DEST/Capivara.app"
